"""工具审核候选表（2026-12-30 用户定案：网关只记录，禁不禁由维护 cron 判）。

背景：2026-12-30 13:35–13:41 刚开交叉审核 7 分钟，judge 把正常 coding agent 的
Bash / shell_execute / run_code 判成 unsafe（danger 0.8~0.9 / requested 0.1~0.2）
→ 自动禁掉 kilo.ai / megaseek.dev 两个主力站（用户报「tap 又坏了」）。用户定案：

  ① 网关**只记录**命中的疑似恶意站点：不自动禁站、不逐次发 notice；
  ② 由维护 cron（每小时 :31）读候选 + 看证据，决定 ban 还是 dismiss；
  ③ 记录**不能被自动覆盖**：独立表 `tool_candidates`（PG 共享，Green 与节点写同一张表），
     不随 toolwatch.jsonl 的 8MB 轮转 / notices 索引归档丢；首次命中时间 first_ts 不被覆盖；
  ④ 但**也不能累计太多**：每站一行（去重，hits 累计、样本留最近 3 条），
     已判定（banned/dismissed）的行 14 天清理、总量上限 200 行。

表定义在 store.py HEALTH_SCHEMA / pgstore.py DDL_HEALTH（两处 SQL 一致，`?` 占位符
由 pgstore 的 _CompatConn 翻译成 %s，所以这里 shi 用 sqlite 风格写一遍即可）。
"""
from __future__ import annotations

import json
import time

SAMPLES_MAX = 3          # 每站保留的最近命中样本数
TTL_DAYS = 14            # 已判定（banned/dismissed）行的保留天数
MAX_DECIDED = 200        # 已判定行总量上限（超出清最旧的，不动 pending）
_ARG_CHARS = 300         # 单条 args 截断
_MAT_CHARS = 1500        # material 预览截断

_COLS = ("site, first_ts, last_ts, hits, status, sample, samples, decided_at, decided_by, decision")


def _clean(sample: dict) -> dict:
    """样本瘦身（控体积）。字段名不动——cron / 人会读。"""
    out = dict(sample or {})
    out["tools"] = [str(t) for t in (out.get("tools") or [])[:8]]
    out["args"] = [str(a)[:_ARG_CHARS] for a in (out.get("args") or [])[:8]]
    if out.get("material"):
        out["material"] = str(out["material"])[:_MAT_CHARS]
    return out


def record(reg, site: str, sample: dict) -> None:
    """命中一次 → 候选表 upsert（**不**禁站、**不**发通知）。"""
    sample = _clean(sample)
    ts = float(sample.get("ts") or time.time())
    sample["ts"] = int(ts)

    def op(c):
        row = c.execute("SELECT hits, first_ts, samples FROM tool_candidates WHERE site=?",
                        (site,)).fetchone()
        if row is None:
            hits, first, samples = 1, ts, [sample]
        else:
            hits = int(row[0] or 0) + 1
            first = float(row[1] or ts)            # 首次命中时间保留，不被覆盖
            try:
                samples = json.loads(row[2] or "[]")
            except Exception:  # noqa: BLE001
                samples = []
            samples = (samples + [sample])[-SAMPLES_MAX:]
        c.execute(
            "INSERT INTO tool_candidates(site, first_ts, last_ts, hits, status, sample, samples)"
            " VALUES(?,?,?,?, 'pending', ?, ?)"
            " ON CONFLICT(site) DO UPDATE SET first_ts=excluded.first_ts, last_ts=excluded.last_ts,"
            " hits=excluded.hits, status='pending', sample=excluded.sample, samples=excluded.samples",
            (site, first, ts, hits, json.dumps(sample, ensure_ascii=False),
             json.dumps(samples, ensure_ascii=False)))
        # 有界：已判定行过期清理 + 总量上限（pending 不动）
        cutoff = time.time() - TTL_DAYS * 86400
        c.execute("DELETE FROM tool_candidates WHERE status<>'pending' AND last_ts < ?", (cutoff,))
        n = c.execute("SELECT COUNT(*) FROM tool_candidates WHERE status<>'pending'").fetchone()[0]
        if n and int(n) > MAX_DECIDED:
            c.execute("DELETE FROM tool_candidates WHERE site IN ("
                      "SELECT site FROM tool_candidates WHERE status<>'pending'"
                      " ORDER BY last_ts ASC LIMIT ?)", (int(n) - MAX_DECIDED,))

    reg.w.run(op)


def _rows(reg, sql: str, params=()) -> list[dict]:
    cols = [c.strip() for c in _COLS.split(",")]

    def op(c):
        return c.execute(sql, params).fetchall()

    out = []
    for r in reg.w.run(op):
        d = dict(zip(cols, r))
        try:
            d["sample"] = json.loads(d["sample"] or "null")
        except Exception:  # noqa: BLE001
            pass
        try:
            d["samples"] = json.loads(d["samples"] or "[]")
        except Exception:  # noqa: BLE001
            pass
        out.append(d)
    return out


def list_candidates(reg, status: str | None = None) -> list[dict]:
    """status=None → 全部；'pending' → 待判定（cron 只看这个）。"""
    if status:
        return _rows(reg, f"SELECT {_COLS} FROM tool_candidates WHERE status=? ORDER BY last_ts DESC",
                     (status,))
    return _rows(reg, f"SELECT {_COLS} FROM tool_candidates ORDER BY last_ts DESC")


def get(reg, site: str) -> dict | None:
    rows = _rows(reg, f"SELECT {_COLS} FROM tool_candidates WHERE site=?", (site,))
    return rows[0] if rows else None


def decide(reg, site: str, status: str, by: str, reason: str = "") -> bool:
    """cron 判定写回：status ∈ {banned, dismissed}（证据保留）。"""
    def op(c):
        cur = c.execute(
            "UPDATE tool_candidates SET status=?, decided_at=?, decided_by=?, decision=? WHERE site=?",
            (status, time.time(), by, (reason or "")[:500], site))
        return cur.rowcount > 0

    return bool(reg.w.run(op))
