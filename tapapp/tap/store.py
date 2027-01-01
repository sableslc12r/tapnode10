"""存储层：审计库 / 健康库 / 注册表（站点、凭据、禁用）。

FUSE(/workspace) 实测硬约束（2026-10-07）：
  1. `journal_mode=WAL` → **Bus error (SIGBUS) 崩溃**，必须用 rollback journal(DELETE)
  2. 必须 `mmap_size=0`
  3. 多连接并发写 → 立刻 `database is locked`，busy_timeout 不保证重试
     ⇒ **必须应用层串行化**：每个库文件一个常驻线程 + 单连接（SqliteWorker）
  4. flock 跨容器互斥（实测），可用于跨进程串行化

因此：audit.db 与 health.db 各自一个 SqliteWorker（单写者），所有读写都排队进那个线程。
"""
from __future__ import annotations

import asyncio
import json
import os
import queue
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable

FUSE_SAFE_PRAGMAS = (
    "PRAGMA journal_mode=DELETE",
    "PRAGMA mmap_size=0",
    "PRAGMA synchronous=NORMAL",
    "PRAGMA busy_timeout=8000",
)

# Green（真实 ext4，生产位）用 WAL：读写不互相阻塞、崩溃安全、并发更好。
# 判定按**文件系统类型**（不是主机名）：/proc/mounts 里 DB 所在挂载点是不是 fuse*。
# 这样 executor 上的 FUSE 回滚副本依旧走 FUSE_SAFE_PRAGMAS，不会踩 SIGBUS。
WAL_PRAGMAS = (
    "PRAGMA journal_mode=WAL",
    "PRAGMA mmap_size=268435456",      # 256 MB
    "PRAGMA synchronous=NORMAL",
    "PRAGMA busy_timeout=8000",
    "PRAGMA wal_autocheckpoint=1000",
)


def _mount_fstype(path: Path) -> str:
    """返回 path 所在挂载点的 fstype（取最长匹配前缀）。"""
    try:
        p = str(path.resolve())
        best, fstype = "", ""
        for line in Path("/proc/mounts").read_text(errors="replace").splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            mp, fst = parts[1], parts[2]
            if p.startswith(mp) and len(mp) > len(best):
                best, fstype = mp, fst
        return fstype
    except Exception:  # noqa: BLE001
        return ""


def pragmas_for(path: Path) -> tuple:
    """FUSE 上必须回退（WAL→SIGBUS / mmap→崩）；真实盘用 WAL。"""
    fst = _mount_fstype(path)
    if fst.startswith("fuse"):
        return FUSE_SAFE_PRAGMAS
    return WAL_PRAGMAS


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=8, isolation_level=None, check_same_thread=False)
    for p in pragmas_for(path):
        conn.execute(p)
    return conn


class SqliteWorker:
    """单线程单连接执行器：把一个 sqlite 文件的所有读写串行化。"""

    def __init__(self, path: str | Path, setup: Callable[[sqlite3.Connection], None] | None = None):
        self.path = Path(path)
        self._q: queue.Queue = queue.Queue()
        self._conn = _connect(self.path)
        if setup:
            # 注意：executescript 会隐式 COMMIT，不能包在显式事务里（否则 ROLLBACK 报
            # "cannot rollback - no transaction is active"）。库以 autocommit 运行。
            setup(self._conn)
        self._t = threading.Thread(target=self._loop, name=f"sqlite:{self.path.name}", daemon=True)
        self._t.start()

    def _loop(self) -> None:
        while True:
            item = self._q.get()
            if item is None:
                return
            fn, fut = item
            try:
                fut.set_result(fn(self._conn))
            except Exception as e:  # noqa: BLE001
                fut.set_exception(e)

    def run(self, fn: Callable[[sqlite3.Connection], Any], timeout: float = 30.0) -> Any:
        import concurrent.futures

        fut: concurrent.futures.Future = concurrent.futures.Future()
        self._q.put((fn, fut))
        return fut.result(timeout=timeout)

    async def arun(self, fn: Callable[[sqlite3.Connection], Any], timeout: float = 30.0) -> Any:
        return await asyncio.to_thread(self.run, fn, timeout)

    def close(self) -> None:
        self._q.put(None)


# ---------------------------------------------------------------- 审计库

AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  req_id TEXT,
  protocol TEXT,
  model TEXT,
  site TEXT,
  credential_id TEXT,
  stream INTEGER DEFAULT 0,
  http_status INTEGER,
  category TEXT,            -- ok / upstream_error / tunnel_timeout / gateway_error ...
  latency_ms REAL,
  client_request TEXT,      -- 客户端原始请求（认证头已脱敏）
  upstream_url TEXT,
  upstream_request TEXT,    -- 实际转发给站点的请求体
  upstream_response TEXT,   -- 站点原始响应（流式为拼接后原文）
  request_truncated INTEGER DEFAULT 0,
  response_truncated INTEGER DEFAULT 0,
  sampled INTEGER DEFAULT 0,
  sample_verdict TEXT,      -- NULL / pass / gibberish / ad / other
  sample_score REAL,
  error TEXT
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS audit_triple ON audit(protocol, model, site, ts);
"""


class AuditStoreSqlite:
    def __init__(self, path: str | Path):
        self.w = SqliteWorker(path, setup=lambda c: c.executescript(AUDIT_SCHEMA))
        self.path = str(path)

    def record(self, row: dict, max_body: int, max_request: int | None = None) -> int:
        """写入一条审计并返回其 id（插入与取 id 在同一队列任务内，避免竞态）。

        ⚠️ 同步版：`SqliteWorker.run` 用 `fut.result(timeout=30)` **阻塞调用线程** —— 事件循环里
        请用 `arecord`（★ 2026-12-27）。本方法留给同步调用者（CLI/脚本，语义不变）。

        `max_request` 只作用于**请求侧**（client_request / upstream_request）：响应侧始终用 `max_body`。
        ⚠️ 语义以代码为准（2026-12-27 核实）：**0 / None = 沿用 `max_body`，不是「不截断」**
        （旧注释写反了）。实测请求体 1~3 MB，真按「不截断」落库：保留 1000 行 × 2 列 ≈ 2~6 GB
        （数据盘只剩 ~7.4 G）。要更大上限必须显式给正整数。
        """
        return self.w.run(self._record_op(row, max_body, max_request))

    async def arecord(self, row: dict, max_body: int, max_request: int | None = None) -> int:
        """异步版（`SqliteWorker.arun` → `asyncio.to_thread`）：不阻塞事件循环。"""
        return await self.w.arun(self._record_op(row, max_body, max_request))

    @staticmethod
    def _record_op(row: dict, max_body: int, max_request: int | None):
        def op(c: sqlite3.Connection) -> int:
            r = dict(row)
            req_cap = max_body if not max_request else int(max_request)
            for k in ("client_request", "upstream_request", "upstream_response"):
                v = r.get(k)
                if v is None:
                    continue
                if not isinstance(v, str):
                    v = json.dumps(v, ensure_ascii=False)
                cap = max_body if k == "upstream_response" else req_cap
                if cap and len(v) > cap:
                    r[k] = v[:cap]
                    r["request_truncated" if k != "upstream_response" else "response_truncated"] = 1
                else:
                    r[k] = v
            cols = ",".join(r.keys())
            ph = ",".join("?" * len(r))
            c.execute(f"INSERT INTO audit ({cols}) VALUES ({ph})", list(r.values()))
            return int(c.execute("SELECT last_insert_rowid()").fetchone()[0])

        return op

    def update_sample(self, audit_id: int, verdict: str, score: float | None, detail: str = "") -> None:
        """把采样判定结果回写到审计行（可审计，硬要求）。"""
        if not audit_id:
            return

        def op(c: sqlite3.Connection):
            c.execute("UPDATE audit SET sampled=1, sample_verdict=?, sample_score=? WHERE id=?",
                      (verdict, score, audit_id))

        try:
            self.w.run(op)
        except Exception:  # noqa: BLE001
            pass

    def purge_keep_last(self, keep_rows: int) -> int:
        """只保留最近 `keep_rows` 条审计（用户 2026-10-07 定案：审计库只存最近 1000 条）。"""
        if keep_rows <= 0:
            return 0

        def op(c: sqlite3.Connection) -> tuple[int, int]:
            total = c.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
            if total <= keep_rows:
                return 0, total
            cutoff_id = c.execute(
                "SELECT id FROM audit ORDER BY id DESC LIMIT 1 OFFSET ?", (keep_rows - 1,)
            ).fetchone()
            if not cutoff_id:
                return 0, total
            c.execute("DELETE FROM audit WHERE id < ?", (cutoff_id[0],))
            return c.total_changes, keep_rows

        removed, left = self.w.run(op)
        return removed

    def count(self) -> int:
        return self.w.run(lambda c: c.execute("SELECT COUNT(*) FROM audit").fetchone()[0])

    def purge_old(self, retain_days: int) -> int:
        cutoff = time.time() - retain_days * 86400

        def op(c: sqlite3.Connection) -> int:
            c.execute("DELETE FROM audit WHERE ts < ?", (cutoff,))
            return c.total_changes

        return self.w.run(op)

    def recent(self, limit: int = 20) -> list[dict]:
        def op(c: sqlite3.Connection):
            cur = c.execute(
                "SELECT id,ts,protocol,model,site,credential_id,stream,http_status,category,"
                "latency_ms,sampled,sample_verdict,sample_score FROM audit ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

        return self.w.run(op)

    def get(self, audit_id: int) -> dict | None:
        def op(c: sqlite3.Connection):
            cur = c.execute("SELECT * FROM audit WHERE id = ?", (audit_id,))
            cols = [d[0] for d in cur.description]
            row = cur.fetchone()
            return dict(zip(cols, row)) if row else None

        return self.w.run(op)


# ---------------------------------------------------------------- 健康库 + 注册表

HEALTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS health_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL,
  protocol TEXT NOT NULL,
  model TEXT NOT NULL,
  site TEXT NOT NULL,
  credential_id TEXT,
  ok INTEGER NOT NULL,       -- 1 成功 / 0 失败；被排除的分类不落此表
  category TEXT,
  latency_ms REAL
);
CREATE INDEX IF NOT EXISTS health_triple ON health_events(protocol, model, site, ts);

CREATE TABLE IF NOT EXISTS sites (
  host TEXT PRIMARY KEY,
  base_url TEXT NOT NULL,
  home_url TEXT NOT NULL,
  protocols TEXT NOT NULL,   -- JSON: {"chat":true,"responses":false,"messages":true}
  endpoints TEXT NOT NULL,   -- JSON: {"chat":"/v1/chat/completions",...}
  models TEXT NOT NULL,      -- JSON list，支持 "*" 通配
  auth_style TEXT DEFAULT '{"chat":"bearer","responses":"bearer","messages":"x-api-key"}',
  instance TEXT DEFAULT 'A', -- resin 实例
  created REAL, updated REAL,
  notes TEXT,
  caps TEXT                  -- JSON: 站点能力层（UA 覆盖/身份档案/请求体补丁）；NULL = 默认
);

CREATE TABLE IF NOT EXISTS credentials (
  id TEXT PRIMARY KEY,
  site TEXT NOT NULL,
  key_hex TEXT NOT NULL,     -- hex 落盘，运行时解码
  label TEXT,
  enabled INTEGER DEFAULT 1,
  added_by TEXT,             -- 哪个 agent / 手动
  created REAL, updated REAL,
  FOREIGN KEY(site) REFERENCES sites(host)
);
CREATE INDEX IF NOT EXISTS cred_site ON credentials(site, enabled);

CREATE TABLE IF NOT EXISTS bans (
  host TEXT PRIMARY KEY,
  active INTEGER DEFAULT 1,
  category TEXT,
  score REAL,
  reason TEXT,
  note_path TEXT,
  created REAL,
  released REAL,
  released_by TEXT
);

-- ★ 2026-11-23：响应链接聚合（替换 JEV 内容判定，见 tap/linkwatch.py）
-- 每站按小时桶累加：成功响应条数 + 每条链接命中条数（一次响应同一链接只记 1 次）。
CREATE TABLE IF NOT EXISTS resp_req_hour (
  host TEXT NOT NULL,
  bucket INTEGER NOT NULL,   -- int(ts // bucket_seconds)
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(host, bucket)
);
CREATE TABLE IF NOT EXISTS resp_link_hour (
  host TEXT NOT NULL,
  bucket INTEGER NOT NULL,
  url TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(host, bucket, url)
);
CREATE INDEX IF NOT EXISTS resp_link_bucket ON resp_link_hour(bucket);
CREATE INDEX IF NOT EXISTS resp_req_bucket ON resp_req_hour(bucket);

-- 2026-12-27：通知落库（异地节点产生的通知也要能被维护 cron 从数据库发现）
CREATE TABLE IF NOT EXISTS notices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT, kind TEXT, severity TEXT, site TEXT, title TEXT, file TEXT, body TEXT,
  source TEXT, created REAL
);
CREATE INDEX IF NOT EXISTS notices_ts ON notices(ts);

-- 2026-12-30：工具审核命中候选（网关只记录 / 维护 cron 判定是否禁站；独立于 toolwatch 轮转）
CREATE TABLE IF NOT EXISTS tool_candidates (
  site TEXT PRIMARY KEY, first_ts REAL, last_ts REAL, hits INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending', sample TEXT, samples TEXT,
  decided_at REAL, decided_by TEXT, decision TEXT
);
CREATE INDEX IF NOT EXISTS tool_candidates_last ON tool_candidates(last_ts);
"""


def _health_setup(c: sqlite3.Connection) -> None:
    """建表 + 迁移（幂等）。

    ★ 2026-10-15：`sites.caps`（站点能力层，见 tap/sitecaps.py）。
    老库没有该列 → 这里补一次 `ALTER TABLE`；`CREATE TABLE IF NOT EXISTS` 不会改已有表，
    所以必须显式迁移，否则 upsert_site 的 INSERT 会报 no such column。
    """
    c.executescript(HEALTH_SCHEMA)
    cols = {r[1] for r in c.execute("PRAGMA table_info(sites)")}
    if "caps" not in cols:
        c.execute("ALTER TABLE sites ADD COLUMN caps TEXT")


class RegistrySqlite:
    """注册表 + 健康率 + 禁用表（同一个库文件，单写者）。"""
    def __init__(self, path: str | Path):
        self.w = SqliteWorker(path, setup=_health_setup)
        self.path = str(path)
        self._link_writes = 0        # 响应链接聚合的懒清理计数器（2026-11-23）

    # ---------------- 站点
    def upsert_site(self, site: dict) -> None:
        now = time.time()

        def op(c: sqlite3.Connection):
            c.execute(
                "INSERT INTO sites(host,base_url,home_url,protocols,endpoints,models,auth_style,"
                "instance,created,updated,notes,caps) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(host) DO UPDATE SET base_url=excluded.base_url,home_url=excluded.home_url,"
                "protocols=excluded.protocols,endpoints=excluded.endpoints,models=excluded.models,"
                "auth_style=excluded.auth_style,instance=excluded.instance,updated=excluded.updated,"
                "notes=COALESCE(excluded.notes,sites.notes),caps=COALESCE(excluded.caps,sites.caps)",
                (
                    site["host"], site["base_url"], site["home_url"],
                    json.dumps(site.get("protocols", {"chat": True}), ensure_ascii=False),
                    json.dumps(site.get("endpoints", {"chat": "/v1/chat/completions"}), ensure_ascii=False),
                    json.dumps(site.get("models", ["*"]), ensure_ascii=False),
                    json.dumps(site.get("auth_style", {"chat": "bearer", "responses": "bearer", "messages": "x-api-key"}), ensure_ascii=False),
                    site.get("instance", "A"), now, now, site.get("notes"),
                    # ★ 2026-10-15：caps 允许 dict 或 JSON 字符串；**None 表示不动**（保留旧值）
                    (json.dumps(site["caps"], ensure_ascii=False) if isinstance(site.get("caps"), dict)
                     else site.get("caps")),
                ),
            )

        self.w.run(op)

    def get_site(self, host: str) -> dict | None:
        def op(c: sqlite3.Connection):
            cur = c.execute("SELECT * FROM sites WHERE host=?", (host,))
            cols = [d[0] for d in cur.description]
            row = cur.fetchone()
            if not row:
                return None
            d = dict(zip(cols, row))
            for k in ("protocols", "endpoints", "models", "auth_style"):
                d[k] = json.loads(d[k])
            # ★ 2026-10-15：caps 存 JSON 文本；脏值/空值一律归 {}（站点能力层，见 tap/sitecaps.py）
            try:
                d["caps"] = json.loads(d.get("caps")) if d.get("caps") else {}
            except Exception:  # noqa: BLE001
                d["caps"] = {}
            return d

        return self.w.run(op)

    def list_sites(self) -> list[dict]:
        def op(c: sqlite3.Connection):
            cur = c.execute("SELECT * FROM sites ORDER BY host")
            cols = [d[0] for d in cur.description]
            out = []
            for row in cur.fetchall():
                d = dict(zip(cols, row))
                for k in ("protocols", "endpoints", "models", "auth_style"):
                    d[k] = json.loads(d[k])
                out.append(d)
            return out

        return self.w.run(op)

    # ---------------- 凭据
    def add_credential(self, cred: dict) -> None:
        now = time.time()

        def op(c: sqlite3.Connection):
            c.execute(
                "INSERT INTO credentials(id,site,key_hex,label,enabled,added_by,created,updated) "
                "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET key_hex=excluded.key_hex,"
                "label=excluded.label,enabled=excluded.enabled,updated=excluded.updated",
                (cred["id"], cred["site"], cred["key_hex"], cred.get("label"),
                 int(cred.get("enabled", 1)), cred.get("added_by"), now, now),
            )

        self.w.run(op)

    def credentials_for(self, site: str) -> list[dict]:
        def op(c: sqlite3.Connection):
            cur = c.execute(
                "SELECT id,site,key_hex,label,enabled,added_by,created,updated FROM credentials "
                "WHERE site=? AND enabled=1 ORDER BY id",
                (site,),
            )
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

        return self.w.run(op)

    def credentials_grouped(self) -> dict[str, list[dict]]:
        """所有 enabled 凭据按 site 分组（一次查询）——/v1/models 用，避免每站一次往返。"""
        def op(c: sqlite3.Connection):
            cur = c.execute(
                "SELECT id,site,key_hex,label,enabled,added_by,created,updated FROM credentials "
                "WHERE enabled=1 ORDER BY site,id",
            )
            cols = [d[0] for d in cur.description]
            out: dict[str, list[dict]] = {}
            for r in cur.fetchall():
                d = dict(zip(cols, r))
                out.setdefault(d["site"], []).append(d)
            return out

        return self.w.run(op)

    def credential_history(self, site: str, limit: int = 40) -> list[dict]:
        """该站最近 N 条凭据的 (created, updated, enabled) —— 预补用它算「号寿命」。"""
        def op(c: sqlite3.Connection):
            cur = c.execute(
                "SELECT id, created, updated, enabled FROM credentials "
                "WHERE site=? ORDER BY created DESC LIMIT ?", (site, int(limit)),
            )
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

        return self.w.run(op)

    def all_credentials(self) -> list[dict]:
        def op(c: sqlite3.Connection):
            cur = c.execute("SELECT id,site,label,enabled,added_by,created FROM credentials ORDER BY site,id")
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

        return self.w.run(op)

    # ---------------- 健康率
    def record_health(self, protocol: str, model: str, site: str, credential_id: str,
                      ok: bool, category: str, latency_ms: float) -> None:
        def op(c: sqlite3.Connection):
            c.execute(
                "INSERT INTO health_events(ts,protocol,model,site,credential_id,ok,category,latency_ms)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (time.time(), protocol, model, site, credential_id, 1 if ok else 0, category, latency_ms),
            )

        self.w.run(op)

    # ---------------- 模型身份（ModelTrace 归因；用户 2026-10-13）
    # 用途：只给客户端"重命名 + 路由分组"（目录里出 `gpt-5.5(≈gpt-5.6-luna)`）。
    # ★ 绝不参与健康度/禁用/路由权重：身份与可用性是两回事。
    # ★ 标签保留旧值直到有新结论（只在 confident 时覆盖）。
    def set_model_identity(self, site: str, model: str, protocol: str, identity: str,
                           prob: float, valid_numbers: int, method: str = "") -> None:
        def op(c: sqlite3.Connection):
            c.execute("CREATE TABLE IF NOT EXISTS model_identity("
                      "site TEXT, model TEXT, protocol TEXT, identity TEXT, prob REAL,"
                      "valid_numbers INTEGER, method TEXT, traced_at REAL, updated REAL,"
                      "PRIMARY KEY(site, model, protocol))")
            c.execute("INSERT INTO model_identity(site,model,protocol,identity,prob,valid_numbers,method,traced_at,updated)"
                      " VALUES(?,?,?,?,?,?,?,?,?)"
                      " ON CONFLICT(site,model,protocol) DO UPDATE SET"
                      " identity=excluded.identity, prob=excluded.prob,"
                      " valid_numbers=excluded.valid_numbers, method=excluded.method,"
                      " traced_at=excluded.traced_at, updated=excluded.updated",
                      (site, model, protocol, identity, float(prob or 0), int(valid_numbers or 0),
                       method, time.time(), time.time()))

        self.w.run(op)

    # ---------------- 家族检查调度（用户 2026-10-13：失败 1h 重试、成功才 24h）
    # 意图：坏凭据快速攒够「≥3 样本 + 跨度 ≥1h」→ 账号级规则禁用 → autoreg 补号。
    # 附带收益：调度落库 → 重启不再从头扫。
    def trace_schedules(self) -> dict:
        def op(c: sqlite3.Connection):
            try:
                cur = c.execute("SELECT site,model,protocol,next_ts,last_ts,last_ok,last_detail,fails"
                                " FROM trace_schedule")
                return {(r[0], r[1], r[2]): {"next_ts": r[3], "last_ts": r[4], "last_ok": r[5],
                                             "last_detail": r[6], "fails": r[7]} for r in cur.fetchall()}
            except sqlite3.OperationalError:
                return {}

        return self.w.run(op)

    def set_trace_schedule(self, site: str, model: str, protocol: str, next_ts: float,
                           ok: bool, detail: str = "") -> None:
        def op(c: sqlite3.Connection):
            c.execute("CREATE TABLE IF NOT EXISTS trace_schedule("
                      "site TEXT, model TEXT, protocol TEXT, next_ts REAL, last_ts REAL,"
                      " last_ok INTEGER, last_detail TEXT, fails INTEGER,"
                      " PRIMARY KEY(site, model, protocol))")
            c.execute("INSERT INTO trace_schedule(site,model,protocol,next_ts,last_ts,last_ok,last_detail,fails)"
                      " VALUES(?,?,?,?,?,?,?,?)"
                      " ON CONFLICT(site,model,protocol) DO UPDATE SET"
                      " next_ts=excluded.next_ts, last_ts=excluded.last_ts, last_ok=excluded.last_ok,"
                      " last_detail=excluded.last_detail,"
                      " fails=CASE WHEN excluded.last_ok=0 THEN trace_schedule.fails+1 ELSE 0 END",
                      (site, model, protocol, float(next_ts), time.time(), 1 if ok else 0, str(detail)[:200],
                       0 if ok else 1))

        self.w.run(op)

    # ---------------- 模型指纹样本（用户 2026-10-13：低置信度显示 fingerprint≈id）
    # sticky：UPDATE 时空 fp 保留旧 id（SQL 内 CASE WHEN，见 set_trace_fp）
    def set_trace_fp(self, site: str, model: str, protocol: str, fp: str, prob, best_id: str,
                     valid: int, counts=None, margin=None) -> None:
        def op(c: sqlite3.Connection):
            c.execute("CREATE TABLE IF NOT EXISTS trace_fp("
                      "site TEXT, model TEXT, protocol TEXT, fp TEXT, prob REAL, best_id TEXT,"
                      " valid INTEGER, counts TEXT, ts REAL, PRIMARY KEY(site, model, protocol))")
            try:                                     # 老库补列（幂等）★ 2026-10-16
                c.execute("ALTER TABLE trace_fp ADD COLUMN margin REAL")
            except sqlite3.OperationalError:
                pass
            counts_txt = "" if not counts else ",".join(str(int(x)) for x in counts)
            c.execute("INSERT INTO trace_fp(site,model,protocol,fp,prob,best_id,valid,counts,ts,margin)"
                      " VALUES(?,?,?,?,?,?,?,?,?,?)"
                      " ON CONFLICT(site,model,protocol) DO UPDATE SET"
                      " fp=CASE WHEN excluded.fp != '' THEN excluded.fp ELSE trace_fp.fp END,"
                          " prob=excluded.prob,"
                          # ★ 2026-12-27：best_id 也粘性 —— 低置信/no-identity 的一轮会把 best_id 写成 ''
                          #   （set_trace_fp 传 last_best），旧名字被擦掉而 fp 仍是粘性旧簇号 →
                          #   出现「有 fp 没 best_id」的行 → _row_ident 退 fp → 客户端清单显示 kNN 簇号
                          #   （实测 ai.convoall.com 的 ysharma/Chat_with_Meta_llama3_8b 就这样变成 k38）。
                          " best_id=CASE WHEN excluded.best_id NOT IN ('', 'unknown') THEN excluded.best_id"
                          " ELSE trace_fp.best_id END,"
                      " valid=excluded.valid, counts=excluded.counts, ts=excluded.ts,"
                          # ★ margin 也粘性：本次算不出就保留旧值（别把好值擦成 NULL）
                          " margin=CASE WHEN excluded.margin IS NOT NULL THEN excluded.margin"
                          " ELSE trace_fp.margin END",
                      (site, model, protocol, fp or "", float(prob or 0), best_id or "",
                       int(valid or 0), counts_txt, time.time(),
                       float(margin) if margin is not None else None))

        self.w.run(op)

    def add_trace_fp_sample(self, site: str, model: str, protocol: str, counts,
                            prob, best_id: str, valid: int, seqs=None) -> None:
        """追加一条指纹样本（355 维直方图 + **原始数字序列**）——只增不改。

        seqs: [[int,...], ...] 每条回答各一串（按回答顺序）；用 "|" 连接存进 seq 列。
        ★ 为什么要存原始序列（用户 2026-10-15）：官方打分 = 0.75×Hellinger（只要直方图）
          + **0.25×ordered-block（要原始序列）** → 只存直方图则无法用将来任意方法/新库重算。
        """
        if not counts:
            return
        counts_txt = ",".join(str(int(x)) for x in counts)
        seq_txt = ""
        if seqs:
            try:
                seq_txt = "|".join(",".join(str(int(x)) for x in one) for one in seqs if one)
            except Exception:  # noqa: BLE001
                seq_txt = ""

        def op(c: sqlite3.Connection):
            c.execute("CREATE TABLE IF NOT EXISTS trace_fp_hist("
                      "id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, site TEXT, model TEXT,"
                      " protocol TEXT, counts TEXT, prob REAL, best_id TEXT, valid INTEGER)")
            try:                                     # 老库补列（幂等）
                c.execute("ALTER TABLE trace_fp_hist ADD COLUMN seq TEXT")
            except sqlite3.OperationalError:
                pass
            c.execute("INSERT INTO trace_fp_hist(ts,site,model,protocol,counts,prob,best_id,valid,seq)"
                      " VALUES(?,?,?,?,?,?,?,?,?)",
                      (time.time(), site, model, protocol, counts_txt,
                       float(prob or 0), best_id or "", int(valid or 0), seq_txt))

        self.w.run(op)

    def trace_fp_samples(self) -> list[dict]:
        def op(c: sqlite3.Connection):
            # ★ 2026-10-16：带出 ts / prob / best_id —— 聚类做「已有簇号也重评」的**判定层迁移检测**要用
            #   （纯历史列，无新增存储）。
            try:
                cur = c.execute("SELECT site,model,protocol,counts,seq,ts,prob,best_id"
                                " FROM trace_fp_hist ORDER BY ts")
                return [{"site": r[0], "model": r[1], "protocol": r[2], "counts": r[3],
                         "seq": r[4] or "", "ts": r[5] or 0.0,
                         "prob": r[6] or 0.0, "best_id": r[7] or ""} for r in cur.fetchall()]
            except sqlite3.OperationalError:
                try:
                    cur = c.execute("SELECT site,model,protocol,counts,seq FROM trace_fp_hist ORDER BY ts")
                    return [{"site": r[0], "model": r[1], "protocol": r[2], "counts": r[3],
                             "seq": r[4] or "", "ts": 0.0, "prob": 0.0, "best_id": ""} for r in cur.fetchall()]
                except sqlite3.OperationalError:
                    return []

        return self.w.run(op)

    def set_fp_cluster(self, site: str, model: str, protocol: str, cluster: str) -> None:
        def op(c: sqlite3.Connection):
            c.execute("CREATE TABLE IF NOT EXISTS trace_fp("
                      "site TEXT, model TEXT, protocol TEXT, fp TEXT, prob REAL, best_id TEXT,"
                      " valid INTEGER, counts TEXT, ts REAL, PRIMARY KEY(site, model, protocol))")
            c.execute("INSERT INTO trace_fp(site,model,protocol,fp,ts) VALUES(?,?,?,?,?)"
                      " ON CONFLICT(site,model,protocol) DO UPDATE SET fp=excluded.fp, ts=excluded.ts",
                      (site, model, protocol, cluster, time.time()))

        self.w.run(op)

    def trace_fps(self) -> list[dict]:
        def op(c: sqlite3.Connection):
            # ★ 2026-10-16：**必须带 margin**（显示层三态判据要用）—— 原先显式列清单漏了它，
            #   导致 name_gate 永远拿不到 margin、客户端永远不报名字（真踩）。
            try:
                cur = c.execute("SELECT site,model,protocol,fp,prob,best_id,valid,ts,margin FROM trace_fp")
            except sqlite3.OperationalError:      # 老库还没补列 → 退化为不带 margin
                try:
                    cur = c.execute("SELECT site,model,protocol,fp,prob,best_id,valid,ts FROM trace_fp")
                except sqlite3.OperationalError:
                    return []
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

        return self.w.run(op)

    def model_identity(self, site: str, model: str, protocol: str | None = None) -> dict | None:
        def op(c: sqlite3.Connection):
            try:
                if protocol:
                    cur = c.execute("SELECT * FROM model_identity WHERE site=? AND model=? AND protocol=?",
                                    (site, model, protocol))
                else:
                    cur = c.execute("SELECT * FROM model_identity WHERE site=? AND model=?",
                                    (site, model))
                cols = [d[0] for d in cur.description]
                r = cur.fetchone()
                return dict(zip(cols, r)) if r else None
            except sqlite3.OperationalError:
                return None

        return self.w.run(op)

    def all_model_identities(self) -> list[dict]:
        def op(c: sqlite3.Connection):
            try:
                cur = c.execute("SELECT * FROM model_identity ORDER BY site, model, protocol")
                cols = [d[0] for d in cur.description]
                return [dict(zip(cols, r)) for r in cur.fetchall()]
            except sqlite3.OperationalError:
                return []

        return self.w.run(op)

    def health_rate(self, protocol: str, model: str, site: str, window_hours: float, default: float) -> tuple[float, int]:
        cutoff = time.time() - window_hours * 3600

        def op(c: sqlite3.Connection):
            row = c.execute(
                "SELECT COUNT(*), COALESCE(SUM(ok),0) FROM health_events "
                "WHERE protocol=? AND model=? AND site=? AND ts>=?",
                (protocol, model, site, cutoff),
            ).fetchone()
            return int(row[0]), int(row[1])

        n, ok = self.w.run(op)
        if n == 0:
            return default, 0
        return ok / n, n

    # ---------------- 恢复重置点（用户 2026-10-07：恢复时必须清零阈值统计，避免反复被禁）
    def _ensure_marks(self, c: sqlite3.Connection) -> None:
        c.execute("CREATE TABLE IF NOT EXISTS reset_marks(scope TEXT PRIMARY KEY, ts REAL, by TEXT, reason TEXT)")

    def mark_reset(self, scope: str, by: str = "agent", reason: str = "") -> None:
        def op(c: sqlite3.Connection):
            self._ensure_marks(c)
            c.execute("INSERT INTO reset_marks(scope,ts,by,reason) VALUES(?,?,?,?) "
                      "ON CONFLICT(scope) DO UPDATE SET ts=excluded.ts, by=excluded.by, reason=excluded.reason",
                      (scope, time.time(), by, reason))

        self.w.run(op)

    def get_reset(self, scope: str) -> float:
        def op(c: sqlite3.Connection) -> float:
            self._ensure_marks(c)
            row = c.execute("SELECT ts FROM reset_marks WHERE scope=?", (scope,)).fetchone()
            return float(row[0]) if row else 0.0

        return self.w.run(op)

    def all_resets(self) -> dict:
        def op(c: sqlite3.Connection):
            self._ensure_marks(c)
            return {r[0]: {"ts": r[1], "by": r[2], "reason": r[3]}
                    for r in c.execute("SELECT scope,ts,by,reason FROM reset_marks")}

        return self.w.run(op)

    # ---------------- 站点登录凭据（**按账号存**；注册时与 LLM key 一起保存，签到/重登要用）
    def _ensure_login_creds(self, c: sqlite3.Connection) -> None:
        c.execute("CREATE TABLE IF NOT EXISTS login_creds("
                  "site TEXT, email TEXT, password_hex TEXT, extra TEXT, updated REAL, "
                  "PRIMARY KEY(site, email))")

    def save_login_creds(self, site: str, email: str, password: str | None = None,
                         extra: dict | None = None) -> None:
        """保存一个**账号**的登录凭据（密码 hex 落盘；只在请求边界解码）。

        一个站点可以有多个账号 → 主键是 (site, email)。
        """
        pw_hex = ("hex:" + password.encode().hex()) if password else None

        def op(c: sqlite3.Connection):
            self._ensure_login_creds(c)
            c.execute("INSERT INTO login_creds(site,email,password_hex,extra,updated) VALUES(?,?,?,?,?) "
                      "ON CONFLICT(site,email) DO UPDATE SET "
                      "password_hex=COALESCE(excluded.password_hex,login_creds.password_hex),"
                      "extra=COALESCE(excluded.extra,login_creds.extra), updated=excluded.updated",
                      (site, email, pw_hex, json.dumps(extra, ensure_ascii=False) if extra else None,
                       time.time()))

        self.w.run(op)

    def login_creds(self, site: str) -> list[dict]:
        """该站点**所有账号**的登录凭据（签到要逐个账号签）。"""
        def op(c: sqlite3.Connection):
            self._ensure_login_creds(c)
            cur = c.execute("SELECT site,email,password_hex,extra,updated FROM login_creds "
                            "WHERE site=? ORDER BY email", (site,))
            out = []
            for row in cur.fetchall():
                pw = bytes.fromhex(row[2][4:]).decode() if row[2] and row[2].startswith("hex:") else row[2]
                out.append({"site": row[0], "email": row[1], "password": pw,
                            "extra": json.loads(row[3]) if row[3] else None, "updated": row[4]})
            return out

        return self.w.run(op)

    def all_login_creds(self) -> list[dict]:
        def op(c: sqlite3.Connection):
            self._ensure_login_creds(c)
            cur = c.execute("SELECT site,email,updated FROM login_creds ORDER BY site,email")
            return [{"site": r[0], "email": r[1], "updated": r[2]} for r in cur.fetchall()]

        return self.w.run(op)

    def credential_triple_stats(self, window_hours: float) -> list[dict]:
        """按 **(凭据, 协议, 模型)** 粒度统计（账号级禁用判据要用：要能看出「所有有数据的模型」各自的成功率）。

        `respect_reset`：恢复过（enable/mark_reset）的账号只统计恢复之后的事件。
        """
        cutoff = time.time() - window_hours * 3600
        marks = self.all_resets()

        def op(c: sqlite3.Connection):
            cur = c.execute(
                "SELECT credential_id, site, protocol, model, ts, ok FROM health_events "
                "WHERE credential_id IS NOT NULL AND ts>=? ORDER BY credential_id, protocol, model, ts",
                (cutoff,),
            )
            agg: dict[tuple, dict] = {}
            for cid, site, proto, model, ts, ok in cur.fetchall():
                # 恢复即清零：账号恢复点（cred:<id>）与站点恢复点（site:<host>）都要尊重
                reset = max((marks.get(f"cred:{cid}") or {}).get("ts", 0.0),
                            (marks.get(f"site:{site}") or {}).get("ts", 0.0))
                if ts < reset:
                    continue
                a = agg.setdefault((cid, site, proto, model),
                                   {"samples": 0, "ok": 0, "first_ts": ts, "last_ts": ts})
                a["samples"] += 1
                a["ok"] += int(ok)
                a["first_ts"] = min(a["first_ts"], ts)
                a["last_ts"] = max(a["last_ts"], ts)
            out = []
            for (cid, site, proto, model), a in agg.items():
                out.append({"credential_id": cid, "site": site, "protocol": proto, "model": model,
                            "samples": a["samples"], "ok": a["ok"],
                            "rate": a["ok"] / a["samples"], "first_ts": a["first_ts"],
                            "last_ts": a["last_ts"],
                            "span_hours": (a["last_ts"] - a["first_ts"]) / 3600.0})
            return out

        return self.w.run(op)

    def credential_stats(self, window_hours: float, respect_reset: bool = True) -> list[dict]:
        """每个凭据在窗口内的成功/失败统计 + 事件时间跨度（自动禁用判据用）。

        `respect_reset=True`：**恢复过（enable / mark_reset）的账号只统计恢复之后的事件**
        —— 用户要求「恢复时清零阈值统计，避免被重复禁用」。
        """
        cutoff = time.time() - window_hours * 3600
        marks = self.all_resets() if respect_reset else {}

        def op(c: sqlite3.Connection):
            cur = c.execute(
                "SELECT credential_id, site, ts, ok FROM health_events "
                "WHERE credential_id IS NOT NULL AND ts>=? ORDER BY credential_id, ts",
                (cutoff,),
            )
            agg: dict[tuple, dict] = {}
            for cid, site, ts, ok in cur.fetchall():
                reset = (marks.get(f"cred:{cid}") or {}).get("ts", 0.0)
                if ts < reset:
                    continue
                a = agg.setdefault((cid, site), {"samples": 0, "ok": 0, "first_ts": ts, "last_ts": ts})
                a["samples"] += 1
                a["ok"] += int(ok)
                a["first_ts"] = min(a["first_ts"], ts)
                a["last_ts"] = max(a["last_ts"], ts)
            out = []
            for (cid, site), a in agg.items():
                out.append({"credential_id": cid, "site": site, "samples": a["samples"], "ok": a["ok"],
                            "rate": (a["ok"] / a["samples"]) if a["samples"] else None,
                            "first_ts": a["first_ts"], "last_ts": a["last_ts"],
                            "span_hours": (a["last_ts"] - a["first_ts"]) / 3600.0})
            out.sort(key=lambda x: (x["site"], x["credential_id"]))
            return out

        return self.w.run(op)

    def enable_credential(self, cred_id: str, enabled: bool, by: str = "agent", reason: str = "") -> bool:
        """启用/禁用账号。**启用时自动写重置点清空阈值统计**（避免恢复后立刻被再禁）。"""
        if enabled:
            self.mark_reset(f"cred:{cred_id}", by=by, reason=reason or "账号恢复")

        def op(c: sqlite3.Connection) -> bool:
            cur = c.execute("UPDATE credentials SET enabled=?, updated=? WHERE id=?",
                            (1 if enabled else 0, time.time(), cred_id))
            return cur.rowcount > 0

        return self.w.run(op)

    def disabled_credentials(self) -> list[dict]:
        def op(c: sqlite3.Connection):
            cur = c.execute("SELECT id, site, label, added_by, updated FROM credentials WHERE enabled=0")
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

        return self.w.run(op)

    def health_keys(self) -> list[tuple[str, str, str]]:
        """健康库里实际存在的 (协议, 模型, 站点) 三元组（观测用；不要用站点声明的 models 代替）。"""

        def op(c: sqlite3.Connection):
            cur = c.execute("SELECT DISTINCT protocol, model, site FROM health_events ORDER BY site, protocol, model")
            return [tuple(r) for r in cur.fetchall()]

        return self.w.run(op)

    def prune_health(self, window_hours: float) -> int:
        cutoff = time.time() - window_hours * 3600

        def op(c: sqlite3.Connection) -> int:
            c.execute("DELETE FROM health_events WHERE ts < ?", (cutoff,))
            return c.total_changes

        return self.w.run(op)

    # ---------------- 禁用
    def ban(self, host: str, category: str, score: float | None, reason: str, note_path: str) -> None:
        def op(c: sqlite3.Connection):
            c.execute(
                "INSERT INTO bans(host,active,category,score,reason,note_path,created,released,released_by)"
                " VALUES(?,1,?,?,?,?,?,NULL,NULL) ON CONFLICT(host) DO UPDATE SET active=1,"
                "category=excluded.category,score=excluded.score,reason=excluded.reason,"
                "note_path=excluded.note_path,created=excluded.created,released=NULL,released_by=NULL",
                (host, category, score, reason, note_path, time.time()),
            )

        self.w.run(op)

    def unban(self, host: str, by: str) -> bool:
        """恢复站点。**同时写重置点**清空该站点的注册失败/不可用计数（避免立刻被再禁）。"""
        self.mark_reset(f"site:{host}", by=by, reason="站点恢复")

        def op(c: sqlite3.Connection) -> bool:
            cur = c.execute("UPDATE bans SET active=0, released=?, released_by=? WHERE host=? AND active=1",
                            (time.time(), by, host))
            return cur.rowcount > 0

        return self.w.run(op)

    def banned_hosts(self) -> dict[str, dict]:
        def op(c: sqlite3.Connection):
            cur = c.execute("SELECT host,active,category,score,reason,note_path,created,released,released_by FROM bans")
            cols = [d[0] for d in cur.description]
            return {r[0]: dict(zip(cols, r)) for r in cur.fetchall()}

        return self.w.run(op)

    def is_banned(self, host: str) -> bool:
        b = self.banned_hosts().get(host)
        return bool(b and b.get("active"))

    # ---------------- 采样计数（每站点每小时至少 1 次）
    def site_sample_stats(self, host: str, since_ts: float) -> int:
        def op(c: sqlite3.Connection):
            return c.execute("SELECT COUNT(*) FROM sample_log WHERE site=? AND ts>=?", (host, since_ts)).fetchone()[0]

        try:
            return self.w.run(op)
        except sqlite3.OperationalError:
            return 0

    # ---------------- (站点×模型) 主动测试禁用表（用户 2026-10-08 定案）
    def disabled_models(self) -> dict:
        """{(site, protocol, model): {...}} —— 被**主动 chat 测试**判失败、禁止路由的模型。

        用户定案：每小时对每站可用模型做 chat 测试，不通过 → 站点级禁止该模型路由；
        之后测试成功 → 自动恢复（删除该行）。
        """
        def op(c: sqlite3.Connection):
            try:
                cur = c.execute("SELECT site,protocol,model,reason,ts,by FROM model_disabled")
            except sqlite3.OperationalError:
                return {}
            out = {}
            for row in cur.fetchall():
                out[(row[0], row[1], row[2])] = {"site": row[0], "protocol": row[1], "model": row[2],
                                                 "reason": row[3], "ts": row[4], "by": row[5]}
            return out

        try:
            return self.w.run(op)
        except sqlite3.OperationalError:
            return {}

    def disabled_pairs(self) -> set:
        """{(site, model)} —— **跨协议视图**（用户 2026-10-08：禁用/恢复都按「站×模型」生效）。"""
        return {(s, m) for (s, _p, m) in self.disabled_models().keys()}

    def clear_model_disabled(self, site: str, model: str, protocol: str | None = None) -> None:
        """恢复 (站点, 模型) 的禁用行。

        protocol=None → **全部协议**（旧语义，兼容旧调用）；
        protocol="chat"/"responses"/"messages" → 只恢复该协议（用户 2026-10-10 定案：
        主动测试改成三协议都测后，结论也必须**按协议**生效，不能一个协议过了就全放行）。
        """
        def op(c: sqlite3.Connection):
            c.execute("CREATE TABLE IF NOT EXISTS model_disabled(site TEXT,protocol TEXT,model TEXT,"
                      "reason TEXT,ts REAL,by TEXT,PRIMARY KEY(site,protocol,model))")
            if protocol is None:
                c.execute("DELETE FROM model_disabled WHERE site=? AND model=?", (site, model))
            else:
                c.execute("DELETE FROM model_disabled WHERE site=? AND model=? AND protocol=?",
                          (site, model, protocol))

        self.w.run(op)

    def disabled_triples(self) -> set:
        """{(site, protocol, model)} —— 按协议的三元组视图（2026-10-10 三协议测试用）。"""
        return set(self.disabled_models().keys())

    def set_model_disabled(self, site: str, protocol: str, model: str, disabled: bool,
                           reason: str = "", by: str = "probe") -> None:
        """标记/解除 「(站点,协议,模型) 禁止路由」；disabled=False 即自动恢复。"""
        def op(c: sqlite3.Connection):
            c.execute("CREATE TABLE IF NOT EXISTS model_disabled(site TEXT,protocol TEXT,model TEXT,"
                      "reason TEXT,ts REAL,by TEXT,PRIMARY KEY(site,protocol,model))")
            if disabled:
                c.execute("INSERT INTO model_disabled(site,protocol,model,reason,ts,by) VALUES(?,?,?,?,?,?)"
                          " ON CONFLICT(site,protocol,model) DO UPDATE SET reason=excluded.reason,"
                          "ts=excluded.ts,by=excluded.by",
                          (site, protocol, model, reason, time.time(), by))
            else:
                c.execute("DELETE FROM model_disabled WHERE site=? AND protocol=? AND model=?",
                          (site, protocol, model))

        self.w.run(op)

    # ---------------- 响应链接聚合（2026-11-23 用户定案，替换 JEV 内容判定）
    def record_response_links(self, host: str, urls: list[str], window_seconds: float,
                              bucket_seconds: float = 3600.0, ts: float | None = None,
                              top_n: int = 5) -> dict:
        """记一次**成功响应** + 本条响应里出现的链接，返回窗口内最热链接与请求数。

        ★ 用户 2026-11-23 定案口径：**一次响应里同一个链接只记 1 次**（`urls` 内再去重一次），
          一次响应里的多个不同链接各记 1 次；分母 = 窗口内该站成功响应条数。
          判定式 `hits / (requests + smoothing) >= ratio` 由调用方（Gateway）计算。
        返回 `{"requests": n, "top": [(url, hits), ...], "window_seconds": w}`。
        """
        now = float(ts if ts is not None else time.time())
        bs = max(1.0, float(bucket_seconds))
        win = max(1.0, float(window_seconds))
        bucket = int(now // bs)
        first = int((now - win) // bs)
        uniq: list[str] = []
        seen: set[str] = set()
        for u in urls or ():
            if not u or u in seen:
                continue
            seen.add(u)
            uniq.append(u)

        def op(c: sqlite3.Connection) -> dict:
            c.execute("INSERT INTO resp_req_hour(host,bucket,n) VALUES(?,?,1)"
                      " ON CONFLICT(host,bucket) DO UPDATE SET n=n+1", (host, bucket))
            for u in uniq:
                c.execute("INSERT INTO resp_link_hour(host,bucket,url,n) VALUES(?,?,?,1)"
                          " ON CONFLICT(host,bucket,url) DO UPDATE SET n=n+1", (host, bucket, u))
            # 懒清理：每 200 次写清一次窗口外的桶（链接表按 URL 增长最快，别让磁盘重演）
            self._link_writes += 1
            if self._link_writes % 200 == 0:
                c.execute("DELETE FROM resp_link_hour WHERE bucket < ?", (first - 1,))
                c.execute("DELETE FROM resp_req_hour WHERE bucket < ?", (first - 1,))
            reqs = int(c.execute(
                "SELECT COALESCE(SUM(n),0) FROM resp_req_hour WHERE host=? AND bucket>=?",
                (host, first)).fetchone()[0])
            rows = c.execute(
                "SELECT url, SUM(n) AS s FROM resp_link_hour WHERE host=? AND bucket>=?"
                " GROUP BY url ORDER BY s DESC LIMIT ?",
                (host, first, int(top_n))).fetchall()
            return {"requests": reqs, "top": [(r[0], int(r[1])) for r in rows],
                    "window_seconds": win}

        return self.w.run(op)

    def jev_hits_since(self, host: str, since_ts: float) -> int:
        """最近窗口内该站的 **JEV 命中次数**（verdict ∈ gibberish/ad）。

        用户 2026-10-08 定案：10 分钟内命中 ≥3 次才禁站；**第 1 次命中后该站审核概率提到 100%**。
        """
        def op(c: sqlite3.Connection):
            try:
                return c.execute(
                    "SELECT COUNT(*) FROM sample_log WHERE site=? AND ts>=? AND verdict IN ('gibberish','ad')",
                    (host, since_ts)).fetchone()[0]
            except sqlite3.OperationalError:
                return 0

        try:
            return self.w.run(op)
        except sqlite3.OperationalError:
            return 0

    def log_sample(self, host: str, protocol: str, model: str, score: float | None,
                   verdict: str, audit_id: int | None) -> None:
        def op(c: sqlite3.Connection):
            c.execute("CREATE TABLE IF NOT EXISTS sample_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL,"
                      "site TEXT, protocol TEXT, model TEXT, score REAL, verdict TEXT, audit_id INTEGER)")
            c.execute("INSERT INTO sample_log(ts,site,protocol,model,score,verdict,audit_id) VALUES(?,?,?,?,?,?,?)",
                      (time.time(), host, protocol, model, score, verdict, audit_id))

        self.w.run(op)


# ---------------------------------------------------------------- 后端分派（postgres-base，2026-12-27）
# 语义：**只有规范状态库路径**（<repo>/state/health.db / audit.db）+ 存在 DSN 时才走 PostgreSQL。
# 其它路径（如脚本把 sqlite 拷到 /tmp 做实验再 Registry(copy)）仍走 sqlite → 不会误伤生产。
# 回滚：删掉 state/pg.dsn（或设 TAP_PG_DSN= 空）→ 立刻回到 sqlite。
_ROOT = Path(__file__).resolve().parent.parent
_DSN_FILE = _ROOT / "state" / "pg.dsn"
_CANON_DBS = {(_ROOT / "state" / "health.db").resolve(), (_ROOT / "state" / "audit.db").resolve()}


def pg_dsn_for(path) -> str | None:
    try:
        p = Path(path).resolve()
    except Exception:  # noqa: BLE001
        return None
    if p not in _CANON_DBS:
        return None
    dsn = (os.environ.get("TAP_PG_DSN") or "").strip()
    if not dsn and _DSN_FILE.exists():
        try:
            dsn = _DSN_FILE.read_text().strip()
        except Exception:  # noqa: BLE001
            dsn = ""
    return dsn or None


class AuditStore:
    def __new__(cls, path):
        dsn = pg_dsn_for(path)
        if dsn:
            from .pgstore import AuditStorePg
            return AuditStorePg(dsn)
        return AuditStoreSqlite(path)


class Registry:
    def __new__(cls, path):
        dsn = pg_dsn_for(path)
        if dsn:
            from .pgstore import RegistryPg
            return RegistryPg(dsn)
        return RegistrySqlite(path)
