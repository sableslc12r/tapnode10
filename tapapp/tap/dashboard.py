"""只读可视化面板（管理员用；**只绑 Tailscale**）。

用户 2026-10-15 要求：管理员访问能看到站点列表、每个模型、L1 协议探测情况、
L2 指纹探测情况、最近的 100 个请求，以及其他可视化。

设计取舍（都是为了不动生产）
- **只读**：`health.db` / `audit.db` 一律用 `file:...?mode=ro` URI 打开 → 绝不写，
  不破坏框架「每库单写者线程」的约束；
- **独立 systemd 单元**（`tap-dashboard.service`），**不并入 `run.py`** → 面板代码出错
  不会影响正在服务客户端的框架进程（风险隔离）；
- **只绑 Tailscale**（默认 `100.64.0.8:19115`）→ 公网/eth0 不可达；
- 复用项目自身代码（`tap.modelvalue`）算模型价值，不重复实现公式；
- 运行态（站点/凭据/被禁/出口）优先读框架自己的 `/healthz`（环回，只读）。

启动：`python3 -m tap.dashboard`（systemd 单元 `tap-dashboard.service`）
鉴权：`Authorization: Bearer <state/client_token.txt>`，或页面 `?token=<同值>`。
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATE = ROOT / "state"
LOGS = ROOT / "logs"
UI_FILE = Path(__file__).resolve().parent / "dashboard_ui.html"

log = logging.getLogger("tap.dashboard")

# ------------------------------------------------------------------ 只读取数
# 2026-12-27：状态库切 PostgreSQL（共享库，见 state/pg.dsn）——dashboard 原来只读 sqlite 文件，
# 切库后那是**冻结快照**（会得到过期数字）。现在：有 pg.dsn → 读 PG；没有 → 回退 sqlite（rollback 路径）。

def _pg_dsn() -> str:
    p = STATE / "pg.dsn"
    return p.read_text(encoding="utf-8").strip() if p.exists() else ""


def _pg_rows(sql: str, args: tuple = ()) -> list[dict]:
    import psycopg
    from psycopg.rows import dict_row

    from .pgstore import _qs
    with psycopg.connect(_pg_dsn(), row_factory=dict_row) as c:
        cur = c.execute(_qs(sql), args)
        cols = [d.name for d in (cur.description or [])]
        return [dict(zip(cols, r.values())) for r in cur.fetchall()]


def _ro(path: Path) -> sqlite3.Connection:
    """只读连接（绝不写；URI mode=ro 会在库不存在时报错，属期望行为）。"""
    return sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=5.0)


def _rows(db: str, sql: str, args: tuple = ()) -> list[dict]:
    if _pg_dsn():
        try:
            return _pg_rows(sql, args)
        except Exception as e:  # noqa: BLE001
            log.warning("PG 查询失败 %s: %s", db, e)
            return []
    path = STATE / db
    try:
        c = _ro(path)
    except sqlite3.Error:
        return []
    try:
        cur = c.execute(sql, args)
        cols = [d[0] for d in (cur.description or [])]
        return [dict(zip(cols, r)) for r in cur.fetchall()]
    except sqlite3.Error as e:  # noqa: BLE001
        log.warning("查询失败 %s: %s", db, e)
        return []
    finally:
        c.close()


def _scalar(db: str, sql: str, args: tuple = (), default=0):
    r = _rows(db, sql, args)
    if not r:
        return default
    return list(r[0].values())[0]


def _jload(v, default):
    if v in (None, ""):
        return default
    if isinstance(v, (dict, list)):
        return v
    try:
        return json.loads(v)
    except Exception:  # noqa: BLE001
        return default


# ------------------------------------------------------------------ 运行态（框架 /healthz）

def _token() -> str:
    try:
        return (STATE / "client_token.txt").read_text().strip()
    except Exception:  # noqa: BLE001
        try:
            import yaml
            cfg = yaml.safe_load((ROOT / "config.yaml").read_text()) or {}
            return str((cfg.get("server") or {}).get("auth_token_hex") or "").strip()
        except Exception:  # noqa: BLE001
            return ""


async def _framework_healthz(timeout: float = 4.0) -> dict:
    """读框架自己的环回 `/healthz`（唯一权威的运行时视图）。"""
    try:
        import aiohttp
        tok = _token()
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as s:
            async with s.get("http://127.0.0.1:19113/healthz",
                             headers={"Authorization": "Bearer %s" % tok}) as r:
                if r.status != 200:
                    return {"reachable": False, "http": r.status}
                d = await r.json()
                d["reachable"] = True
                return d
    except Exception as e:  # noqa: BLE001
        return {"reachable": False, "error": "%s: %s" % (type(e).__name__, str(e)[:120])}


async def _framework_get(path: str, timeout: float = 8.0) -> dict:
    """读框架的环回 admin API（只读）。账号健康度必须走它 —— `/admin/accounts` 已套用
    「恢复即清零」的重置点逻辑，直接读 `health_events` 会给被 recover 过的账号算错率。"""
    try:
        import aiohttp
        tok = _token()
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout)) as s:
            async with s.get("http://127.0.0.1:19113" + path,
                             headers={"Authorization": "Bearer %s" % tok}) as r:
                if r.status != 200:
                    return {"error": "http %d" % r.status}
                return await r.json()
    except Exception as e:  # noqa: BLE001
        return {"error": "%s: %s" % (type(e).__name__, str(e)[:120])}


def _units() -> list[dict]:
    """5 个常驻单元的状态（subprocess，短超时）。"""
    names = ["tap-framework", "tap-tunnel", "tap-suricata", "tap-egress-verdict"]   # 2026-12-27: tap-jev 已停用删除
    out = []
    for n in names:
        try:
            import subprocess
            r = subprocess.run(["systemctl", "is-active", n], capture_output=True,
                               text=True, timeout=4)
            out.append({"unit": n, "state": (r.stdout or "").strip() or "unknown"})
        except Exception:  # noqa: BLE001
            out.append({"unit": n, "state": "unknown"})
    return out


# ------------------------------------------------------------------ 日志解析（L1/L2 最近一轮）

_LOG_TAIL = {"ts": 0.0, "data": ""}


def _log_tail(max_bytes: int = 3_000_000) -> str:
    """读日志尾部（带 5s 缓存）—— L1/L2 的「本轮 tested/disabled」只存在于日志里。"""
    now = time.time()
    if now - _LOG_TAIL["ts"] < 5 and _LOG_TAIL["data"]:
        return _LOG_TAIL["data"]
    p = LOGS / "framework.log"
    try:
        size = p.stat().st_size
        with p.open("rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
            _LOG_TAIL["data"] = f.read().decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        _LOG_TAIL["data"] = ""
    _LOG_TAIL["ts"] = now
    return _LOG_TAIL["data"]


_RE_L1 = re.compile(r"^(\S+ \S+) INFO tap\.modelprobe modelprobe (\S+): tested=(\d+) disabled=(\[[^\]]*\]) restored=(\[[^\]]*\])")


def _l1_last_round() -> dict:
    """每个站点**最近一次** modelprobe 结果是/禁了/恢复了几个。"""
    per: dict[str, dict] = {}
    for ln in _log_tail().splitlines():
        m = _RE_L1.match(ln)
        if not m:
            continue
        ts, host, tested, dis, res = m.groups()
        per[host] = {"ts": ts, "tested": int(tested),
                     "disabled": _jload(dis.replace("'", '"'), []),
                     "restored": _jload(res.replace("'", '"'), [])}
    return per


_RE_L2 = re.compile(r"^(\S+ \S+) INFO tap\.modelprobe trace_all 完成：目标 (\d+)，confident (\d+)，inconclusive (\d+)"
                    r"（其中 low_conf (\d+) / 无票 (\d+) / no_answer (\d+)），unstable (\d+)，健康事件 (\d+)"
                    r"（未到期跳过 (\d+)）")


def _l2_rounds(limit: int = 30) -> list[dict]:
    out = []
    for ln in _log_tail().splitlines():
        m = _RE_L2.match(ln)
        if m:
            ts, tgt, conf, inc, low, novote, noans, unst, he, skip = m.groups()
            out.append({"ts": ts, "targets": int(tgt), "confident": int(conf),
                        "low_conf": int(low), "no_vote": int(novote), "no_answer": int(noans),
                        "unstable": int(unst), "health_events": int(he), "skipped_not_due": int(skip)})
    return out[-limit:]


_RE_L2_ONE = re.compile(r"^(\S+ \S+) INFO tap\.modelprobe trace ([✓·~]) (\S+)/(\S+)/(\S+)")
_RE_EGRESS = re.compile(r"^(\S+ \S+) (INFO|WARNING) tap\.egress")


def _l2_targets(limit: int = 60) -> list[dict]:
    out = []
    for ln in _log_tail().splitlines():
        m = _RE_L2_ONE.match(ln)
        if not m:
            continue
        ts, mark, host, model, proto = m.groups()
        kind = {"✓": "confident", "·": "low_conf", "~": "unstable"}.get(mark, "?")
        out.append({"ts": ts, "kind": kind, "host": host, "model": model, "protocol": proto})
    return out[-limit:]


# ------------------------------------------------------------------ 各 API 的数据组装

def api_overview() -> dict:
    now = time.time()
    r24 = (now - 86400,)
    fps = _rows("health.db", "select site,model,protocol,fp from trace_fp where fp is not null and fp<>''")
    ident = _scalar("health.db", "select count(*) from model_identity")
    he = _rows("health.db", "select category,count(*) n from health_events where ts>? group by category order by n desc", r24)
    return {
        "ts": now,
        "db_sites": _scalar("health.db", "select count(*) from sites"),
        "db_creds_enabled": _scalar("health.db", "select count(*) from credentials where enabled=1"),
        "db_creds": _scalar("health.db", "select count(*) from credentials"),
        "db_banned": _scalar("health.db", "select count(*) from bans where active=1"),
        "db_model_disabled": _scalar("health.db", "select count(*) from model_disabled"),
        "db_trace_targets": _scalar("health.db", "select count(*) from trace_schedule"),
        "db_trace_fp": len(fps),
        "db_fp_now": sum(1 for f in fps if (f.get("fp") or "").strip()),
        "db_identity": ident,
        "db_fp_hist": _scalar("health.db", "select count(*) from trace_fp_hist"),
        "db_health_events_24h": sum(x["n"] for x in he),
        "db_audit": _scalar("audit.db", "select count(*) from audit"),
        "health_by_category_24h": he,
        "units": _units(),
    }


def api_sites() -> dict:
    sites = _rows("health.db", "select host,base_url,home_url,protocols,endpoints,models,auth_style,"
                              "instance,created,updated,notes from sites order by host")
    creds = _rows("health.db", "select site, enabled, count(*) n from credentials group by site, enabled")
    disabled = _rows("health.db", "select site, protocol, model, reason, ts, by from model_disabled")
    bans = {b["host"]: b for b in _rows("health.db", "select * from bans where active=1")}
    fps = {(f["site"], f["model"], f["protocol"]) for f in
           _rows("health.db", "select site,model,protocol,fp from trace_fp where fp is not null and fp<>''")}
    sched = {(s["site"], s["model"], s["protocol"]): s for s in
             _rows("health.db", "select site,model,protocol,next_ts,last_ts,last_ok,last_detail,fails from trace_schedule")}
    l1 = _l1_last_round()
    dmap: dict[str, set] = {}
    for d in disabled:
        dmap.setdefault(d["site"], set()).add((d["protocol"], d["model"]))
    cmap: dict[str, dict] = {}
    for c in creds:
        e = cmap.setdefault(c["site"], {"enabled": 0, "disabled": 0})
        if c["enabled"]:
            e["enabled"] += c["n"]
        else:
            e["disabled"] += c["n"]
    out = []
    for s in sites:
        host = s["host"]
        prots = [p for p, on in (_jload(s["protocols"], {}) or {}).items() if on]
        models = _jload(s["models"], []) or []
        pairs = [(p, m) for p in prots for m in models if m != "*"]
        dis = dmap.get(host, set())
        fp_n = sum(1 for (p, m) in pairs if (host, m, p) in fps)
        tgt = [v for k, v in sched.items() if k[0] == host]
        out.append({
            "host": host, "base_url": s["base_url"], "instance": s.get("instance") or "A",
            "protocols": prots, "models": len(models),
            "creds_enabled": cmap.get(host, {}).get("enabled", 0),
            "creds_disabled": cmap.get(host, {}).get("disabled", 0),
            "banned": host in bans,
            "ban_reason": (bans.get(host) or {}).get("reason", ""),
            "ban_category": (bans.get(host) or {}).get("category", ""),
            "l1_disabled_pairs": len(dis),
            "l2_pairs_total": len(pairs), "l2_fp": fp_n,
            "l2_targets": len(tgt),
            "l2_fails_max": max([t["fails"] for t in tgt] or [0]),
            "l1_last": l1.get(host, {}),
            "notes": (s.get("notes") or "")[:120],
            "updated": s.get("updated"),
        })
    out.sort(key=lambda x: (not x["banned"], -x["creds_enabled"], x["host"]))
    return {"sites": out, "ts": time.time()}


def api_models() -> dict:
    sites = {s["host"]: s for s in _rows("health.db", "select * from sites")}
    bans = {b["host"] for b in _rows("health.db", "select host from bans where active=1")}
    dis = {(d["site"], d["protocol"], d["model"]): d for d in
           _rows("health.db", "select site,protocol,model,reason,ts,by from model_disabled")}
    fps = {(f["site"], f["model"], f["protocol"]): f for f in
           _rows("health.db", "select site,model,protocol,fp,prob,best_id,valid,ts from trace_fp")}
    idents = {(i["site"], i["model"], i["protocol"]): i for i in
              _rows("health.db", "select site,model,protocol,identity,prob,valid_numbers,method,traced_at from model_identity")}
    sched = {(s["site"], s["model"], s["protocol"]): s for s in
             _rows("health.db", "select site,model,protocol,next_ts,last_ts,last_ok,last_detail,fails from trace_schedule")}
    creds_on: dict[str, int] = {}
    for c in _rows("health.db", "select site,count(*) n from credentials where enabled=1 group by site"):
        creds_on[c["site"]] = c["n"]
    rows = []
    now = time.time()
    for host, s in sites.items():
        prots = [p for p, on in (_jload(s["protocols"], {}) or {}).items() if on]
        for m in (_jload(s["models"], []) or []):
            if m == "*":
                continue
            for p in prots:
                d = dis.get((host, p, m))
                f = fps.get((host, m, p)) or {}
                i = idents.get((host, m, p)) or {}
                sc = sched.get((host, m, p)) or {}
                fp = (f.get("fp") or "").strip()
                exposed = bool(fp) and not d and host not in bans
                rows.append({
                    "host": host, "protocol": p, "model": m,
                    "l1": "disabled" if d else "ok",
                    "l1_reason": (d or {}).get("reason", ""), "l1_ts": (d or {}).get("ts"),
                    "l1_by": (d or {}).get("by", ""),
                    "fp": fp, "fp_prob": f.get("prob"), "fp_valid": f.get("valid"),
                    "fp_best_id": f.get("best_id", ""),
                    "identity": i.get("identity", ""), "identity_prob": i.get("prob"),
                    "l2_detail": sc.get("last_detail", ""), "l2_fails": sc.get("fails"),
                    "l2_next_in": (round((sc.get("next_ts") or 0) - now) if sc.get("next_ts") else None),
                    "exposed": exposed,
                    "banned": host in bans, "creds_enabled": creds_on.get(host, 0),
                })
    return {"rows": rows, "ts": now,
            "exposed_count": sum(1 for r in rows if r["exposed"]),
            "rows_count": len(rows)}


def api_l1() -> dict:
    r24 = (time.time() - 86400,)
    return {
        "by_category_24h": _rows("health.db",
                                 "select category,ok,count(*) n from health_events where ts>? "
                                 "group by category,ok order by n desc", r24),
        "by_site_24h": _rows("health.db",
                             "select site,count(*) n, sum(case when ok=1 then 1 else 0 end) ok_n "
                             "from health_events where ts>? group by site order by n desc limit 60", r24),
        "disabled": _rows("health.db",
                          "select site,protocol,model,reason,ts,by from model_disabled order by ts desc limit 400"),
        "disabled_by_reason": _rows("health.db",
                                    "select reason,count(*) n from model_disabled group by reason order by n desc limit 40"),
        "last_round": _l1_last_round(),
        "recent_events": _rows("health.db",
                               "select ts,site,protocol,model,ok,category,latency_ms from health_events "
                               "order by ts desc limit 100"),
        "ts": time.time(),
    }


def api_l2() -> dict:
    now = time.time()
    fps = _rows("health.db", "select site,model,protocol,fp,prob,best_id,valid,ts from trace_fp "
                             "where fp is not null and fp<>'' order by fp,site")
    sched = _rows("health.db", "select last_detail,count(*) n from trace_schedule group by last_detail order by n desc")
    fails = _rows("health.db",
                  "select case when fails=0 then '0' when fails<5 then '1-4' when fails<10 then '5-9' "
                  "else '10+' end b,count(*) n from trace_schedule group by b")
    hist = _rows("health.db", "select ts,site,model,protocol,prob,best_id,valid from trace_fp_hist order by ts desc limit 200")
    if _pg_dsn():   # PostgreSQL 没有 strftime(...,'unixepoch')
        hist_by_hour = _rows("health.db",
                             "select to_char(to_timestamp(ts),'MM-DD HH24') h,count(*) n "
                             "from trace_fp_hist group by 1 order by 1")
    else:
        hist_by_hour = _rows("health.db",
                             "select strftime('%m-%d %H',ts,'unixepoch') h,count(*) n from trace_fp_hist group by h order by h")
    target_state = _rows("health.db",
                         "select site,model,protocol,next_ts,last_ts,last_ok,last_detail,fails "
                         "from trace_schedule order by fails desc limit 300")
    return {
        "fp_rows": fps, "fp_count": len(fps),
        "clusters": _rows("health.db", "select fp,count(*) n from trace_fp where fp<>'' group by fp order by fp"),
        "schedule_by_detail": sched, "schedule_fails": fails,
        "targets": _scalar("health.db", "select count(*) from trace_schedule"),
        "hist_recent": hist, "hist_by_hour": hist_by_hour,
        "identities": _rows("health.db", "select site,model,protocol,identity,prob,valid_numbers,method,traced_at "
                                         "from model_identity order by prob desc"),
        "target_state": target_state,
        "rounds": _l2_rounds(),
        "target_log": _l2_targets(),
        "next_due_in": _rows("health.db",
                             "select site,model,protocol,next_ts,last_detail,fails from trace_schedule "
                             "where next_ts>? order by next_ts asc limit 60", (now,)),
        "ts": now,
    }


def api_requests(limit: int = 100) -> dict:
    limit = max(1, min(int(limit or 100), 500))
    rows = _rows("audit.db",
                 "select id,ts,req_id,protocol,model,site,credential_id,stream,http_status,category,"
                 "latency_ms,sampled,sample_verdict,sample_score,error,"
                 "length(coalesce(upstream_response,'')) resp_chars "
                 "from audit order by id desc limit ?", (limit,))
    return {"rows": rows, "count": len(rows), "ts": time.time(),
            "by_status": _rows("audit.db",
                               "select http_status,category,count(*) n from audit group by http_status,category order by n desc limit 30")}


def api_request_detail(rid: int) -> dict:
    r = _rows("audit.db", "select * from audit where id=?", (int(rid),))
    return {"row": r[0] if r else None}


def api_misc() -> dict:
    bans = _rows("health.db", "select host,active,category,score,reason,created,released from bans order by created desc limit 60")
    notices = []
    nd = ROOT / "notes" / "notices"
    if nd.is_dir():
        try:
            files = sorted(nd.glob("*.md"), key=lambda p: p.stat().st_mtime, reverse=True)[:40]
            for p in files:
                notices.append({"file": p.name, "ts": p.stat().st_mtime,
                                "title": (p.read_text(errors="replace").splitlines() or [""])[0][:140]})
        except Exception:  # noqa: BLE001
            pass
    top = []
    try:
        from tap.modelvalue import value
        for s in _rows("health.db", "select host,models from sites"):
            for m in (_jload(s["models"], []) or []):
                if m == "*":
                    continue
                try:
                    top.append({"host": s["host"], "model": m, "value": float(value(m))})
                except Exception:  # noqa: BLE001
                    continue
        top.sort(key=lambda x: -x["value"])
        top = top[:25]
    except Exception as e:  # noqa: BLE001
        log.warning("模型价值不可用: %s", e)
    return {"bans": bans, "notices": notices, "modelvalue_top": top,
            "reg_events": _rows("health.db", "select ts,site,ok,reason,detail from reg_events order by ts desc limit 60"),
            "sample_log": _rows("health.db", "select ts,site,protocol,model,score,verdict from sample_log order by ts desc limit 60"),
            "ts": time.time()}


async def api_accounts() -> dict:
    """账号健康度 + 启用/禁用 + 站点总 L1 健康度（全部来自框架自身的权威聚合）。"""
    acc = await _framework_get("/admin/accounts", timeout=12.0)
    st = await _framework_get("/stats", timeout=12.0)
    health = st.get("health") or []
    accounts = acc.get("credentials") or []

    # 站点总 L1 健康度：把该站所有 (协议×模型) 三元组按 samples 加权
    agg: dict[str, dict] = {}
    for h in health:
        a = agg.setdefault(h["site"], {"n": 0, "ok": 0.0, "best": 0.0, "triples": 0, "ok_n": 0})
        n = int(h.get("samples") or 0)
        a["n"] += n
        a["ok"] += float(h.get("rate") or 0.0) * n
        a["best"] = max(a["best"], float(h.get("rate") or 0.0))
        a["ok_n"] += n if (h.get("rate") or 0) > 0 else 0
        a["triples"] += 1
    cagg: dict[str, dict] = {}
    for c in accounts:
        e = cagg.setdefault(c["site"], {"creds_enabled": 0, "creds_disabled": 0,
                                        "best_cred_rate": 0.0, "cred_samples": 0, "creds": 0})
        if c.get("enabled"):
            e["creds_enabled"] += 1
        else:
            e["creds_disabled"] += 1
        e["creds"] += 1
        e["best_cred_rate"] = max(e["best_cred_rate"], float(c.get("rate") or 0.0))
        e["cred_samples"] += int(c.get("samples") or 0)
    sites = []
    for host in set(list(agg) + list(cagg)):
        a = agg.get(host, {"n": 0, "ok": 0.0, "best": 0.0, "triples": 0})
        c = cagg.get(host, {"creds_enabled": 0, "creds_disabled": 0, "best_cred_rate": 0.0,
                            "cred_samples": 0, "creds": 0})
        sites.append({"host": host, "triples": a["triples"],
                      "l1_rate": (a["ok"] / a["n"]) if a["n"] else None,
                      "l1_samples": a["n"], "l1_best_triple": a["best"], **c})
    sites.sort(key=lambda x: (x["l1_rate"] if x["l1_rate"] is not None else -1), )
    return {"error": acc.get("error") or st.get("error") or "",
            "window_hours": acc.get("window_hours") or st.get("window_hours"),
            "count": acc.get("count"), "accounts": accounts, "triples": health, "sites": sites,
            "would_disable_now": acc.get("would_disable_now") or [],
            "would_ban_sites_now": acc.get("would_ban_sites_now") or [],
            "disabled": acc.get("disabled") or [],
            "ts": time.time()}


# ------------------------------------------------------------------ HTTP

def build_app(host: str, port: int, extra_hosts=()):
    from aiohttp import web

    TOKEN = _token()

    def _json(data, status: int = 200):
        """JSON 响应 + gzip（`/api/models` 原始 ~940KB → 压缩后几十 KB，
        面板每 10s 轮询一次，不压缩太浪费 Tailscale 带宽）。"""
        r = web.json_response(data, status=status)
        try:
            r.enable_compression()
        except Exception:  # noqa: BLE001
            pass
        return r

    def _authed(request) -> bool:
        if not TOKEN:
            return True                      # 未配置 token（异常态）→ 不锁死自己
        h = request.headers.get("Authorization") or ""
        if h.startswith("Bearer ") and h[7:].strip() == TOKEN:
            return True
        return (request.query.get("token") or "").strip() == TOKEN

    def _guard(fn):
        def wrap(request):
            if not _authed(request):
                return web.json_response({"error": "unauthorized"}, status=401)
            try:
                return _json(fn(request))
            except Exception as e:  # noqa: BLE001
                log.warning("handler %s 失败: %s", fn.__name__, e)
                return _json({"error": "%s: %s" % (type(e).__name__, str(e)[:200])}, status=500)
        return wrap

    def _aguard(fn):
        async def wrap(request):
            if not _authed(request):
                return web.json_response({"error": "unauthorized"}, status=401)
            try:
                return _json(await fn(request))
            except Exception as e:  # noqa: BLE001
                log.warning("handler %s 失败: %s", getattr(fn, "__name__", "?"), e)
                return _json({"error": "%s: %s" % (type(e).__name__, str(e)[:200])}, status=500)
        return wrap

    async def index(request):
        if not _authed(request):
            return web.Response(text="<html><body style='font-family:system-ui;padding:40px'>"
                                     "<h3>需要 token</h3><p>用 <code>/?token=&lt;state/client_token.txt 的内容&gt;</code> 访问。</p>"
                                     "</body></html>", content_type="text/html")
        try:
            html = UI_FILE.read_text(encoding="utf-8")
        except Exception as e:  # noqa: BLE001
            return web.Response(text="UI 文件缺失: %s" % e, status=500)
        return web.Response(text=html, content_type="text/html")

    async def api_overview_async(request):
        if not _authed(request):
            return web.json_response({"error": "unauthorized"}, status=401)
        d = await asyncio.to_thread(api_overview)
        d["framework"] = await _framework_healthz()
        d["server"] = {"host": host, "port": port,
                       "hosts": [host] + [h for h in extra_hosts if h]}
        return _json(d)

    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/api/overview", api_overview_async)
    app.router.add_get("/api/sites", _guard(lambda r: api_sites()))
    app.router.add_get("/api/models", _guard(lambda r: api_models()))
    app.router.add_get("/api/l1", _guard(lambda r: api_l1()))
    app.router.add_get("/api/l2", _guard(lambda r: api_l2()))
    app.router.add_get("/api/requests", _guard(lambda r: api_requests(r.query.get("limit", 100))))
    app.router.add_get("/api/request/{rid}", _guard(lambda r: api_request_detail(int(r.match_info["rid"]))))
    app.router.add_get("/api/misc", _guard(lambda r: api_misc()))
    app.router.add_get("/api/accounts", _aguard(lambda r: api_accounts()))
    app.router.add_get("/healthz", lambda r: web.json_response({"ok": True, "service": "tap-dashboard"}))
    return app


def main() -> int:
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        import yaml
        cfg = yaml.safe_load((ROOT / "config.yaml").read_text()) or {}
    except Exception:  # noqa: BLE001
        cfg = {}
    dcfg = cfg.get("dashboard") or {}
    host = str(dcfg.get("host") or "100.64.0.8")
    port = int(dcfg.get("port") or 19115)
    # ★ 2026-11-02：面板除主监听（Tailscale）外，额外绑内网地址（wireguard）。
    #   公网 eth0 永不监听；额外地址尽力绑定，失败不影响主监听。
    extra_hosts = [str(h).strip() for h in (dcfg.get("extra_hosts") or [])
                   if str(h).strip() and str(h).strip() != host]
    if not str(dcfg.get("enabled", True)).lower() in ("1", "true", "yes", "on"):
        log.info("dashboard.enabled=false → 不启动")
        return 0
    if not _token():
        log.warning("未取到 token（state/client_token.txt 与 config.server.auth_token_hex 都读不到）→ 面板将不鉴权")

    from aiohttp import web
    app = build_app(host, port, extra_hosts)

    extra_tasks: list = []

    async def bind_extra(runner_, h: str, p: int) -> None:
        """给内网地址加一个监听 socket（同一 app / 同一 token），失败不影响主监听。"""
        delay, i = 5.0, 0
        while True:
            try:
                s = web.TCPSite(runner_, h, p)
                await s.start()
                log.info("dashboard 内网额外监听就绪：http://%s:%d/（第 %d 次尝试）", h, p, i + 1)
                return
            except OSError as e:
                i += 1
                log.warning("dashboard 绑定 %s:%d 失败（第 %d 次，%s）→ %.0fs 后重试", h, p, i, e, delay)
                await asyncio.sleep(delay)
                delay = min(delay * 2, 60.0)

    async def run():
        # Tailscale 地址可能晚于本服务出现 → 重试绑定（最多 ~2 分钟）
        last = None
        for i in range(24):
            try:
                runner = web.AppRunner(app)
                await runner.setup()
                site = web.TCPSite(runner, host, port)
                await site.start()
                log.info("dashboard 已启动：http://%s:%d/（绑 %s；token=%s…）",
                         host, port, ",".join([host] + extra_hosts), _token()[:8])
                for h in extra_hosts:
                    extra_tasks.append(asyncio.create_task(bind_extra(runner, h, port)))
                return runner
            except OSError as e:
                last = e
                log.warning("绑定 %s:%d 失败（第 %d 次，%s）→ 5s 后重试", host, port, i + 1, e)
                await asyncio.sleep(5)
        raise SystemExit("无法绑定 %s:%d ：%s" % (host, port, last))

    async def forever():
        runner = await run()
        try:
            while True:
                await asyncio.sleep(3600)
        finally:
            for t in extra_tasks:
                t.cancel()
            await runner.cleanup()

    try:
        asyncio.run(forever())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
