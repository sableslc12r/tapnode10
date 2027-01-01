"""自动签到（用户 2026-10-07 要求）。

规则：
  - **站点有 `sites/<host>/checkin.py` 就自动签到**（没有就跳过，不空转）
  - 同一站点按 `checkin.interval_hours`（默认 24h，签到是每日制）最多签一次
  - 脚本**必须经 `tap/sitekit.py` 走 resin**（内部已强制），且用**短超时**（config.scripts）
  - 结果写台账（复用 `reg_events`，reason=`checkin_ok`/`checkin_failed`/`checkin_skipped`）
  - 连续失败达 `max_consecutive_failures` → 写通知告警（**不直接禁站**：签到失败多是站点侧小毛病）
  - 脚本约定退出码：0=签到成功；3=**跳过**（如缺登录凭据，不算失败）；其它=失败
"""
from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path

log = logging.getLogger("tap.checkin")

REASON_OK = "checkin_ok"
REASON_FAIL = "checkin_failed"
REASON_SKIP = "checkin_skipped"


def last_checkin_ts(ledger, site: str) -> float:
    """上次签到「尝试」时间（成功/失败都算，避免刷）。"""

    def op(c):
        row = c.execute("SELECT MAX(ts) FROM reg_events WHERE site=? AND reason IN (?,?,?)",
                        (site, REASON_OK, REASON_FAIL, REASON_SKIP)).fetchone()
        return float(row[0]) if row and row[0] else 0.0

    return ledger.reg.w.run(op)


def consecutive_failures(ledger, site: str) -> int:
    """最近连续「签到失败」次数（成功/跳过会打断计数）。"""
    ev = ledger._events(site)
    n = 0
    for _ts, _ok, reason, _cid, _d in ev:          # 倒序
        if reason == REASON_OK or reason == REASON_SKIP:
            break
        if reason == REASON_FAIL:
            n += 1
    return n


async def _run_checkin(root: Path, host: str, timeout: float) -> tuple[int, str]:
    script = root / "sites" / host / "checkin.py"
    if not script.exists():
        return 3, "no_checkin_script"
    proc = await asyncio.create_subprocess_exec(
        "python3", str(script), cwd=str(root),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return 1, f"timeout after {timeout}s"
    tail = (out or b"").decode("utf-8", "replace")[-900:]
    return int(proc.returncode or 0), tail


async def run_cycle(reg, cfg: dict, root: Path, notices, ledger,
                    only_site: str | None = None, force: bool = False) -> list[dict]:
    ck = cfg.get("checkin") or {}
    if not ck.get("enabled"):
        return []
    interval = float(ck.get("interval_hours", 24)) * 3600
    timeout = float((cfg.get("scripts") or {}).get("read_timeout_seconds", 20)) * 6   # 脚本整体上限
    banned = {h for h, b in reg.banned_hosts().items() if b.get("active")}
    actions: list[dict] = []
    for site in reg.list_sites():
        host = site["host"]
        if only_site and host != only_site:
            continue
        if host in banned:
            continue
        if not (root / "sites" / host / "checkin.py").exists():
            continue
        last = last_checkin_ts(ledger, host)
        if not force and last and (time.time() - last) < interval:
            actions.append({"site": host, "skipped": "interval",
                            "next_in_h": round((interval - (time.time() - last)) / 3600, 1)})
            continue
        rc, tail = await _run_checkin(root, host, timeout)
        if rc == 3:
            ledger.record(host, True, REASON_SKIP, detail=tail)
            actions.append({"site": host, "result": "skipped", "detail": tail[-160:]})
            continue
        ok = rc == 0
        ledger.record(host, ok, REASON_OK if ok else REASON_FAIL, detail=tail)
        actions.append({"site": host, "result": REASON_OK if ok else REASON_FAIL, "rc": rc,
                        "detail": tail[-200:]})
        if not ok:
            n = consecutive_failures(ledger, host)
            log.warning("checkin failed site=%s rc=%s consec=%s", host, rc, n)
            if n >= int(ck.get("max_consecutive_failures", 3)):
                notices.post("checkin_failed", f"签到连续失败：{host}（{n} 次）",
                             site=host,
                             body=(f"连续 {n} 次签到失败（脚本退出码 {rc}）。签到失败通常不是致命问题，"
                                   "但连续失败说明站点侧签到口变了或登录态失效，需要有人看一眼。"),
                             evidence={"site": host, "consecutive": n, "rc": rc, "tail": tail[-600:],
                                       "script": f"sites/{host}/checkin.py"},
                             actions=[
                                 "读 tail 判断是登录态失效（需重新注册/登录）还是签到端点改名",
                                 f"改 `sites/{host}/checkin.py` 后用 `POST /admin/checkin/run?site={host}&force=1` 复测",
                                 "站点侧已停签到 → 删掉该站 checkin.py（框架会自动跳过）",
                             ])
    return actions
