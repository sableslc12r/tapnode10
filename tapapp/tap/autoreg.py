"""自动补号 + 熔断（用户 2026-10-07 需求）。

规则：
  1. **站点内被禁账号数 ≥ `disabled_threshold`**（或可用账号为 0）→ 触发**自动注册**新账号
     （跑该站点的 `sites/<host>/register.py`，脚本按规条经 resin 注册，成功后把 key 落
     `state/_newkeys/`；本模块负责入库 + 立刻验活）。
  2. **连续注册失败 ≥ `failure_threshold`（默认 10）** → **禁用整个站点**（与 JEV 判定不合格同等待遇）
     + 写笔记本 + **写通知给 Agent**。
  3. **新注册账号立刻无法调用**累计 ≥ `failure_threshold` → 同样禁用整个站点 + 通知。
  4. 恢复：`DELETE /admin/unban/{host}`（站点）/ `POST /admin/accounts/{id}/enable`（账号）
     —— 两者都会**写重置点清零阈值统计**，避免被反复禁用。

事件台账：`reg_events(id, ts, site, ok, reason, credential_id)`（health.db 内，惰性建表）。
计数与重置：`site:<host>` 重置点之后的事件才计入。
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
from pathlib import Path

import httpx

from . import sitecaps

log = logging.getLogger("tap.autoreg")

REASON_FAIL = "register_failed"
REASON_UNUSABLE = "new_account_unusable"
REASON_OK = "register_ok"
REASON_INCONCLUSIVE = "verify_inconclusive"   # 传输层抖动，无法判定（不算不可用）
# ★ 2026-11-03（r-boom）：402 = 站点明确回答「余额/额度耗尽」——key 本身有效，但一注册就买不起任何模型。
#   旧实现把它归进 inconclusive → **仍入库且 enabled=1** → 每次探测都 402/401（peai.su 24h 1880 次 0 成功）。
#   现在单列一类：入库但 enabled=0（保留 key，站点补额度后可直接启用），且不计入 unusable 计数。
REASON_CREDIT_ZERO = "register_credit_exhausted"
REASON_SKIPPED_TRANSIENT = "register_skipped_transient"  # 站点侧临时限流/关注册 → 不计熔断、不告警


# ★ 2026-12-31（用户选 C：预测式预补）
#   号有「寿命」= 从入库到被停用的时长（credentials.created → updated）。
#   用该站最近被停用号的寿命中位数预测：现存最老的 enabled 号活到 life×lead_ratio 时，
#   就提前补号（而不是等号挂掉 / 等健康率掉下去才补）。
#   预补只对「当前正贡献客户端可见模型」的站点生效（避免给没流量的死站白注册）；
#   预补到期（prefill_due）时允许穿透 transient_cooldown，但每 attempt_gap_seconds 才重试一次。
_LIFE_CACHE: dict = {}
_VIS_CACHE: dict = {"t": 0.0, "sites": set()}


def _life_hours(reg, host: str, *, limit: int = 40, cache_s: float = 600.0):
    """该站号寿命预测（小时）= 最近被停用号 (updated-created) 的中位数。返回 (life_h|None, n)。"""
    now = time.time()
    hit = _LIFE_CACHE.get(host)
    if hit and now - hit[0] < cache_s:
        return hit[1], hit[2]
    try:
        rows = reg.credential_history(host, limit=limit)
    except Exception:  # noqa: BLE001
        rows = []
    lives: list[float] = []
    for r in rows:
        try:
            if int(r.get("enabled") or 0):
                continue
            cr = float(r.get("created") or 0)
            up = float(r.get("updated") or 0)
            if cr and up and (up - cr) >= 300:
                lives.append((up - cr) / 3600.0)
        except Exception:  # noqa: BLE001
            continue
    if not lives:
        res = (None, 0)
    else:
        lives.sort()
        mid = len(lives) // 2
        med = lives[mid] if len(lives) % 2 else (lives[mid - 1] + lives[mid]) / 2
        res = (med, len(lives))
    _LIFE_CACHE[host] = (now, res[0], res[1])
    return res


def _visible_sites(reg, health_cfg: dict, cache_s: float = 600.0) -> set:
    """当前正贡献客户端可见模型的站点集合（require_fp 口径，与 /v1/models 同源）。"""
    now = time.time()
    if _VIS_CACHE["sites"] and now - _VIS_CACHE["t"] < cache_s:
        return _VIS_CACHE["sites"]
    sites: set = set()
    try:
        from . import catalog as _cat
        cc = _cat.catalog(reg, health_cfg, require_fp=True)
        sites = {p["provider"] for p in cc.get("providers", []) if p.get("models")}
    except Exception as e:  # noqa: BLE001
        log.warning("prefill: 可见站点集合计算失败：%s", e)
    _VIS_CACHE["t"] = now
    _VIS_CACHE["sites"] = sites
    return sites

LEDGER_DDL = """
CREATE TABLE IF NOT EXISTS reg_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL, site TEXT NOT NULL, ok INTEGER NOT NULL,
  reason TEXT, credential_id TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS reg_events_site ON reg_events(site, ts);
"""


class RegLedger:
    def __init__(self, reg):
        self.reg = reg
        # ★ 2026-12-27 postgres-base：reg_events 表由 pgstore 的 DDL 建好；sqlite 才需要显式建
        if not getattr(reg, "is_pg", False):
            self.reg.w.run(lambda c: c.executescript(LEDGER_DDL))

    def record(self, site: str, ok: bool, reason: str, credential_id: str = "", detail: str = "") -> None:
        def op(c):
            c.execute("INSERT INTO reg_events(ts,site,ok,reason,credential_id,detail) VALUES(?,?,?,?,?,?)",
                      (time.time(), site, 1 if ok else 0, reason, credential_id, detail[:800]))

        self.reg.w.run(op)

    def _events(self, site: str, limit: int = 200) -> list[tuple]:
        reset = self.reg.get_reset(f"site:{site}")

        def op(c):
            return c.execute("SELECT ts, ok, reason, credential_id, detail FROM reg_events "
                             "WHERE site=? AND ts>=? ORDER BY id DESC LIMIT ?",
                             (site, reset, limit)).fetchall()

        return self.reg.w.run(op)

    def counters(self, site: str) -> dict:
        """返回 {'consecutive_failures': n, 'unusable': n}（只算重置点之后的事件）。"""
        ev = self._events(site)
        consec = 0
        for _ts, ok, reason, _cid, _d in ev:           # 倒序：从最新往前数
            if reason == REASON_SKIPPED_TRANSIENT:
                continue                               # 临时性跳过：既不算成功、也不算失败
            if ok:
                break
            consec += 1
        unusable = sum(1 for _ts, _ok, reason, _cid, _d in ev if reason == REASON_UNUSABLE)
        return {"consecutive_failures": consec, "unusable": unusable, "events": len(ev)}

    def recent(self, site: str | None = None, limit: int = 30) -> list[dict]:
        def op(c):
            if site:
                cur = c.execute("SELECT id,ts,site,ok,reason,credential_id,detail FROM reg_events "
                                "WHERE site=? ORDER BY id DESC LIMIT ?", (site, limit))
            else:
                cur = c.execute("SELECT id,ts,site,ok,reason,credential_id,detail FROM reg_events "
                                "ORDER BY id DESC LIMIT ?", (limit,))
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]

        return self.reg.w.run(op)

    def last_attempt_ts(self, site: str) -> float:
        """上次「尝试注册」的时间（含失败），用于同站补号节流。"""
        def op(c):
            row = c.execute("SELECT MAX(ts) FROM reg_events WHERE site=?", (site,)).fetchone()
            return float(row[0]) if row and row[0] else 0.0

        return self.reg.w.run(op)


# ------------------------------------------------------------------ 注册 + 验活

async def _run_register_script(root: Path, host: str, timeout: float) -> tuple[bool, str, Path | None, int]:
    """跑站点注册脚本。成功判据：脚本退出 0 **且** `state/_newkeys/<host>-*.hex|*.key` 出现新文件。

    脚本退出码 2 = **临时性失败**（站点关注册/限流，如 `signup_paused`、429、`try again in an hour`、
    出口/首页探针抖动）—— 调用方把它记为 `register_skipped_transient`，**不计入熔断计数、不写告警**
    （否则临时暂停会被误判成「站坏了」而刷屏）。返回 (ok, detail, keyfile, rc)。
    """
    script = root / "sites" / host / "register.py"
    if not script.exists():
        return False, f"no_register_script:{script}", None, -1
    keys_dir = root / "state" / "_newkeys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    def _keyfiles():
        # ★ r1186：register.py 写盘扩展名不统一（多数 .hex，ai.clyve.id 写 .key）——
        #   只 glob .hex 会把 rc=0 的有效注册判成 register_failed，新 key 永不入库。
        out = []
        for ext in ("hex", "key"):
            out.extend(keys_dir.glob(f"{host}-*.{ext}"))
        return out
    before = {p.name: p.stat().st_mtime for p in _keyfiles()}
    t0 = time.time()
    proc = await asyncio.create_subprocess_exec(
        "python3", str(script), cwd=str(root),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return False, f"timeout after {timeout}s", None, -1
    tail = (out or b"").decode("utf-8", "replace")[-1200:]
    new = None
    for p in sorted(_keyfiles(), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.name not in before or p.stat().st_mtime > t0:
            new = p
            break
    if proc.returncode == 0 and new:
        return True, tail, new, 0
    return False, f"rc={proc.returncode} tail={tail[-400:]}", None, proc.returncode


async def _verify_new_account(site: dict, key: str, timeout: float = 40.0, attempts: int = 4) -> tuple[str, str]:
    """新号立刻验活：经 resin 新 session 打该站的 `/models`（不吃额度）。

    返回 (verdict, detail)，verdict ∈ {"usable", "unusable", "inconclusive"}：
      - usable      ：/models 200
      - unusable    ：站点**明确拒绝**（401/403）——key 真的不行
      - inconclusive：全是传输层抖动（无状态码 / 5xx / 空 body）——**不是号的问题**

    ⚠️ 2026-10-07 实测教训（vibetoken.cn）：resin 抖动（`ProxyError 502` / `TLS EOF` /
    200 但空 body → `JSONDecodeError`）被旧实现一律计成「新号不可用」，3 个**实际可用**
    的 key（复测 /models 200 + chat 200）全部被判 unusable → 计数器虚高，逼近禁站阈值。
    现在只有明确的 401/403 才算 unusable，其余判为 inconclusive（不计数）。
    """
    from .egress import SessionManager  # 复用出口逻辑（含换 session 重试）

    base = site["base_url"].rstrip("/")
    spec = sitecaps.verify_spec(site)
    vpath = str(spec.get("path") or "/models")
    vmethod = str(spec.get("method") or "GET").upper()
    url = base + vpath
    inst = site.get("instance", "A")
    ua = site.get("_ua") or ""
    hname = str(spec.get("header") or "Authorization")
    hdrs = {hname: (key if hname.lower() != "authorization" else f"Bearer {key}")}
    if ua:
        hdrs["User-Agent"] = ua            # 与框架一致的强制 UA
    mgr = SessionManager({"resin": site["_resin_cfg"]}, lambda: [], lambda s: [])
    last = ""
    for _ in range(attempts):
        proxy = mgr.proxy_url(f"verify:{site['host']}", inst)
        try:
            vbody = spec.get("body")
            if vbody and "model" not in vbody:
                models = site.get("models") or []
                if models:
                    vbody = {**vbody, "model": models[0] if isinstance(models[0], str) else models[0].get("name")}
            async with httpx.AsyncClient(proxy=proxy, timeout=httpx.Timeout(connect=10, read=timeout, write=20, pool=20)) as c:
                if vmethod == "POST":
                    r = await c.post(url, headers={**hdrs, "Content-Type": "application/json"}, json=vbody or {})
                else:
                    r = await c.get(url, headers=hdrs)
            if r.status_code == 200:
                try:
                    j = r.json() or {}
                    n = len(j.get("data") or j.get("models") or j.get("choices") or [])
                except Exception:  # noqa: BLE001
                    n = -1
                # ★ 额度闸门：注册成功但没兑到额度的号等于废号（历史坑），必须当场判掉
                cp = spec.get("credit_path")
                if cp:
                    try:
                        async with httpx.AsyncClient(proxy=proxy, timeout=httpx.Timeout(connect=10, read=20, write=20, pool=20)) as c2:
                            rc = await c2.get(base + str(cp), headers=hdrs)
                        paid = float((rc.json() if rc.status_code == 200 else {}).get(spec.get("credit_field") or "paid_credit_usd") or 0)
                        if paid <= 0.01:
                            return "unusable", "credit_zero paid=%.4f" % paid
                    except Exception:  # noqa: BLE001
                        pass                     # 查不到额度不判死，交给 402 兜底
                return "usable", f"models_200 n={n}"
            if r.status_code in (401, 403):
                return "unusable", f"http_{r.status_code} {r.text[:120]}"
            # ★ 402 是**明确答复**，不是抖动：key 有效但额度为 0 → 交调用方按「有 key 无额度」入库（enabled=0）。
            if r.status_code == 402:
                return "credit_exhausted", f"http_402 {r.text[:120]}"
            last = f"http_{r.status_code} {r.text[:120]}"
        except Exception as e:  # noqa: BLE001
            last = f"{type(e).__name__}: {e}"[:160]
        mgr.rotate_now(f"verify:{site['host']}", inst)
    return "inconclusive", last


def _recent_notice(root: Path, kind: str, site: str, window_s: float) -> bool:
    """同一 (kind, site) 的通知在 window_s 内是否已经写过。

    ★ 2026-10-28（r490）：`notices.post("register_failing")` 原实现只要 consec ≥ 阈值就**每轮**写一条，
    配合 `check_interval_seconds: 30` → 站点侧硬拒绝时每分钟一条（uhelp.ai 单日 376 条，索引被刷屏）。
    这里按「同站同类通知在窗口内只写一次」节流；窗口由
    `auto_register.register_notice_interval_seconds`（默认 6h）控制。
    """
    if window_s <= 0:
        return False
    d = Path(root) / "notes" / "notices"
    if not d.exists():
        return False
    slug = "".join(ch if (ch.isalnum() or ch in "._-") else "-" for ch in site.lower())[:48].strip("-") or "notice"
    cutoff = time.time() - window_s
    try:
        for p in d.glob(f"*-{kind}-{slug}.md"):
            try:
                if p.stat().st_mtime >= cutoff:
                    return True
            except OSError:
                continue
    except OSError:
        return False
    return False


async def run_cycle(reg, cfg: dict, root: Path, notices, health_cfg: dict,
                    ledger: RegLedger, only_site: str | None = None,
                    dry_run: bool = False, force: bool = False) -> list[dict]:
    """一轮评估 + 补号。返回动作列表（可审计）。

    **触发条件（用户 2026-10-07 定案）**：
      `站点未被禁用` 且 `本次循环检测到可用账号数 < target_enabled`（默认 3）且 `该站有注册脚本`
      → 对该站点触发**一次**注册。
    不再用「被禁账号数 ≥ N」——那是**粘住**的条件：一旦达到就永远满足，会每轮重复触发。
    """
    ar = cfg["auto_register"]
    target_default = int(ar.get("target_enabled", 3))
    per_site = ar.get("per_site") or {}
    cooldown = float(ar.get("min_interval_seconds_per_site", 0) or 0)
    banned = {h for h, b in reg.banned_hosts().items() if b.get("active")}
    # ★ 2026-12-27 postgres：`disabled_credentials()` 是整表读（PG 下 psycopg 逐行解码很贵）。
    #   原来在下面 per-site 循环里每个站调一次（270 站 × ~3500 行/轮，30s 一轮 → py-spy 实测 24% CPU）
    #   → 每轮只读一次，按 site 汇总成计数。
    dis_by_site: dict[str, int] = {}
    for _d in reg.disabled_credentials():
        dis_by_site[_d["site"]] = dis_by_site.get(_d["site"], 0) + 1
    # ★ 预测式预补（C）：可见站点集合每 cache_seconds 算一次（放线程里，别堵 event loop）
    pf = ar.get("prefill") or {}
    pf_on = bool(pf.get("enabled", True)) and not force
    vis_sites: set = set()
    if pf_on:
        try:
            vis_sites = await asyncio.to_thread(
                _visible_sites, reg, health_cfg, float(pf.get("cache_seconds", 600) or 600))
        except Exception as e:  # noqa: BLE001
            log.warning("prefill: 可见站点集合不可用：%s", e)
    actions: list[dict] = []
    for site in reg.list_sites():
        host = site["host"]
        # ★ 站点级补号目标覆盖（未配置则回落全局 target_enabled）
        target = int(per_site.get(host) or target_default)
        if only_site and host != only_site:
            continue
        if host in banned:                      # 站点被禁用 → 不补号（先按流程恢复）
            continue
        if not (root / "sites" / host / "register.py").exists():
            continue                            # 没有注册脚本 → 跳过（不空转）
        enabled = reg.credentials_for(host)
        disabled_n = dis_by_site.get(host, 0)
        st = ledger.counters(host)
        need = force or len(enabled) < target
        # ★ 预测式预补（C）：最老的 enabled 号已活到 life×lead_ratio → 提前补号
        pf_life: float | None = None
        pf_age: float | None = None
        pf_due = False
        if pf_on and enabled and host in vis_sites:
            pf_life, _pf_n = _life_hours(reg, host, cache_s=float(pf.get("cache_seconds", 600) or 600))
            if pf_life and _pf_n >= int(pf.get("min_samples", 3)):
                try:
                    pf_age = (time.time() - min(float(c.get("created") or time.time())
                                                for c in enabled)) / 3600.0
                except Exception:  # noqa: BLE001
                    pf_age = None
                if pf_age is not None and pf_age >= pf_life * float(pf.get("lead_ratio", 0.75)):
                    pf_due = True
                    if len(enabled) < target + int(pf.get("reserve", 1) or 0):
                        need = True
        if not need:
            continue
        # 同一站点的补号节流（默认 30 分钟一次），避免每轮都注册造成刷号
        if not force and cooldown > 0:
            last = ledger.last_attempt_ts(host)
            if last and (time.time() - last) < cooldown:
                actions.append({"site": host, "skipped": "cooldown",
                                "next_in_s": round(cooldown - (time.time() - last)),
                                "enabled": len(enabled), "target": target})
                continue
        # ★ 连续**硬失败**（rc=1，如站点回 422 FAILED_TO_CREATE_USER / 直接拒建号）→ 长退避。
        #   2026-10-28（r490）：uhelp.ai 连续 192 次硬失败仍按 30s 节流重试，一天烧掉 ~370 次注册尝试。
        #   站点侧硬墙不该高频重试；transient(rc=2) 走下面的 transient_cooldown，不受影响。
        fb = float(ar.get("failure_backoff_seconds", 3600) or 0)
        if not force and fb > 0 and st["consecutive_failures"] >= int(ar.get("failure_threshold", 10)):
            last = ledger.last_attempt_ts(host)
            if last and (time.time() - last) < fb:
                actions.append({"site": host, "skipped": "failure_backoff",
                                "next_in_s": round(fb - (time.time() - last)),
                                "consecutive_failures": st["consecutive_failures"]})
                continue
        # 站点侧**临时限制**后的更长退避：避免对「每日限额」的站每 30s 打一次（浪费且易被抓）。
        # ★ 站点级 transient 冷却覆盖（兑换偶发失败的站点给短冷却）
        tc = float((ar.get("per_site_transient_cooldown") or {}).get(host)
                   or ar.get("transient_cooldown_seconds", 3600) or 0)
        if not force and tc > 0:
            _last_ev = (ledger.recent(host, 1) or [None])[0]
            if _last_ev and _last_ev.get("reason") == REASON_SKIPPED_TRANSIENT:
                _elapsed = time.time() - float(_last_ev.get("ts") or 0)
                # ★ 预补到期 → 允许穿透（按 attempt_gap_seconds 节流重试，别每 30s 打一次）
                _gap = float(pf.get("attempt_gap_seconds", 300) or 0)
                if _elapsed < tc and not (pf_due and _elapsed >= _gap):
                    actions.append({"site": host, "skipped": "transient_cooldown",
                                    "next_in_s": round(tc - _elapsed),
                                    "enabled": len(enabled), "target": target,
                                    "prefill": ("due" if pf_due else None)})
                    continue
        site["_resin_cfg"] = cfg["resin"]
        # ★ 2026-10-15：UA 统一走站点能力层（站点可覆盖；默认仍是全局 codex UA）
        site["_ua"] = sitecaps.ua_for(site, cfg)
        actions.append({"site": host, "enabled": len(enabled), "disabled": disabled_n,
                        "target": target, "counters": st,
                        "trigger": "force" if force else (
                            "prefill" if (pf_due and len(enabled) >= target) else f"enabled<{target}"),
                        "prefill_due": pf_due,
                        "life_h": round(pf_life, 2) if pf_life else None,
                        "age_h": round(pf_age, 2) if pf_age else None})
        if dry_run:
            continue
        for _ in range(int(ar.get("max_registrations_per_cycle", 1))):
            ok, detail, keyfile, rc = await _run_register_script(root, host, float(ar.get("register_timeout_seconds", 180)))
            if not ok:
                if rc == 2:
                    # 站点侧**临时性**限制（关注册/限流/传输抖动）→ 记 skip，**不计熔断、不写告警**。
                    ledger.record(host, False, REASON_SKIPPED_TRANSIENT, detail=detail)
                    log.info("register transient(skip) site=%s (%s)", host, detail[-140:])
                    break
                # 用户 2026-10-07 定案：**注册失败不禁站**（只在连续失败达阈值时写通知）
                ledger.record(host, False, REASON_FAIL, detail=detail)
                c = ledger.counters(host)
                log.warning("register failed site=%s consec=%s (%s)", host, c["consecutive_failures"], detail[-120:])
                if c["consecutive_failures"] >= int(ar.get("failure_threshold", 10)) \
                        and not _recent_notice(root, "register_failing", host,
                                               float(ar.get("register_notice_interval_seconds", 21600) or 0)):
                    notices.post("register_failing", f"自动补号连续失败：{host}（{c['consecutive_failures']} 次）",
                                 site=host,
                                 body=(f"连续 {c['consecutive_failures']} 次自动注册失败（**不禁站**，按用户规则只有"
                                       "「站点内所有模型 24h 健康度都 <10%」才禁站）。"),
                                 evidence={"site": host, "counters": c, "recent_events": ledger.recent(host, 10),
                                           "script": f"sites/{host}/register.py"},
                                 actions=["读 recent_events 判断是脚本问题还是站点侧关注册",
                                          "站点侧限制 → 记进记忆文件，等它恢复（框架每轮会自动重试）"])
                break
            key_raw = keyfile.read_text().strip()
            # ★ keyfile 实际是纯 hex（register.py 写 key.encode().hex()，没有 "hex:" 前缀）；
            #   旧实现直接当明文用 → 站点回 "Invalid API Key format"，新号 100% 判废。
            from .config import decode_hex_or_plain
            key = decode_hex_or_plain(key_raw)
            cred_id = f"{host}-auto-{int(time.time())}"
            verdict, vdetail = await _verify_new_account(site, key)
            if verdict == "unusable":
                # 站点**明确拒绝**（401/403）→ 只记台账 + 通知，**不禁站**
                ledger.record(host, False, REASON_UNUSABLE, cred_id, vdetail)
                c = ledger.counters(host)
                log.warning("new account unusable site=%s unusable=%s (%s)", host, c["unusable"], vdetail)
                if c["unusable"] >= int(ar.get("failure_threshold", 10)):
                    notices.post("new_account_unusable", f"新号注册后无法调用：{host}（{c['unusable']} 次）",
                                 site=host, body=f"累计 {c['unusable']} 次「新注册账号立刻不可用」（**不禁站**）。",
                                 evidence={"site": host, "counters": c, "verify_detail": vdetail})
                break
            if verdict == "credit_exhausted":
                # ★ 2026-11-03（r-boom）：有 key 但额度为 0 → **入库但 enabled=0**（保留 key，站补额度后可手动 enable），
                #   绝不进路由/探测池。peai.su 之前就是这批号被 enabled 后 24h 打了 1880 次全失败。
                reg.add_credential({"id": cred_id, "site": host, "key_hex": ("hex:" + key_raw[4:]) if key_raw.startswith("hex:") else ("hex:" + key_raw),
                                    "label": f"自动补号 {time.strftime('%m-%d %H:%M')}（额度耗尽）",
                                    "added_by": "autoreg", "enabled": 0})
                ledger.record(host, True, REASON_CREDIT_ZERO, cred_id, vdetail)
                log.warning("new account credit-exhausted site=%s (%s) → 入库但不启用", host, vdetail)
                actions[-1]["registered"] = cred_id
                break
            if verdict == "inconclusive":
                # 传输层抖动（无明确状态码 / 5xx / 空 body）——**不是号的问题** → 不计入 unusable 计数。
                # 注册已成功 → 仍入库，交给路由/健康层自然判定（低健康会被账号级规则摘掉）。
                log.warning("verify inconclusive site=%s (%s) → 仍入库", host, vdetail)
                reg.add_credential({"id": cred_id, "site": host, "key_hex": ("hex:" + key_raw[4:]) if key_raw.startswith("hex:") else ("hex:" + key_raw),
                                    "label": f"自动补号 {time.strftime('%m-%d %H:%M')}（验活不确定）",
                                    "added_by": "autoreg"})
                ledger.record(host, True, REASON_INCONCLUSIVE, cred_id, vdetail)
                actions[-1]["registered"] = cred_id
                break
            reg.add_credential({"id": cred_id, "site": host, "key_hex": ("hex:" + key_raw[4:]) if key_raw.startswith("hex:") else ("hex:" + key_raw),
                                "label": f"自动补号 {time.strftime('%m-%d %H:%M')}", "added_by": "autoreg"})
            ledger.record(host, True, REASON_OK, cred_id, vdetail)
            notices.post("auto_register_done", f"自动补号成功：{host}",
                         site=host, body=f"新账号 `{cred_id}` 已入库并验活通过（{vdetail}）。",
                         evidence={"credential_id": cred_id, "verify": vdetail, "counters": ledger.counters(host)},
                         actions=[f"无需处理；如需核对可 `python3 -m tap.cli account list`"],
                         refs=[str(keyfile)])
            actions[-1]["registered"] = cred_id
    return actions


def _ban_and_notify(reg, notices, host: str, category: str, reason: str, counters: dict, ledger) -> None:
    """禁用整站（与 JEV 判定不合格同待遇）+ 通知（笔记本已合并进通知）。"""
    reg.ban(host, category, None, reason, "")
    notices.post("site_banned_register", f"站点被自动禁用：{host}（{category}）",
                 site=host,
                 body=(f"{reason}。该站点已从路由与模型清单中移除。"
                       f"（注册失败/新号不可用计数：{json.dumps(counters, ensure_ascii=False)}）"),
                 evidence={"category": category, "reason": reason, "counters": counters,
                           "recent_reg_events": ledger.recent(host, 15)},
                 actions=[
                     "先看 evidence.recent_reg_events：判断是脚本问题（端点/字段变了）还是站点侧限制（注册口关闭、新号即废）",
                     "脚本问题 → 改 `sites/<host>/register.py`，然后 `DELETE /admin/unban/<host>` 复测"
                     "（恢复会**清零该站注册阈值统计**，不会立刻被再禁）",
                     "站点侧限制 → 维持禁用，并把该站点从自动补号目标里摘掉（删站点或停用其凭据）",
                 ])
    log.warning("SITE BANNED site=%s category=%s reason=%s", host, category, reason)
