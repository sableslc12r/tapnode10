"""出口层：账号 ↔ resin 会话（定时刷 + 失败重建，不做复原）。

用户规格：
  - 测试端点 = **站点首页**（不是 LLM 端点、不是流式端点）
  - 首页通 → 该 session 是通的（采用并维持到下次刷新）
  - 首页不通 → 该 session 是坏的（直接丢弃，新建下一个）
  - 只做「定时刷新 + 失败重建」；不保留、不复原历史 session
  - 首页结果**绝不喂 JEV**（它不是 LLM 响应）
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import random
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import quote, unquote

import httpx

log = logging.getLogger("tap.egress")

# ★ 2026-10-13 用户要求：池的校验必须用**独立无关的测试端点**（不是目标站点、不是 LLM 端点），
#   这样池的维护完全不碰业务站点，也不会污染站点的可见性。
POOL_PROBE_ENDPOINTS = ("https://api.ipify.org?format=json",
                        "https://www.cloudflare.com/cdn-cgi/trace")


@dataclass
class Egress:
    session_id: str = ""
    instance: str = "A"
    ok: bool = False
    last_probe_ts: float = 0.0
    last_status: int | None = None
    last_error: str = ""
    rotations: int = 0
    consecutive_fail: int = 0
    extra: dict = field(default_factory=dict)


class SessionManager:
    """按凭据维护 resin 会话状态。

    **懒模式（用户 2026-10-07 定案）**：不做周期性主动探针。
    账号首次用到该站点时**惰性绑定**一个 session；之后任何「非明确状态码」的失败
    （TLS/超时/代理错/连接被关/空响应…）都**强制换新 session 再试**；
    只有拿到明确的 HTTP 状态码（200 或站点自己的错误码）才认为链路正常、不换。
    注册脚本仍走 `SiteEgress.live_session()` 的首页验证（那条路径不变，且与推理 session 无关）。
    """

    def __init__(self, cfg: dict, sites_provider, creds_provider):
        self.cfg = cfg
        self.sites_provider = sites_provider      # () -> list[dict]
        self.creds_provider = creds_provider      # (site) -> list[dict]
        self.passwords = {
            k: bytes.fromhex(v[4:]).decode() if str(v).startswith("hex:") else str(v)
            for k, v in cfg["resin"]["passwords_hex"].items()
        }
        # ---- 出口池（用户 2026-10-13 建；2026-10-25 改为「不消耗 + 定时测活」）----
        _p = (cfg["resin"].get("pool") or {})
        self.pool_enabled = bool(_p.get("enabled", True))
        # ★ 用户 2026-10-25：容量自适应 —— 健康数稳定就自动扩到最大，不稳定就缩，最小保底 10。
        self.pool_max_size = int(_p.get("size", 24))        # 最大容量
        self.pool_min_size = int(_p.get("min_size", 10))    # 最小容量（保底）
        self.pool_adaptive = bool(_p.get("adaptive", True))
        self.pool_grow_step = int(_p.get("grow_step", 4))        # 扩容最小增量
        self.pool_grow_ratio = float(_p.get("grow_ratio", 1.3))  # 扩容倍率（慢慢扩）
        self.pool_shrink_step = int(_p.get("shrink_step", 4))
        self.pool_shrink_ratio = float(_p.get("shrink_ratio", 0.7))
        self.pool_stable_rounds = int(_p.get("stable_rounds", 2))
        self.pool_target = self.pool_min_size               # 当前目标（从 min 起慢慢扩）
        self._stable_streak = 0                             # 连续「稳定」轮数
        self._adapt_log: list[dict] = []                    # 最近 20 次调整记录（可观测）
        # ★ 用户 2026-10-25：池里的 session **不按时间过期**，一直用到测活失败才换。
        #   recheck_interval 只表示「多久测一次活」，不是有效期。
        self.pool_recheck_interval = float(_p.get("recheck_interval_seconds", 600))
        # ★ 用户 2026-10-25：测活判据 = 该秒数内不返回正常响应就判坏（原 8s → 5s）。
        self.pool_probe_timeout = float(_p.get("probe_timeout_seconds", 5))
        # ★ 实测甜点：并发 4 补 8 个只要 4.0s；并发 12 p90 冲到 12.7s 且开始 ProxyError。
        self.pool_build_concurrency = int(_p.get("build_concurrency", 4))
        self.pool_fail_threshold = int(_p.get("fail_threshold", 1))   # 单个成员测活失败几次判坏（1=立刻换）
        self.pool_fail_tolerance = int(_p.get("fail_tolerance", 2))   # 一轮里失效 ≤ 此数 = 稳定
        self.pool_build_timeout = float(_p.get("build_probe_timeout_seconds", 12))  # 入池门槛（容冷启动）
        self.pool_pick_mode = str(_p.get("pick_mode", "hash"))        # hash | random
        self.pool_low_watermark = int(_p.get("low_watermark", 6))     # 可用数低于此值触发扩建
        # ★ 双实例：实测 A 冷启动中位 4797ms，B 仅 1345ms → 必须两个实例都进池。
        self.pool_instances = tuple(_p.get("instances") or sorted(cfg["resin"]["instances"]))
        self.pool_max_keys = int(_p.get("max_keys", 60))
        self.pool_endpoints = tuple(_p.get("probe_endpoints") or POOL_PROBE_ENDPOINTS)
        self._pool: list[dict] = []   # [{"sid","instance","ip","created_ts","last_ok_ts","fails","uses"}]
        self._pool_task: asyncio.Task | None = None
        self._expand_task: asyncio.Task | None = None
        self._refill_lock: asyncio.Lock | None = None   # 懒建（事件循环内首次使用时创建）
        self._last_expand_ts = 0.0
        self.pool_expand_min_gap = float(_p.get("expand_min_gap_seconds", 30))
        self._build_rr = 0
        self._pool_stats = {"validated": 0, "rejected": 0, "used": 0, "miss": 0,
                            "rechecks_ok": 0, "probe_fail": 0, "replaced": 0, "built": 0}
        self.sessions: dict[str, Egress] = {}
        self._lock = asyncio.Lock()
        self._task: asyncio.Task | None = None
        # 0 / 缺省 = 懒模式（不周期探针）；>0 才起周期探针循环
        self.refresh_seconds = int(cfg["resin"].get("session_refresh_seconds", 0) or 0)

    # 注：本类**不再持有无代理的 httpx client**。
    # 历史坑（2026-10-09 修）：曾有一个无代理 `self._client` 供首页探针用，`_probe` 收了 proxy 参数
    # 却漏传 → 726 次探针从真实 IP 直连目标站。现在每次探针都用綁定 proxy 的临时 client。

    # ------------------------------------------------ 预探测 session 池（2026-10-13，全局单池）
    # ★ 用户 2026-10-13 纠正：session 是按**出口**的，与哪个站点/凭据无关 →
    #   不做「按 key 的小池」，只维护**一个大池**；并对池内条目**持续复测**（坏的立刻剔除）。
    def _pool_get(self, cred_id: str | None = None, exclude: str | None = None,
                  mode: str | None = None) -> str | None:
        """从出口池取一个 session。

        ★ 2026-10-25 用户规格：
          - **不做时间过期**（池不消耗，session 一直用到测活失败才换）；
          - **不再总是取同一个**：`hash` = 按账号稳定映射（同号同出口、不同号分散），
            `random` = 随机挑。
        返回 None 仅表示池空 → 调用方回退新建（仍然走树脂，绝不裸连）。
        """
        if not self._pool:
            self._pool_stats["miss"] += 1
            return None
        cands = [it for it in self._pool if it.get("sid") != exclude] or self._pool
        use = (mode or self.pool_pick_mode).lower()
        if use == "hash" and cred_id:
            idx = int(hashlib.sha1(cred_id.encode("utf-8")).hexdigest()[:8], 16) % len(cands)
            it = cands[idx]
            self._pool_stats["hash_hit"] = self._pool_stats.get("hash_hit", 0) + 1
        else:
            it = random.choice(cands)
            self._pool_stats["random_hit"] = self._pool_stats.get("random_hit", 0) + 1
        it["last_used"] = time.time()
        it["uses"] = int(it.get("uses", 0)) + 1
        self._pool_stats["used"] += 1
        return it["sid"]

    async def _probe_session(self, instance: str, sid: str,
                             timeout: float | None = None) -> str | None:
        """测活：该 session 在 pool_probe_timeout 秒内拿到正常响应 → 返回出口 IP，否则 None。

        ★ 硬超时必须用 `asyncio.wait_for` 包住整个请求：实测 httpx 的 `timeout=` 不是硬界
          （传 1.0s，实际 1336ms/1556ms 的请求仍被判成功）。要「N 秒不回就判坏」只能这么写。
        """
        inst = self.cfg["resin"]["instances"][instance]
        pw = quote(self.passwords[instance], safe="")
        proxy = f"http://Default.{quote(sid, safe='')}:{pw}@{inst['host']}:{inst['port']}"
        tmo = float(timeout if timeout is not None else self.pool_probe_timeout)

        async def one(url: str):
            async with httpx.AsyncClient(proxy=proxy, timeout=tmo) as c:
                return await c.get(url)

        for url in self.pool_endpoints:
            try:
                r = await asyncio.wait_for(one(url), timeout=tmo)
                if r.status_code == 200 and (r.text or "").strip():
                    body = (r.text or "").strip()
                    # cloudflare cdn-cgi/trace 是 key=value 行格式，含 ip=
                    for ln in body.splitlines():
                        if ln.startswith("ip="):
                            return ln[3:].strip()
                    if "ipify" in url:
                        try:
                            return str(r.json().get("ip") or "")
                        except Exception:  # noqa: BLE001
                            return ""
                    return ""
            except asyncio.TimeoutError:
                self._pool_stats["probe_timeout"] = self._pool_stats.get("probe_timeout", 0) + 1
                continue
            except Exception:  # noqa: BLE001
                continue
        return None

    async def _build_one(self, sem: asyncio.Semaphore, instance: str | None = None) -> dict | None:
        """新建一个池成员并验活。失败返回 None。实例按轮转在 pool_instances 里挑。"""
        if instance is None:
            instance = self.pool_instances[self._build_rr % len(self.pool_instances)]
            self._build_rr += 1
        sid = self.new_session_id("pool")
        async with sem:
            # ★ 入池门槛比在池判据宽：新 session 首请求要建隧道（实测 A 冷启动中位 4797ms），
            #   用 5s 会把健康的冷启动全拒掉；入池后一律按 pool_probe_timeout(5s) 判坏。
            ip = await self._probe_session(instance, sid, timeout=self.pool_build_timeout)
        if ip is None:
            self._pool_stats["rejected"] += 1
            return None
        now = time.time()
        self._pool_stats["validated"] += 1
        return {"sid": sid, "instance": instance, "ip": ip,
                "created_ts": now, "last_ok_ts": now, "fails": 0, "uses": 0}

    def _adapt_target(self, healthy: int, replaced: int, rechecked: int) -> int:
        """按「健康节点数是否稳定」调整目标容量（用户 2026-10-25 定案）。

        判据（用户 2026-10-25 定案）：
          · 稳定：一轮测活里失效的已有节点 **≤ fail_tolerance（默认 2 个）** →
            连续 stable_rounds 轮后按倍率**慢慢扩**（用户 2026-10-25 定案）；
          · 不稳定：失效 > 2 个 → 按比例收缩（每次砍到 70%），但不低于 min_size。
        结果范围 [min_size, max_size]。
        """
        if not self.pool_adaptive:
            self.pool_target = self.pool_max_size
            return self.pool_target
        t = self.pool_target
        if rechecked == 0:          # 池空，无可判定
            return t
        # ★ 用户 2026-10-25 定案：「稳定」= 一轮测活里已有节点的**失效率不超过 2 个**。
        if replaced > self.pool_fail_tolerance:
            # 不稳定 → 按比例收缩（一次砍 30%），但不低于 min_size
            newt = max(self.pool_min_size,
                       min(int(t * self.pool_shrink_ratio), max(self.pool_min_size, t - 2)))
            self._stable_streak = 0
            reason = "unstable(replaced=%d>%d)" % (replaced, self.pool_fail_tolerance)
        else:
            self._stable_streak += 1
            if self._stable_streak >= self.pool_stable_rounds and t < self.pool_max_size:
                # 稳定 → **慢慢扩**：每轮按倍率小步增长（用户 2026-10-25 纠正：
                #   不是一次到顶，而是逐步长到最大容量）
                newt = min(self.pool_max_size,
                           max(t + self.pool_grow_step, int(round(t * self.pool_grow_ratio))))
                self._stable_streak = 0
                reason = "stable x%d → grow %.0f%% → %d" % (
                    self.pool_stable_rounds, (self.pool_grow_ratio - 1) * 100, newt)
            else:
                newt = t
                reason = "stable(%d/%d)" % (self._stable_streak, self.pool_stable_rounds)
        if newt != t:
            self._adapt_log.append({"ts": round(time.time(), 1), "from": t, "to": newt,
                                    "reason": reason, "healthy": healthy, "replaced": replaced})
            del self._adapt_log[:-20]
            log.info("resin 出口池容量自适应：%d → %d（%s）", t, newt, reason)
        self.pool_target = newt
        return newt

    async def pool_refill(self) -> dict:
        """带互斥的池维护入口：同一时刻只允许一轮（防 pool_loop 与业务触发的扩建重复建池）。"""
        if self._refill_lock is None:
            self._refill_lock = asyncio.Lock()
        if self._refill_lock.locked():
            return {"rechecked": 0, "replaced": 0, "built": 0, "trimmed": 0,
                    "target": self.pool_target, "stable": self._stable_streak,
                    "skipped": True}
        async with self._refill_lock:
            return await self._pool_refill_inner()

    async def _pool_refill_inner(self) -> dict:
        """① 测活全池（硬超时判坏 → 立刻换新）；② 按自适应目标容量补齐/裁剪。

        ★ 2026-10-25 用户规格：池**不消耗** —— 成员不做时间过期，一直用到测活失败才换；
          测活并发受限（实测并发 12 会把 resin 链路打坏，p90 冲到 12.7s）。
        """
        if not self.pool_enabled:
            return {"rechecked": 0, "replaced": 0, "built": 0}
        sem = asyncio.Semaphore(max(1, self.pool_build_concurrency))
        snapshot = list(self._pool)

        async def probe_limited(it: dict):
            async with sem:
                return await self._probe_session(it.get("instance", "A"), it["sid"])

        results = await asyncio.gather(*[probe_limited(it) for it in snapshot],
                                       return_exceptions=True)
        rechecked = len(snapshot)
        bad_idx: list[int] = []
        for i, (it, res) in enumerate(zip(snapshot, results)):
            if isinstance(res, str):
                it["last_ok_ts"] = time.time()
                it["fails"] = 0
                if res:
                    it["ip"] = res
                self._pool_stats["rechecks_ok"] += 1
            else:
                it["fails"] = int(it.get("fails", 0)) + 1
                it["last_error"] = "probe_timeout" if res is None else type(res).__name__
                self._pool_stats["probe_fail"] += 1
                if it["fails"] >= self.pool_fail_threshold:
                    bad_idx.append(i)

        # ---- 坏成员 → 同实例换新；换不到就丢掉（宁缺勿坏）----
        replaced = 0
        if bad_idx:
            news = await asyncio.gather(
                *[self._build_one(sem, snapshot[i].get("instance", "A")) for i in bad_idx],
                return_exceptions=True)
            repl: dict[str, dict | None] = {}
            for i, n in zip(bad_idx, news):
                repl[snapshot[i]["sid"]] = n if isinstance(n, dict) else None
            kept: list[dict] = []
            for it in self._pool:
                if it["sid"] in repl:
                    n = repl[it["sid"]]
                    if n is None:
                        continue
                    kept.append(n)
                    replaced += 1
                    self._pool_stats["replaced"] += 1
                else:
                    kept.append(it)
            self._pool = kept

        # ---- 容量自适应（带迟滞，防抖）----
        healthy = sum(1 for it in self._pool if int(it.get("fails", 0)) == 0)
        target = self._adapt_target(healthy=healthy, replaced=replaced, rechecked=rechecked)

        # ---- 缩容：超出目标的成员按「先淘汰坏的、再淘汰最不常用的」裁掉 ----
        trimmed = 0
        if len(self._pool) > target:
            excess = len(self._pool) - target
            order = sorted(self._pool,
                           key=lambda it: (-int(it.get("fails", 0)), int(it.get("uses", 0))))
            drop = {id(it) for it in order[:excess]}
            kept_now = [it for it in self._pool if id(it) not in drop]
            trimmed = len(self._pool) - len(kept_now)
            self._pool = kept_now
            self._pool_stats["trimmed"] = self._pool_stats.get("trimmed", 0) + trimmed

        # ---- 补齐到目标容量（建不满就再试，最多 3 轮；单轮有 5s/12s 超时被拒是正常的）----
        built = 0
        for _attempt in range(3):
            need = max(0, target - len(self._pool))
            if not need:
                break
            fresh = await asyncio.gather(*[self._build_one(sem) for _ in range(need)],
                                         return_exceptions=True)
            got = 0
            for f in fresh:
                if isinstance(f, dict):
                    self._pool.append(f)
                    got += 1
            built += got
            self._pool_stats["built"] += got
            if got == 0:
                break
        return {"rechecked": rechecked, "replaced": replaced, "built": built,
                "trimmed": trimmed, "target": target, "stable": self._stable_streak}

    async def pool_loop(self) -> None:
        """定时测活：每 recheck_interval 秒测一轮 → 坏的换新 → 补齐到目标容量。

        只打独立无关端点（ipify / cdn-cgi/trace），不碰业务站点。
        """
        log.info("resin 出口池启用：容量 %d-%d（当前目标 %d，自适应=%s）/ 测活间隔 %.0fs / "
                 "判坏超时 %.1fs / 扩建并发 %d / 实例 %s / 取用 %s / 低水位 %d",
                 self.pool_min_size, self.pool_max_size, self.pool_target, self.pool_adaptive,
                 self.pool_recheck_interval, self.pool_probe_timeout, self.pool_build_concurrency,
                 ",".join(self.pool_instances), self.pool_pick_mode, self.pool_low_watermark)
        interval = max(5.0, self.pool_recheck_interval)
        next_tick = time.time() + interval
        while True:
            # ★ 用户 2026-10-25：固定 60s 网格；**上一轮没结束就不发这一轮**（跳过，不排队、不并发）
            gap = next_tick - time.time()
            if gap > 0:
                await asyncio.sleep(gap)
            next_tick += interval
            if next_tick <= time.time():          # 已落后超过一整轮 → 重置网格，不补发
                next_tick = time.time() + interval
            if self._refill_lock is not None and self._refill_lock.locked():
                log.info("出口池：上一轮测活未结束 → 跳过本轮（下一轮 %.0fs 后）", interval)
                continue
            t0 = time.time()
            try:
                r = await self.pool_refill()
                el = time.time() - t0
                if r["replaced"] or r["built"] or not self._pool:
                    ips = [it.get("ip") for it in self._pool if it.get("ip")]
                    log.info("resin 出口池：测活 %d（换掉 %d）/ 新建 %d → 现有 %d 个 / 本轮 %.1fs（出口样例 %s）",
                             r["rechecked"], r["replaced"], r["built"], len(self._pool), el, ips[:4])
                if el > self.pool_recheck_interval * 1.5:
                    # 物理上限：一轮耗时 = 成员数 / build_concurrency × 单次延迟。
                    # 池越大越测不完（500 个 ≈ 125s），此时周期实际退化为「一轮接一轮」。
                    log.warning("出口池一轮测活 %.1fs 已超过周期 %.0fs 的 1.5 倍（成员 %d / 并发 %d）"
                                "→ 实际周期被拉长；要么降容量、要么分层测活",
                                el, self.pool_recheck_interval, len(self._pool),
                                self.pool_build_concurrency)
            except Exception as e:  # noqa: BLE001
                log.warning("resin 出口池维护失败: %s", e)


    # ------------------------------------------------ proxy URL
    def new_session_id(self, cred_id: str) -> str:
        return f"{cred_id}-{int(time.time())}-{secrets.token_hex(3)}"

    def proxy_url(self, cred_id: str, instance: str) -> str | None:
        """拿该凭据当前绑定的 session；没有就**惰性新建**（不探针）。"""
        s = self.sessions.get(cred_id)
        if not s or not s.session_id:
            s = self.sessions[cred_id] = s or Egress(instance=instance)
            s.instance = instance
            # ★ 优先从出口池取（hash 模式：同账号稳定粘同一出口、不同账号分散）。
            #   池空 → 随机新建，**仍然走树脂**（fail-closed：绝不裸连，也绝不阻塞业务）。
            pooled = self._pool_get(cred_id) if self.pool_enabled else None
            s.session_id = pooled or self.new_session_id(cred_id)
            s.rotations += 1
            log.info("bind session cred=%s sid=%s%s", cred_id, s.session_id,
                     "（取自出口池）" if pooled else "（池空/未启用 → 随机新建，仍走树脂）")
            self._maybe_expand()
        inst = self.cfg["resin"]["instances"][s.instance]
        pw = quote(self.passwords[s.instance], safe="")
        sid = quote(s.session_id, safe="")
        return f"http://Default.{sid}:{pw}@{inst['host']}:{inst['port']}"

    def mark_bad_by_proxy(self, proxy_url: str, reason: str = "") -> bool:
        """从 proxy URL 反解 session_id 后判坏（流式路径只拿到 proxy 字符串，没有 cred 对象）。"""
        try:
            auth = proxy_url.split("://", 1)[1].rsplit("@", 1)[0]
            user = auth.split(":", 1)[0]
            sid = unquote(user.split(".", 1)[1]) if "." in user else ""
        except Exception:  # noqa: BLE001
            return False
        return self.mark_bad(sid, reason) if sid else False

    def mark_bad(self, sid: str, reason: str = "") -> bool:
        """业务侧判定该出口不可用 → **立即**踢出池并触发补齐。

        ★ 2026-10-25：池测活打的是 ipify/cdn-cgi/trace（小响应），抓不到
          「小响应正常、大响应才炸」的坏出口（实测 backboard.io 上
          `SSL: DECRYPTION_FAILED_OR_BAD_RECORD_MAC`，6 次全炸、耗时 14–30s）。
          业务请求是唯一能暴露这类出口的信号 → 失败即反馈，不等下一轮测活。
        """
        for it in list(self._pool):
            if it.get("sid") == sid:
                it["fails"] = max(int(it.get("fails", 0)) + 1, self.pool_fail_threshold)
                it["last_error"] = reason or "business_fail"
                self._pool_stats["bad_from_business"] = \
                    self._pool_stats.get("bad_from_business", 0) + 1
                self._pool.remove(it)
                log.warning("出口 %s… 业务侧判坏（%s）→ 立即踢出池（剩 %d 个）",
                            sid[-10:], reason, len(self._pool))
                self._maybe_expand()
                return True
        return False

    def _maybe_expand(self) -> None:
        """可用出口低于低水位时，**后台**触发一次扩建（不阻塞业务请求）。"""
        # 未达目标容量就补（低水位只用于「远低于目标」时的紧急扩建语义）
        if not self.pool_enabled or len(self._pool) >= self.pool_target:
            return
        now = time.time()
        if now - self._last_expand_ts < self.pool_expand_min_gap:   # 节流，防每请求都建池
            return
        if self._expand_task is not None and not self._expand_task.done():
            return
        self._last_expand_ts = now
        try:
            self._expand_task = asyncio.create_task(self.pool_refill(), name="resin-pool-expand")
        except RuntimeError:      # 无运行中的事件循环（同步调用场景）
            pass

    def rotate_now(self, cred_id: str, instance: str) -> str | None:
        """换一个出口（= 换 session / IP），返回新 proxy URL。

        用途：上游传输层失败时**不能在坏出口上原地重试** —— 实测同一 session
        会连续 TLS 失败（`SSL WRONG_VERSION_NUMBER` / TLS EOF），而换新 session 立刻成功。
        ★ 2026-10-25：优先从池里换**另一个**已验活的成员（暖 session 首请求 400-800ms，
          新建的要 1.3-4.8s）；池里没有别的成员才随机新建。
        """
        s = self.sessions.get(cred_id)
        if s is None:
            s = self.sessions[cred_id] = Egress(instance=instance)
        old_sid = s.session_id
        # 注：不在这里 mark_bad —— rotate_now 也被「站点限流换出口」复用，站点限流不代表出口坏。
        #     业务侧判坏由 gateway 的**传输层异常**分支显式调用 mark_bad()。
        pick = None
        if self.pool_enabled:
            pick = self._pool_get(cred_id, exclude=old_sid, mode="random")
        s.session_id = pick or self.new_session_id(cred_id)
        s.instance = instance
        s.rotations += 1
        self._maybe_expand()
        return self.proxy_url(cred_id, instance)

    def pool_status(self) -> dict:
        """出口池快照（/healthz 内嵌 + /admin/pool 详细视图）。

        可直接看出：可用几个、健康几个、每个成员的实例/出口 IP/已用次数/存活时长。
        """
        now = time.time()
        members = []
        for it in self._pool:
            members.append({
                "sid": it["sid"], "sid_tail": it["sid"][-10:],
                "instance": it.get("instance"), "ip": it.get("ip"),
                "age_s": round(now - it.get("created_ts", now), 1),
                "last_ok_age_s": round(now - it["last_ok_ts"], 1) if it.get("last_ok_ts") else None,
                "uses": int(it.get("uses", 0)), "fails": int(it.get("fails", 0)),
                "last_error": it.get("last_error"),
            })
        members.sort(key=lambda m: -m["uses"])
        st = dict(self._pool_stats)
        tot = st.get("used", 0) + st.get("miss", 0)
        return {
            "enabled": self.pool_enabled,
            "target_size": self.pool_max_size,
            "target_now": self.pool_target,
            "min_size": self.pool_min_size,
            "max_size": self.pool_max_size,
            "adaptive": self.pool_adaptive,
            "stable_streak": self._stable_streak,
            "adapt_log": list(self._adapt_log[-10:]),
            "available": len(self._pool),
            "healthy": sum(1 for m in members if m["fails"] == 0),
            "unique_ips": len({m["ip"] for m in members if m["ip"]}),
            "recheck_interval_s": self.pool_recheck_interval,
            "probe_timeout_s": self.pool_probe_timeout,
            "build_concurrency": self.pool_build_concurrency,
            "fail_threshold": self.pool_fail_threshold,
            "pick_mode": self.pool_pick_mode,
            "low_watermark": self.pool_low_watermark,
            "instances": list(self.pool_instances),
            "endpoints": list(self.pool_endpoints),
            "hit_rate": round(st.get("used", 0) / tot, 4) if tot else None,
            "stats": st,
            "members": members,
        }

    def status(self) -> dict:
        return {
            cid: {
                "session_id": s.session_id, "instance": s.instance, "ok": s.ok,
                "age_s": round(time.time() - s.last_probe_ts, 1) if s.last_probe_ts else None,
                "http_status": s.last_status, "error": s.last_error,
                "rotations": s.rotations, "consecutive_fail": s.consecutive_fail,
            }
            for cid, s in sorted(self.sessions.items())
        }

    # ------------------------------------------------ 首页探针
    async def _probe(self, home_url: str, proxy: str, timeout: float) -> tuple[bool, int | None, str]:
        """返回 (是否通, http 状态, 错误)。通 = 拿到任何 HTTP 响应（传输层活着）。

        ★ 探针**必须用绑定了 proxy 的 client**：
          ① `self._client` 是无代理客户端，直接用 = **从真实 IP 直连站点**（2026-10-09 前实测 726 次
             `egress OK` 探针全部裸直连：10-07 39 / 10-08 257 / 10-09 430）；
          ② httpx 0.28 **不支持** `client.get(url, proxy=...)` 这种 per-request 写法（TypeError），
             所以只能在建 client 时传 `proxy=`（与 tap/gateway.py、tap/modelprobe.py 一致）。
        """
        try:
            tmo = httpx.Timeout(connect=8, read=timeout, write=20, pool=20)
            async with httpx.AsyncClient(proxy=proxy, timeout=tmo) as c:
                r = await c.get(home_url, follow_redirects=False)
            return True, r.status_code, ""
        except (httpx.TransportError, httpx.HTTPError) as e:
            return False, None, f"{type(e).__name__}: {e}"[:200]
        except Exception as e:  # noqa: BLE001
            return False, None, f"{type(e).__name__}: {e}"[:200]

    async def refresh_one(self, site: dict, cred: dict) -> Egress:
        cid = cred["id"]
        inst = site.get("instance", self.cfg["resin"].get("default_instance", "A"))
        home = site["home_url"]
        timeout = self.cfg["resin"]["probe_timeout_seconds"]
        async with self._lock:
            s = self.sessions.setdefault(cid, Egress(instance=inst))
        # 先刷新 session_id（定时刷 / 失败重建都是同一条路径）
        for attempt in range(3):
            async with self._lock:
                s.session_id = self.new_session_id(cid)
                s.instance = inst
                proxy = f"http://Default.{quote(s.session_id, safe='')}:{quote(self.passwords[inst], safe='')}" \
                        f"@{self.cfg['resin']['instances'][inst]['host']}:{self.cfg['resin']['instances'][inst]['port']}"
            ok, status, err = await self._probe(home, proxy, timeout)
            async with self._lock:
                s.ok = ok
                s.last_status = status
                s.last_error = err
                s.last_probe_ts = time.time()
                s.rotations += 1
                if ok:
                    s.consecutive_fail = 0
                    log.info("egress OK cred=%s session=%s home=%s status=%s", cid, s.session_id, home, status)
                    return s
                s.consecutive_fail += 1
                log.warning("egress FAIL cred=%s session=%s err=%s (attempt %d)", cid, s.session_id, err, attempt + 1)
            await asyncio.sleep(min(2 ** attempt, 8))
        return s

    async def refresh_all(self) -> None:
        sites = {s["host"]: s for s in self.sites_provider()}
        tasks = []
        for site in sites.values():
            for cred in self.creds_provider(site["host"]):
                tasks.append(self.refresh_one(site, cred))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _loop(self) -> None:
        interval = float(self.refresh_seconds)
        try:
            while True:
                t0 = time.time()
                try:
                    await self.refresh_all()
                except Exception as e:  # noqa: BLE001
                    log.exception("refresh_all failed: %s", e)
                await asyncio.sleep(max(1.0, interval - (time.time() - t0)))
        finally:
            pass

    def start(self) -> None:
        # ★ 2026-10-13：预探测池独立于「周期首页探针」——即便懒模式也要起（它只打独立端点）
        if self.pool_enabled and self._pool_task is None:
            self._pool_task = asyncio.create_task(self.pool_loop(), name="resin-pool")
        if self.refresh_seconds <= 0:
            log.info("lazy 模式：不做周期首页探针（失败即换 session）")
            return
        if self._task is None:
            self._task = asyncio.create_task(self._loop(), name="egress-refresh")
            log.info("周期探针模式：每 %ss 刷新全部 session", self.refresh_seconds)

    async def stop(self) -> None:
        if self._expand_task:
            self._expand_task.cancel()
            self._expand_task = None
        if self._pool_task:
            self._pool_task.cancel()
            self._pool_task = None
        if self._task:
            self._task.cancel()
            self._task = None
