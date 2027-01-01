"""框架内置「主动模型测试」（用户 2026-10-08 定案；从 cron 移到框架）。

每小时对**每个站点的可用模型**用 chat 接口实测：
  - 不通过 → **站点级禁止该模型路由**（写 `model_disabled` 表，路由/模型清单即时生效，10s 缓存刷新）
  - 已禁用模型测试成功 → **自动恢复**（删除该行）

所有请求走 **resin 出口**（复用 `tap.egress.SessionManager`，与框架其他出站一致）。
设计约束：并发低（默认 4）、单请求短超时，避免影响正在服务的流量。
"""
from __future__ import annotations

import pathlib

import json

import asyncio
import logging
import time
from collections import Counter

import httpx

from .config import decode_hex_or_plain
from .egress import SessionManager
from .proto import registry as proto_registry

log = logging.getLogger("tap.modelprobe")

# 明显非 chat 的模型（不测、也不入库）——与 state/_in/test_models_chat.py 同表
NONCHAT_KEYS = (
    "image", "imagine", "flux", "dall", "seedream", "kling", "wan-", "hailuo", "diffusion",
    "sdxl", "t2v", "i2v", "r2v", "seedance", "sora", "midjourney",
    "tts", "audio", "speech", "voice", "eleven", "mimo-", "bark", "whisper", "transcrib",
    "asr", "stt", "suno", "music-",
    "embed", "bge-", "gte-", "minilm", "e5-", "rerank", "moderat",
)


def is_nonchat(model: str) -> bool:
    m = model.lower()
    return any(k in m for k in NONCHAT_KEYS)


from . import sitecaps


class _Streamed:
    """流式响应的最小替身：探测路径只需要 status_code 与片段 text。"""

    __slots__ = ("status_code", "text")

    def __init__(self, status_code: int, text: str):
        self.status_code = status_code
        self.text = text


async def _probe(mgr: SessionManager, key: str, base: str, endpoint: str, ua: str, inst: str,
                 model: str, timeout: float, max_tokens: int,
                 auth_style: str = "bearer", protocol: str = "chat",
                 caps: dict | None = None) -> tuple[str, str]:
    """返回 ("ok" | "fail" | "inconclusive", detail)。

    ★ 定性规则（用户 2026-10-08 定案，两轮收紧）：
      fail = **拿到了 HTTP 响应但不是 200** —— 400/401/402/403/404/**429**/**5xx（500/502/503/504…全算）**
             → 禁用该模型路由（304 之外的非 200 一律不视作可用）；
      fail = 拿到非 200，**或**传输层错误换出口重试 3 次仍失败（用户 2026-10-12：传输层错误也计入成功率，
             因为探测之前不换出口、一个被封出口会让整站白测）；
      inconclusive = 429 限流（临时不可用，不动状态）与调度层熔断跳过。
    """
    proxy = mgr.proxy_url(f"modelprobe:{base}", inst)
    # ★ 2026-10-08：按站点 auth_style 构造认证头（与 gateway 一致）。
    #   key-less 站点可能拒非空 dummy Bearer（如 kilo.ai → 401 INVALID_TOKEN），
    #   此时用 "x-api-key" 让 Authorization 缺席（站点忽略该头）→ 匿名 200。
    hdr: dict = {}
    if auth_style == "x-api-key":
        hdr["x-api-key"] = key
    elif auth_style == "both":
        hdr["Authorization"] = f"Bearer {key}"
        hdr["x-api-key"] = key
    elif auth_style == "none":
        pass
    else:
        hdr["Authorization"] = f"Bearer {key}"
    if ua:
        hdr["User-Agent"] = ua
    # ★ 2026-10-10 用户定案：主动测试从「只打 chat」改成 **chat/responses/messages 三协议都测**，
    #   否则会出现「chat 能路由、messages 却给客户端 4xx」的错配（实测很多站 messages 可用但没被用起来）。
    if protocol == "responses":
        body = {"model": model, "input": "Reply OK", "max_output_tokens": max_tokens}
    elif protocol == "messages":
        body = {"model": model, "max_tokens": max_tokens,
                "messages": [{"role": "user", "content": "Reply OK"}]}
        if auth_style == "x-api-key":
            hdr.setdefault("anthropic-version", "2023-06-01")
    else:
        body = {"model": model, "messages": [{"role": "user", "content": "Reply OK"}],
                "max_tokens": max_tokens}

    # ★ 2026-10-15：站点能力层（UA 覆盖 / 身份头 / 强制流式 / 官方工具定义）——
    #   与 gateway 共用同一份实现（tap/sitecaps.py）；caps 为空 = 行为与改动前一致。
    forced_stream = False
    if caps:
        hdr, body, forced_stream = sitecaps.apply_caps(caps, None, protocol, hdr, body)

    async def _post(px: str, hdrs: dict, bdy: dict):
        # ★ 2026-10-25：协议适配层（caps.adapter）—— 探测也要走同一条转换，
        #   否则 adapter 站点永远拿不到 200 → 无指纹 → 客户端不可路由。
        _ad = None
        try:
            _an = str((caps or {}).get("adapter") or "").strip()
            _ad = proto_registry.get(_an) if _an else None
        except Exception:  # noqa: BLE001
            _ad = None
        if _ad is not None:
            _to = httpx.Timeout(connect=10, read=timeout, write=20, pool=20)
            _host = base.split("//")[-1].split("/")[0]
            _ctx = proto_registry.Ctx(site={"host": _host, "base_url": base}, cred={}, key=key,
                                      body=bdy, stream=forced_stream, proxy=px, timeout=_to, ua=ua)
            try:
                _prep = await _ad.prepare(_ctx)
            finally:
                await _ctx.aclose()
            if isinstance(_prep.payload, proto_registry.Direct):
                _r = proto_registry.DirectResponse(_prep.payload)
                try:
                    _st2, _tx2 = _ad.translate_response(_prep.meta or {}, _r.status_code, _r.text)
                    return _Streamed(_st2, _tx2)
                except Exception:  # noqa: BLE001
                    return _r
            _h2 = dict(_prep.headers or {})
            async with httpx.AsyncClient(proxy=px, timeout=_to) as c:
                if isinstance(_prep.payload, proto_registry.Multipart):
                    _r = await c.post(_prep.url, data=_prep.payload.form, headers=_h2)
                else:
                    _r = await c.post(_prep.url, json=_prep.payload, headers=_h2)
            try:
                _st2, _tx2 = _ad.translate_response(_prep.meta or {}, _r.status_code, _r.text)
                return _Streamed(_st2, _tx2)
            except Exception:  # noqa: BLE001
                return _r
        if forced_stream:
            # 上游强制流式（如 opencode.ai/inference）：读一小段即可判 200，不必等全文
            async with httpx.AsyncClient(proxy=px,
                                         timeout=httpx.Timeout(connect=10, read=timeout, write=20, pool=20)) as c:
                async with c.stream("POST", base + endpoint, headers=hdrs, json=bdy) as r:
                    buf, n = "", 0
                    async for ch in r.aiter_bytes():
                        buf += ch.decode("utf-8", "replace")
                        n += len(ch)
                        if n > 8192:
                            break
                    return _Streamed(r.status_code, buf)
        async with httpx.AsyncClient(proxy=px,
                                     timeout=httpx.Timeout(connect=10, read=timeout, write=20, pool=20)) as c:
            return await c.post(base + endpoint, headers=hdrs, json=bdy)

    async def _post_rotating(hdrs: dict, bdy: dict):
        """★ 2026-10-12 用户定案：传输层错误要**换出口重试**（与 gateway 的懒重试铁律一致），
        3 次仍失败才返回 None → 调用方记 fail（计入成功率）。返回 (resp | None, 最后错误类名)。"""
        nonlocal proxy
        last = ""
        for attempt in range(3):
            try:
                return await _post(proxy, hdrs, bdy), ""
            except Exception as e:  # noqa: BLE001
                last = f"{type(e).__name__}"
                if attempt + 1 < 3:
                    newpx = mgr.rotate_now(f"modelprobe:{base}", inst)   # 换新 session = 换出口 IP
                    if newpx:
                        proxy = newpx
                    await asyncio.sleep(0.5)
        return None, last

    try:
        r, _terr = await _post_rotating(hdr, body)
        if r is None:
            # 3 次换出口仍连不上 → 计入成功率（用户 2026-10-12）
            return "fail", f"ConnectError:{_terr}"
        # ★ 2026-10-22（维护 cron r329）：站点级「按出口限流/封锁」在 L1 探测上也换出口重试。
        #   此前只有 gateway 读 caps.rotate_on_status（r322/r323），L1 探测从不换出口 →
        #   kilo.ai 每次 403 出口波次都成片误禁（03:08 一轮 19 模型）。实测同时刻 4 个全新
        #   resin session 打同一模型 4/4 200 ⇒ 403 是出口 IP 被挡，换 session 即可。
        #   caps 为空 = 行为与改动前逐字节一致（rotate_policy 返回空集、0 次重试）。
        _rot_status, _rot_n = sitecaps.rotate_policy(caps or {})
        _rot_tries = 0
        while r is not None and r.status_code in _rot_status and _rot_tries < _rot_n:
            _newpx = mgr.rotate_now(f"modelprobe:{base}", inst)
            if not _newpx:
                break
            _rot_tries += 1
            proxy = _newpx
            r, _terr = await _post_rotating(hdr, body)
            if r is None:
                return "fail", f"ConnectError:{_terr}(rotate{_rot_tries})"
        if _rot_tries:
            log.info("modelprobe %s %s/%s: 站点限流(%s) %d/%d → 换出口重试 → %s",
                     base, protocol, model, r.status_code if r is not None else "ERR",
                     _rot_tries, _rot_n, r.status_code if r is not None else "None")
        if r.status_code == 200:
            # ★ 2026-10-23 r369：200 + HTML（停服页/SPA 壳）不是 chat 响应 → fail。
            #   否则停服主机的间歇 200 会把已禁用模型「假活恢复」（15ai.xyz 实测 24 连 200 → 恢复 5 条）。
            _txt = getattr(r, "text", "") or ""
            try:
                _ct = r.headers.get("content-type") or ""
            except Exception:  # noqa: BLE001
                _ct = ""
            if sitecaps.is_html_payload(_txt, _ct):
                return "fail", "http_200_html"
            return "ok", "http_200"
        # 站点要 max_completion_tokens 的兼容重试
        if r.status_code == 400 and "max_tokens" in r.text and "max_completion" in r.text:
            body2 = dict(body)
            body2.pop("max_tokens", None)
            body2["max_completion_tokens"] = max_tokens
            r2, _e3 = await _post_rotating(hdr, body2)
            if r2 is None:
                return "fail", f"ConnectError:{_e3}"
            if r2.status_code == 200:
                return "ok", "http_200(max_completion_tokens)"
            return "fail", f"http_{r2.status_code}"
        # ★ 2026-10-12 用户定案（三协议化后修正）：**429=限流 → inconclusive**（不动状态），
        #   由调度层对该站熔断+放慢；其余非 200 仍是 fail（402 额度耗尽/401 认证失效/404 模型不存在）。
        #   5xx 暂仍按 fail（原 2026-10-08 规则），是否放宽待用户再定。
        if r.status_code == 429:
            return "inconclusive", "http_429"
        # ★ 认证回退（2026-10-12）：messages/responses 上站点声明的 auth_style 常与实际不符
        #   （实测 kilo.ai 的 /v1/messages 只认 Bearer，声明却是 x-api-key → 401 → 误禁）。
        if r.status_code in (401, 403) and protocol in ("messages", "responses"):
            alt = "bearer" if auth_style == "x-api-key" else "x-api-key"
            hdr2 = {k: v for k, v in hdr.items() if k.lower() not in ("authorization", "x-api-key")}
            if alt == "x-api-key":
                hdr2["x-api-key"] = key
                hdr2.setdefault("anthropic-version", "2023-06-01")
            else:
                hdr2["Authorization"] = f"Bearer {key}"
            r2, _e2 = await _post_rotating(hdr2, body)
            if r2 is None:
                return "fail", f"ConnectError:{_e2}(auth-alt)"
            if r2.status_code == 200:
                return "ok", "http_200(auth-alt)"
            if r2.status_code == 429:
                return "inconclusive", "http_429(auth-alt)"
            return "fail", f"http_{r2.status_code}(auth-alt)"
        return "fail", f"http_{r.status_code}"
    except Exception as e:  # noqa: BLE001
        return "inconclusive", f"{type(e).__name__}"


_DISC_PATH = pathlib.Path(__file__).resolve().parents[1] / "state" / "protocol_discovery.json"
_DISC_TTL = 24 * 3600          # 同一站同一协议的复探间隔
_UNDECLARED = ("responses", "messages")


def _disc_load() -> dict:
    try:
        return json.loads(_DISC_PATH.read_text())
    except Exception:  # noqa: BLE001
        return {}


def _disc_save(d: dict) -> None:
    try:
        _DISC_PATH.write_text(json.dumps(d, ensure_ascii=False, indent=2))
    except Exception:  # noqa: BLE001
        pass


async def discover_protocols(reg, site: dict, mgr, keymap: dict, creds: list, base: str,
                             ua: str, timeout: float, max_tokens: int) -> list[str]:
    """对未声明协议做一次探测；通了就打开标记。返回本轮新启用的协议列表。

    ★ 用户 2026-10-12：三协议 probe 不能只覆盖「已声明」的协议，否则 chat-only 站永远出不来。
    """
    if not creds or not site.get("models"):
        return []
    protos_on = {p for p, on in (site.get("protocols") or {}).items() if on}
    todo = [p for p in _UNDECLARED if p not in protos_on]
    if not todo:
        return []
    disc = _disc_load()
    host = site["host"]
    eps = site.get("endpoints") or {}
    auths = site.get("auth_style") or {}
    model = (site["models"] or ["*"])[0]
    if model == "*" and len(site["models"]) > 1:
        model = site["models"][1]
    enabled: list[str] = []
    for p in todo:
        rec = (disc.get(host) or {}).get(p) or {}
        if rec.get("verdict") == "no" and time.time() - float(rec.get("ts") or 0) < _DISC_TTL:
            continue
        if time.time() - float(rec.get("ts") or 0) < 3600:      # 失败/未定的也别每小时都试
            continue
        key = None
        for c in creds:
            key = keymap.get(c["id"])
            if key:
                break
        if not key:
            continue
        st, detail = await _probe(mgr, key, base, eps.get(p, "/v1/%s" % p), ua,
                                  site.get("instance", "A"), model, timeout, max_tokens,
                                  auth_style=auths.get(p, "bearer"), protocol=p,
                                  caps=sitecaps.caps_of(site))
        disc.setdefault(host, {})[p] = {"verdict": st, "detail": detail, "ts": time.time(), "model": model}
        if st == "ok":
            enabled.append(p)
            protos_on.add(p)
            log.info("modelprobe 协议自动发现：%s 支持 %s（模型 %s，%s）→ 打开标记",
                     host, p, model, detail)
        else:
            log.info("modelprobe 协议自动发现：%s 的 %s 判定 %s（%s）", host, p, st, detail)
    _disc_save(disc)
    if enabled:
        flags = {k: (k in protos_on) for k in ("chat", "responses", "messages")}
        # 直接写库（store 没有 set_site_protocols；upsert_site 需要整行，风险更大）
        # ★ 2026-12-27 postgres-base：原来直接连 sqlite 文件（`health.db` 改成 PG 后会写到陈旧文件）
        #   → 改走 reg.w.run（sqlite / postgres 都能跑，`?` 占位符由 pgstore 兼容层转换）
        reg.w.run(lambda c: c.execute("update sites set protocols=?, updated=? where host=?",
                                      (json.dumps(flags, ensure_ascii=False), time.time(), host)))
        from . import routing
        routing.invalidate_cache()
    return enabled


class _Pacer:
    """站内节流：保证**两次测试请求之间**至少间隔 `delay` 秒（站点限流时用）。

    实现：只把「下一个可发起时刻」串行推进（锁内计算、锁外 sleep）→ 并发仍可重叠在途请求，
    但**发起速率**被限制在 1/delay QPS。delay<=0 时完全不加延时。
    """

    def __init__(self, delay: float):
        self.delay = max(0.0, float(delay))
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        if self.delay <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self.delay
        gap = slot - now
        if gap > 0:
            await asyncio.sleep(gap)


def _pooled_fp_fields(reg, host: str, model: str, proto: str, last_seqs, last_counts,
                      window: float = 604800.0) -> dict | None:
    """把「最近 window 秒的历史行 + 本次各题」一起池化，重算 display 用的判定。

    ★ 2026-12-05 用户定案：display 也取最近 7 天加权/平均（原来只看本次采样）。
      与聚类共用 modeltrace.pooled_verdict()，口径必须一致。
    """
    import time as _t
    from .modeltrace import pooled_verdict
    from .modeltrace.fingerprint import count_numbers as _cn
    now = _t.time()
    rows = []
    try:
        for s in (reg.trace_fp_samples() or []):
            if (s.get("site"), s.get("model"), s.get("protocol")) != (host, model, proto):
                continue
            _ts = float(s.get("ts") or 0.0)
            if not _ts or now - _ts > window:
                continue
            _q = [int(x) for x in str(s.get("seq") or "").replace("|", ",").split(",")
                  if x.strip().lstrip("-").isdigit()]
            _c = [int(x) for x in str(s.get("counts") or "").split(",")
                  if x.strip().lstrip("-").isdigit()]
            if _q or _c:
                rows.append((_ts, _c, _q))
    except Exception:  # noqa: BLE001
        return None
    for _sq in (last_seqs or []):
        if _sq and len(_sq) >= 80:
            rows.append((now, _cn(_sq), list(_sq)))
    if not rows and last_counts:
        rows.append((now, list(last_counts), []))
    return pooled_verdict(rows, window)


def _site_delay(pc: dict, host: str) -> float:
    """该站的测试间隔（秒）：先看 per_site_delay_seconds 覆盖，再看全局默认。"""
    per = pc.get("per_site_delay_seconds") or {}
    if isinstance(per, dict):
        for k, v in per.items():                     # 支持精确 host 或后缀通配（如 "*.ai"）
            if host == k or (k.startswith("*") and host.endswith(k[1:])):
                try:
                    return max(0.0, float(v))
                except Exception:  # noqa: BLE001
                    pass
    try:
        return max(0.0, float(pc.get("inter_request_delay_seconds", 0) or 0))
    except Exception:  # noqa: BLE001
        return 0.0


def _site_timeout(pc: dict, host: str, default: float) -> float:
    """该站的读超时（秒）：先看 per_site_timeout_seconds 覆盖，再看全局默认。

    ★ 2026-10-25 r407：慢模型（如 lunaroute 的 *-background 实测 47–76s）在全局 30s 下
      会被结构性误禁（每轮 ReadTimeout→禁用→客户端 no_route）。缺省值 = 全局配置，
      未配置该段时行为与改动前逐字节一致。
    """
    per = pc.get("per_site_timeout_seconds") or {}
    if isinstance(per, dict):
        for k, v in per.items():                     # 支持精确 host 或后缀通配（如 "*.ai"）
            if host == k or (k.startswith("*") and host.endswith(k[1:])):
                try:
                    return max(1.0, float(v))
                except Exception:  # noqa: BLE001
                    pass
    return default


async def run_cycle(reg, cfg: dict, notices, only_site: str | None = None) -> list[dict]:
    """跑一轮主动测试。返回动作列表（供通知/日志）。"""
    pc = cfg.get("model_probe") or {}
    if not pc.get("enabled", True):
        return []
    concurrency = int(pc.get("concurrency", 4))
    timeout = float(pc.get("request_timeout_seconds", 30))
    base_timeout = timeout                              # ★ r407：站点级超时以它为缺省
    max_tokens = int(pc.get("max_tokens", 32))
    ua = str((cfg.get("upstream") or {}).get("force_user_agent") or "")
    # ★ 站点限流：站内测试间隔 + **整周期上限（默认 1 小时）**（用户 2026-10-08 定案）
    #   延时会被自动收缩，保证一轮体检不会拖过 max_cycle_seconds（否则会撞上下一轮）。
    budget = float(pc.get("max_cycle_seconds", 3600) or 0)
    t_cycle = time.monotonic()
    actions: list[dict] = []
    changed_sites: list[tuple] = []
    sites_todo = [s for s in reg.list_sites() if not (only_site and s["host"] != only_site)]

    for idx, site in enumerate(sites_todo):
        host = site["host"]
        if only_site and host != only_site:
            continue
        if reg.is_banned(host):
            continue
        creds = reg.credentials_for(host)
        if not creds:
            continue
        from .modelvalue import model_allowed
        # ★ 只对「价值 top-N」的模型做主动健康检查（用户 2026-10-08：其他模型不体检、不路由）
        models = [m for m in (site.get("models") or [])
                  if m != "*" and not is_nonchat(m) and model_allowed(site, m)]
        if not models:
            continue
        # ★ 测试选号：用「该模型成功率最高」的凭据（用户 2026-10-08 定案）。
        #   目的：判断「这个模型在这个站上到底能不能用」，不被 0% 的坏号干扰；
        #   **真实请求仍然按健康度加权随机**（见 tap/routing.py，两边策略不同是有意的）。
        from . import routing as _rt
        rates = _rt._rate_map(reg, float(cfg["health"]["window_hours"]))
        default_rate = float(cfg["health"].get("default_rate", 0.70))
        keymap = {c["id"]: decode_hex_or_plain(c["key_hex"]) for c in creds}
        base = site["base_url"].rstrip("/")
        endpoint = (site.get("endpoints") or {}).get("chat", "/v1/chat/completions")
        inst = site.get("instance", "A")
        # ★ r407：本站读超时（per_site_timeout_seconds 覆盖；缺省 = 全局）
        timeout = _site_timeout(pc, host, base_timeout)
        mgr = SessionManager({"resin": cfg["resin"]}, lambda: [], lambda s: [])
        # ★ 站点「按会话串行」时的并发覆盖（用户 2026-10-09 定案）：
        #   个别网关同一 key 只允许一个 turn 在跑，并发 4 会成片 409
        #   （`a turn is already in progress for this conversation`）→ 需降到 1。
        per_conc = (pc.get("per_site_concurrency") or {}).get(host)
        sem = asyncio.Semaphore(int(per_conc) if per_conc else concurrency)
        # ★ 本站有效延时 = min(站点设定, 剩余预算/剩余站点/本站模型数)
        delay = _site_delay(pc, host)
        if delay > 0 and budget > 0:
            left_sites = max(1, len(sites_todo) - idx)
            remaining = max(0.0, budget - (time.monotonic() - t_cycle))
            cap = remaining / left_sites / max(1, len(models))
            if delay > cap:                     # 会撑破一小时 → 收缩（并记日志）
                log.info("modelprobe %s: 站内延时 %.2fs 超出周期预算 → 收缩到 %.2fs",
                         host, delay, cap)
                delay = max(0.0, cap)
        pacer = _Pacer(delay)

        # ★ 用户 2026-10-12：先对**未声明**协议做自动发现（通了就打开标记），否则 chat-only 站永远出不来
        try:
            _new = await discover_protocols(reg, site, mgr, keymap, creds, base, ua, timeout, max_tokens)
            if _new:
                site = dict(site)
                site["protocols"] = dict(site.get("protocols") or {})
                for _p in _new:
                    site["protocols"][_p] = True
        except Exception as _e:  # noqa: BLE001
            log.warning("协议自动发现失败 %s: %s", host, _e)
        protos = [p for p, on in (site.get("protocols") or {}).items() if on] or ["chat"]
        eps_raw = site.get("endpoints") or {}
        eps = {"chat": eps_raw.get("chat", "/v1/chat/completions"),
               "responses": eps_raw.get("responses", "/v1/responses"),
               "messages": eps_raw.get("messages", "/v1/messages")}
        auths = site.get("auth_style") or {}

        n429: dict[str, int] = {}
        throttled: set[str] = set()
        # ★ 2026-11-03（r-boom）：本轮**已确认 401 的号**——key 死了，换任何模型还是 401。
        #   旧实现每个 (模型×协议) 都重新 best_cred，同一个死号被拿去打满 39 个模型
        #   → peai.su 24h 1880 次探测 0 成功、全是 401 风暴。
        dead_creds: set[str] = set()

        def best_cred(m: str, p: str):
            pool = [x for x in creds if x["id"] not in dead_creds]
            if not pool:
                return None                      # 全站号都死了 → 本轮该站一个请求都不再发
            return max(pool, key=lambda c: rates.get((c["id"], p, m), (default_rate, 0))[0])

        async def one(m: str, p: str):
            # ★ 2026-10-12：本站本轮已触发 429 熔断 → 剩余探测直接跳过（不再加重限流）
            if host in throttled:
                return m, p, "inconclusive", "skipped_after_429", "throttled"
            c = best_cred(m, p)
            if c is None:
                return m, p, "inconclusive", "skipped_all_creds_dead", ""
            async with sem:
                await pacer.wait()               # ★ 站内测试间隔（限流保护）
                st, detail = await _probe(mgr, keymap[c["id"]], base, eps[p], ua, inst, m,
                                          timeout, max_tokens,
                                          auth_style=auths.get(p, "bearer"), protocol=p,
                                          caps=sitecaps.caps_of(site))
            if str(detail).startswith("http_401"):
                dead_creds.add(c["id"])          # 号级 401 → 本轮弃用（不动健康状态，交给判定层）
            if "429" in detail:
                n429[host] = n429.get(host, 0) + 1
                if n429[host] == 3:
                    throttled.add(host)
                    log.warning("modelprobe %s: 连续 429 ×3 → 本轮熔断该站剩余探测；"
                                "建议把 model_probe.per_site_delay_seconds[%s] 提高（当前 %.1fs）",
                                host, host, delay)
            return m, p, st, detail, c["id"]

        try:
            results = await asyncio.gather(*[one(m, p) for m in models for p in protos])
        except Exception as e:  # noqa: BLE001
            log.warning("modelprobe %s 失败: %s", host, e)
            continue

        # ★ 用户 2026-10-10 定案：三协议都测，且结论**按 (站点,协议,模型) 三元组生效**。
        #   一个协议通过不再自动放行其它协议；某个协议失败只禁该协议面。
        was_t = reg.disabled_triples()                  # {(site, protocol, model)}
        restored, disabled, inconclusive = [], [], []
        # ★ 2026-10-24（r381）：键级错误（401/402）先**换号复测**再判模型。
        #   实测 llmsrelay.com：8 模型 × 2 协议全被判 402 禁用，而同一时刻 3 个号对 3 个模型 3/3 全
        #   `200json` —— 只是 `best_cred` 在并列时选中了余额耗尽的号（与 apigator 2026-10-14 同族：
        #   「模型整片 402 时先换号复测，别把测试选号问题判成站点坏」）。
        #   只对 `model_probe.cred_failover_sites` 列出的站点生效（每个失败目标最多再多 2 次探测），
        #   避免给「每号每日额度」的站（openllm 型）额外烧额度。
        _failsites = set(pc.get("cred_failover_sites") or [])

        async def _alt_ok(mm: str, pp: str, bad_cid: str) -> bool:
            order = sorted(creds, key=lambda c: rates.get((c["id"], pp, mm), (default_rate, 0))[0],
                           reverse=True)
            order = [c for c in order if c["id"] not in dead_creds]   # ★ 换号复测也只用活号
            tried = 0
            for alt in order:
                if alt["id"] == bad_cid:
                    continue
                if tried >= 2:
                    break
                tried += 1
                async with sem:
                    await pacer.wait()
                    st2, d2 = await _probe(mgr, keymap[alt["id"]], base, eps[pp], ua, inst, mm,
                                           timeout, max_tokens,
                                           auth_style=auths.get(pp, "bearer"), protocol=pp,
                                           caps=sitecaps.caps_of(site))
                if st2 == "ok":
                    return True
                if str(d2).startswith("http_401"):
                    dead_creds.add(alt["id"])
            return False

        for m, p, st, detail, cid in results:
            k = (host, p, m)
            if st == "fail" and host in _failsites and str(detail).startswith(("http_401", "http_402")):
                try:
                    if await _alt_ok(m, p, cid):
                        log.info("modelprobe %s: %s/%s 用号 %s 得 %s → 换号复测通过，不禁用",
                                 host, p, m, str(cid)[-12:], detail)
                        # ★ 归因不变：仍给「失败的号」记一条 401/402 样本（死号才能被账号级规则停用）
                        try:
                            if pc.get("cred_health_from_probe", True):
                                reg.record_health(p, m, host, cid, False,
                                                  "probe_%s" % str(detail).split("(")[0], 0.0)
                        except Exception as e:  # noqa: BLE001
                            log.warning("probe health 回写失败(换号) site=%s cred=%s: %s",
                                        host, str(cid)[-8:], e)
                        st = "ok"
                except Exception as e:  # noqa: BLE001
                    log.warning("modelprobe %s 换号复测失败 %s/%s: %s", host, p, m, e)
            if st == "ok":
                if k in was_t:
                    reg.clear_model_disabled(host, m, protocol=p)   # 按协议恢复
                    restored.append(f"{p}/{m}")
            elif st == "fail":
                disabled.append(f"{p}/{m}")
                reg.set_model_disabled(host, p, m, True,
                                       reason=f"主动测试不通过（{detail}，最高号 {str(cid)[-12:]}）",
                                       by="framework-probe")
                # ★ 2026-10-13 用户定案（A）：把「凭据可归因」的失败也写进 health_events。
                #   否则零流量站（无客户端请求）永远不产生 health 样本 → 账号级规则永不触发
                #   → 死 key 永远 enabled → 启用数不掉 → autoreg 永不补号（mizumi.co 实测）。
                #   只记 401/402；403(CF/WAF/套餐歧义)/404(模型侧)/5xx(站点侧)/ConnectError 不记。
                #   只记失败不记成功：最小改动，避免放大探针权重去豁免某些凭据。
                try:
                    if pc.get("cred_health_from_probe", True):
                        codes = tuple(pc.get("cred_health_codes") or ["http_401", "http_402"])
                        if str(detail).startswith(codes):
                            reg.record_health(p, m, host, cid, False,
                                              "probe_%s" % str(detail).split("(")[0], 0.0)
                except Exception as e:  # noqa: BLE001
                    log.warning("probe health 回写失败 site=%s cred=%s: %s", host, str(cid)[-8:], e)
            else:                       # inconclusive：传输/超时 → 不动状态（下一轮再测）
                inconclusive.append(f"{p}/{m}({detail})")
        if restored or disabled:
            from . import routing
            routing.invalidate_cache()
            actions.append({"site": host, "models_tested": len(models),
                            "disabled": disabled, "restored": restored})
            # ★ 2026-10-12：通知改为**周期末合批**（原先每站一条 → 三协议化后一小时刷几十条）
            changed_sites.append((host, disabled, restored))
            log.info("modelprobe %s: tested=%d disabled=%s restored=%s",
                     host, len(models), disabled[:5], restored[:5])
    # ★ 周期末合批推一条（2026-10-12 用户定案）：避免「每站每轮一条」的通知洪流
    if changed_sites:
        tot_d = sum(len(d) for _, d, _ in changed_sites)
        tot_r = sum(len(r) for _, _, r in changed_sites)
        body = "\n".join("- **%s**：禁用 %d / 恢复 %d（%s）"
                          % (h, len(d), len(r), (", ".join((d or r)[:6]) or "-"))
                          for h, d, r in changed_sites)[:2400]
        try:
            notices.post(
                "model_probe_changes",
                "主动模型测试：本轮 %d 站变更（禁用 %d / 恢复 %d）" % (len(changed_sites), tot_d, tot_r),
                severity="info",
                body=body,
                evidence={"sites": [h for h, _, _ in changed_sites],
                          "disabled_total": tot_d, "restored_total": tot_r,
                          "detail": [{"site": h, "disabled": d[:30], "restored": r[:30]}
                                     for h, d, r in changed_sites][:30]},
                actions=["无需动作；下一轮继续复测（成功自动恢复）"],
            )
        except Exception as e:  # noqa: BLE001
            log.warning("modelprobe 汇总通知失败: %s", e)
    return actions


# ---------------------------------------------------------------- 家族检查（ModelTrace 全量归因）
_TRACE_RUNNING = {"v": False}
# ★ 指纹探测的协议优先级（用户 2026-10-15）：每个模型**只挑一个**可用协议做指纹
#   → 固定顺序保证确定性（否则同一目标在不同轮次可能换协议、留下过期的 (站,模型,协议) 行）。
_PROTO_PREF = ("chat", "messages", "responses")


async def trace_all(reg, cfg: dict, dry_run: bool = False, only_site: str | None = None,
                    limit_models: int = 0, force: bool = False) -> dict:
    """全量「家族检查」：对每个 站点×chat模型 跑 ModelTrace 归因，24h 一轮。

    ★ 只用于「给客户端重命名 + 路由分组」（目录里 `gpt-5.5(≈gpt-5.6-luna)`）；
      **绝不参与健康度/禁用/路由权重**（身份与可用性是两回事）。
    返回统计；`dry_run=True` 只列计划、不发任何请求（零额度，供验收）。
    """
    from .egress import SessionManager
    from .modeltrace import trace

    pc = cfg.get("model_probe") or {}
    tc = pc.get("trace") or {}
    if not dry_run and not pc.get("trace_enabled", False):
        return {"skipped": "trace_enabled=false"}
    if not dry_run and _TRACE_RUNNING["v"]:
        return {"skipped": "previous_round_still_running"}          # ★ 防重叠
    deadline = float(tc.get("deadline_seconds", 150))               # ★ 单题硬上限
    conc = int(tc.get("concurrency", pc.get("concurrency", 4)) or 4)
    max_tokens = int(tc.get("max_tokens", 8000))
    min_prob = float(tc.get("min_prob", 0.8))
    pool_window = float(tc.get("pool_seconds", 604800))   # ★ 2026-12-05：display 取最近 7 天
    min_valid = int(tc.get("min_valid_numbers", 80))
    mode = str(tc.get("protocols", "chat"))                         # chat | all
    health_on_fail = bool(tc.get("health_on_fail", True))
    # ★ 2026-10-13 实测：同站同模型两次高置信度给出不同身份（0.9955 vs 0.8685）
    #   → 单样本不可信。默认「3 次 × 1 题」（与原来 1 次×3 题的请求数相同）+ 多数一致才落标签。
    samples = max(1, int(tc.get("samples_per_target", 3)))
    per_sample_challenges = max(1, int(tc.get("challenges_per_sample", 1)))
    min_agree = max(1, int(tc.get("min_agree", 2)))
    # ★ 2026-10-13 用户要求：探测失败 1h 后重试，只有成功才等 24h
    success_seconds = float(tc.get("success_seconds", pc.get("trace_interval_seconds", 86400)))
    retry_seconds = float(tc.get("retry_seconds", 3600))
    health_cats = set(tc.get("health_categories",
                              ["trace_http_401", "trace_http_402", "trace_timeout", "trace_truncated"]))
    ua = str((cfg.get("upstream") or {}).get("force_user_agent") or "")

    sites = [s for s in reg.list_sites() if not (only_site and s["host"] != only_site)]
    # ★ 用户 2026-10-15 定案（双层健康检测）：**先协议探测（L1），再「选择能用的协议」做指纹测试（L2）**
    #   → L1 已判不通过的 (站,协议,模型) 不进指纹调度（它们在 L1 层已被禁、本就不暴露）。
    l1_disabled = reg.disabled_triples() if hasattr(reg, "disabled_triples") else set()
    plan: list[tuple] = []
    for site in sites:
        host = site["host"]
        if reg.is_banned(host):
            continue
        if not reg.credentials_for(host):
            continue
        protos = [p for p, on in (site.get("protocols") or {}).items() if on] or ["chat"]
        if mode != "all" and "chat" in protos:
            protos = ["chat"]
        from .modelvalue import model_allowed
        models = [m for m in (site.get("models") or [])
                  if m != "*" and not is_nonchat(m) and model_allowed(site, m)]
        if limit_models:
            models = models[:limit_models]
        # 协议优先顺序（只影响"选哪一个"，不影响是否测）：chat > messages > responses > 其它
        ordered = ([p for p in _PROTO_PREF if p in protos]
                   + [p for p in protos if p not in _PROTO_PREF])
        # ★★ 用户 2026-10-15 规格：**每个模型只选一个协议**做指纹测试。
        #   场景：一个站 4 个模型分别只支持 chat / messages / responses / messages+responses
        #   → L1 先分辨每个模型支持哪些协议（逐 (站,协议,模型) 写 model_disabled），
        #   这里再为每个模型挑**一个**它真支持的协议（`l1_disabled` 已排除不支持的）；
        #   **多协议模型也只测一个**（第 4 个模型只选一个协议）→ 每模型 1 次探测，
        #   所以 `trace.protocols: all` **不会**让开销 ×协议数。
        eps = site.get("endpoints") or {}
        for m in models:
            for p in ordered:
                if p not in eps:                     # ★ 2026-10-17：未声明该协议端点 → 不排进计划
                    continue
                if (host, p, m) in l1_disabled:      # ★ L1 判该模型不支持此协议 → 换下一个
                    continue
                plan.append((site, m, p))
                break                                # ★ 只选一个协议

    sched = reg.trace_schedules() if hasattr(reg, "trace_schedules") else {}
    now_ts = time.time()
    # ★ 用户 2026-10-15：过期超过 max_overdue_hours 的目标 → 自动丢弃（从调度表删除），不再排队
    max_overdue = float(tc.get("max_overdue_hours", 0) or 0) * 3600
    expired = []
    if max_overdue > 0 and not dry_run:
        for _it in plan:
            _k = (_it[0]["host"], _it[1], _it[2])
            _nx = (sched.get(_k) or {}).get("next_ts") or 0
            if _nx and now_ts - _nx > max_overdue:
                expired.append(_k)
        if expired:
            try:
                reg.w.run(lambda cc: [cc.execute(
                    "delete from trace_schedule where site=? and model=? and protocol=?", k) for k in expired])
                log.warning("自动丢弃过期>%.0fh 的目标 %d 个：%s",
                            max_overdue / 3600, len(expired),
                            Counter(k[0] for k in expired).most_common(6))
            except Exception as e:  # noqa: BLE001
                log.warning("过期丢弃失败: %s", e)
    due_plan, not_due = [], 0
    for _it in plan:
        _k = (_it[0]["host"], _it[1], _it[2])
        _nx = (sched.get(_k) or {}).get("next_ts") or 0
        if _k in expired:      # 已在上方从调度表删除 → 本轮不再排
            continue
        if force or _nx <= now_ts:
            due_plan.append(_it)
        else:
            not_due += 1
    if not dry_run:
        plan = due_plan                                   # ★ 只跑到期目标（重启不再从头扫）

    stats = {"sites": len({x[0]["host"] for x in plan}), "targets": len(plan),
             "due": len(due_plan), "skipped_not_due": not_due, "dropped_expired": len(expired) if not dry_run else 0,
             "confident": 0, "inconclusive": 0, "unstable": 0, "health_events": 0, "identities": [],
             "dry_run": dry_run, "protocols_mode": mode, "deadline_seconds": deadline}
    if dry_run:
        log.info("trace_all(dry_run)：总目标 %d，到期可跑 %d，未到期跳过 %d（%d 站点；模式=%s；单题上限=%.0fs）",
                 len(plan), len(due_plan), not_due, stats["sites"], mode, deadline)
        for site, m, p in plan[:20]:
            log.info("   · %s / %s / %s", site["host"], m, p)
        if len(plan) > 20:
            log.info("   …（其余 %d 个略）", len(plan) - 20)
        return stats

    def sched_set(site0, model0, proto0, ok: bool, detail: str = "") -> None:
        """写该目标的下次运行时间：成功 → now+success_seconds；失败 → now+retry_seconds。"""
        try:
            reg.set_trace_schedule(site0["host"], model0, proto0,
                                   time.time() + (success_seconds if ok else retry_seconds), ok, detail)
        except Exception as e:  # noqa: BLE001
            log.warning("写 trace_schedule 失败 %s/%s: %s", site0.get("host"), model0, type(e).__name__)

    _TRACE_RUNNING["v"] = True
    sem = asyncio.Semaphore(conc)
    done = {"n": 0}

    async def one(site, model, proto):
        host = site["host"]
        creds = reg.credentials_for(host)
        if not creds:
            return
        cred = creds[0]
        key = keymap_prepare(cred)
        # ★ 2026-10-19 维护 cron：L2 原来固定用 creds[0]（按 id 字典序 = 最早注册的号）。
        #   该号一旦月度额度耗尽，trace 的长 prompt 恒 402 billing_error →
        #   每次指纹测试都记 trace_http_402 → 站级健康度被算成 0% → 假性禁站
        #   （实测 exerati.com：10 个启用号里仅 creds[0] 长 prompt 402，其余 9 个 200）。
        #   处置：一次采样若全部子请求都是 401/402（key 级错误），换下一个启用号重试该采样，
        #   最多换 min(len(creds),3) 个；换号后健康/指纹归属都用实际发请求的那个号。
        _cred_i = 0
        base = (site.get("base_url") or "").rstrip("/")
        ep = (site.get("endpoints") or {}).get(proto)
        if not ep:
            # ★ 2026-10-17：站没声明该协议端点 → **不测**。禁止回退 /v1/chat/completions，
            #   否则会把 messages/responses 标签打在 chat 请求上，产出「假协议」指纹数据。
            return
        auth_style = ((site.get("auth_style") or {}).get(proto)
                      or (site.get("auth_style") or {}).get("chat") or "bearer")
        delay = _site_delay(pc, host)
        async with sem:
            if delay > 0:
                await asyncio.sleep(delay)
            votes: dict[str, list] = {}
            best_p = 0.0
            best_valid = 0
            answered = False          # ★ 站点是否真答出过有效数字（与置信度无关）
            last_fp = ""              # ★ 最近一次拿到的短指纹 id
            last_counts = None
            last_seqs = None          # ★ 原始数字序列
            last_best = ""
            last_margin = None        # ★ 2026-10-16：最近一次 top1−top2 间距（显示层报名字第二判据）
            for _ in range(samples):
                try:
                    for _attempt in range(min(len(creds), 3)):
                        r = await trace(mgr, key, base, ep, ua, site.get("instance", "A"), model,
                                        auth_style=auth_style, protocol=proto, timeout=deadline,
                                        max_tokens=max_tokens, min_prob=min_prob,
                                        min_valid_numbers=min_valid,
                                        challenges=per_sample_challenges,
                                        caps=sitecaps.caps_of(site))
                        _codes = {str(cs.get("http") or "") for cs in (r.get("challenge_stats") or [])}
                        if _codes and _codes <= {"401", "402"} and len(creds) > 1:
                            _cred_i = (_cred_i + 1) % len(creds)
                            cred = creds[_cred_i]
                            key = keymap_prepare(cred)
                            log.warning("trace %s/%s 号级错误(%s) → 换号重试 %s",
                                        host, model, ",".join(sorted(_codes)), cred["id"])
                            continue
                        break
                except Exception as e:  # noqa: BLE001
                    log.warning("trace %s/%s 异常: %s", host, model,
                                ("%s: %s" % (type(e).__name__, e))[:160])
                    continue
                done["n"] += 1
                if any(bool(d.get("accepted")) for d in (r.get("diag") or [])) \
                        or (r.get("valid_numbers") or 0) >= min_valid:
                    answered = True
                    # ★ 2026-10-14 修复：不得把采集绑在 fp 上 —— fp 已停产(FP_ID_DISABLED)，
                    #   绑着会让 trace_fp_hist 永远为空、指纹簇无从聚类。
                    if r.get("counts"):
                        last_counts = r.get("counts")
                        last_seqs = r.get("seqs")
                        last_best = (r.get("identity") or last_best)
                        if r.get("margin") is not None:
                            last_margin = r.get("margin")
                        # ★★ 2026-10-15：**指纹只由聚类分配，不允许第二套写法**。
                        #   历史教训（真踩）：这里曾用 `stable_fp_id()` 算一个 6 位 hex 当显示 id
                        #   （当初为「一轮即发、不等 6 轮」），结果与 `cluster_trace_fps()` 的簇号 `kNN`
                        #   **两套并存** —— 且 hex 是**逐目标哈希、不做归并**（实测 34 个 hex 全部 x1，
                        #   同一个后端拿到不同 id），更糟的是：目标先拿到 hex → 聚类的粘性检查把它
                        #   全部 `kept` 跳过（日志 `assigned_new: 0`）→ **k 簇从此再也不会产生**。
                        #   → 这里**一律不写 fp**（`last_fp` 留空；`set_trace_fp` 的粘性 SQL 会保留旧值），
                        #   交由 `trace_all()` 末尾的 `cluster_trace_fps()` 统一分配/归并
                        #   （聚类闸门已撤：`min_rows=1 / thr_agree=0.0` → 当轮即出，不必等 6 轮 ✓）。
                    last_fp = ""
                if (r.get("valid_numbers") or 0) > best_valid:      # ★ 不管是否 confident 都记真实有效数
                    best_valid = r.get("valid_numbers") or 0
                if r.get("confident"):
                    votes.setdefault(r["identity"], []).append(r.get("prob") or 0)
                    if (r.get("prob") or 0) > best_p:
                        best_p = r.get("prob") or 0
                if health_on_fail:
                    for cs in (r.get("challenge_stats") or []):
                        code = str(cs.get("http") or "")
                        cat = ""
                        if code in ("401", "402"):
                            cat = "trace_http_%s" % code
                        elif not code:
                            cat = "trace_timeout"          # 没拿到状态码 = 超时/传输层失败
                        elif (str(cs.get("finish") or "") == "length"
                              and int(cs.get("numbers") or 0) < min_valid):
                            cat = "trace_truncated"        # 预算被吃光 → 无有效数字
                        if cat and cat in health_cats:
                            try:
                                reg.record_health(proto, model, host, cred["id"], False, cat, 0.0)
                                stats["health_events"] += 1
                            except Exception:  # noqa: BLE001
                                pass
                            break
            if not votes:
                # ★ 用户 2026-10-13 定稿：**问题都答了、只是置信度不够 → 24h**；真答不出来才 1h。
                stats["inconclusive"] += 1
                if answered:
                    stats["low_conf"] = stats.get("low_conf", 0) + 1
                    try:
                        reg.set_trace_fp(host, model, proto, last_fp, best_p, last_best,
                                         best_valid, last_counts, last_margin)
                        # ★ 用户 2026-10-15：每题一行（原版 trace 形式：3 次独立请求 × 1 题）
                        _seqs = last_seqs or []
                        if _seqs:
                            from .modeltrace.fingerprint import parse_numbers as _pn, count_numbers as _cn
                            for _sq in _seqs:
                                if _sq and len(_sq) >= 80:
                                    reg.add_trace_fp_sample(host, model, proto, _cn(_sq),
                                                            best_p, last_best, len(_sq), [_sq])
                        else:
                            reg.add_trace_fp_sample(host, model, proto, last_counts,
                                                    best_p, last_best, best_valid, last_seqs)
                        _pv = _pooled_fp_fields(reg, host, model, proto, last_seqs, last_counts,
                                                pool_window)
                        if _pv:                      # ★ 7 天池化覆盖单次判定
                            reg.set_trace_fp(host, model, proto, last_fp, _pv["prob"],
                                             _pv["best"], best_valid, _pv["counts"], _pv["margin"])
                    except Exception as e:  # noqa: BLE001
                        log.warning("写 trace_fp 失败 %s/%s: %s", host, model, type(e).__name__)
                    sched_set(site, model, proto, True, "low_conf:答了但置信不足")
                    log.info("trace · %s/%s/%s：已答出有效数字但置信不足 → 24h 后再测",
                             host, model, proto)
                else:
                    stats["no_answer"] = stats.get("no_answer", 0) + 1
                    sched_set(site, model, proto, False, "no_answer:未答出有效数字")
                return
            win, probs = max(votes.items(), key=lambda kv: (len(kv[1]), max(kv[1])))
            stats["samples_seen"] = stats.get("samples_seen", 0) + sum(len(v) for v in votes.values())
            if len(probs) < min_agree:
                # ★ 票数不足 → 不落标签（身份可能随后端漂移；留旧标签不动）
                stats["unstable"] = stats.get("unstable", 0) + 1
                sched_set(site, model, proto, True, "unstable:票数不足")
                log.info("trace ~ %s/%s/%s：票数不足（%s，需 %d）→ 不落标签（下轮 24h 后）",
                         host, model, proto, {k: len(v) for k, v in votes.items()}, min_agree)
                return
            try:
                reg.set_model_identity(host, model, proto, win, max(probs) or best_p, best_valid,
                                       "modeltrace:%d/%d" % (len(probs), samples))
                stats["confident"] += 1
                try:
                    reg.set_trace_fp(host, model, proto, last_fp, max(probs) or best_p, win,
                                     best_valid, last_counts, last_margin)
                    _seqs = last_seqs or []
                    if _seqs:
                        from .modeltrace.fingerprint import parse_numbers as _pn, count_numbers as _cn
                        for _sq in _seqs:
                            if _sq and len(_sq) >= 80:
                                reg.add_trace_fp_sample(host, model, proto, _cn(_sq),
                                                        max(probs) or best_p, win, len(_sq), [_sq])
                    else:
                        reg.add_trace_fp_sample(host, model, proto, last_counts,
                                                max(probs) or best_p, win, best_valid, last_seqs)
                    _pv = _pooled_fp_fields(reg, host, model, proto, last_seqs, last_counts,
                                            pool_window)
                    if _pv:                          # ★ 7 天池化覆盖单次判定
                        reg.set_trace_fp(host, model, proto, last_fp, _pv["prob"],
                                         _pv["best"], best_valid, _pv["counts"], _pv["margin"])
                except Exception:  # noqa: BLE001
                    pass
                sched_set(site, model, proto, True, "confident:%s" % win)
                stats["identities"].append({"site": host, "model": model, "protocol": proto,
                                            "identity": win, "prob": round(max(probs), 4),
                                            "agree": "%d/%d" % (len(probs), samples),
                                            "votes": {k: len(v) for k, v in votes.items()}})
                log.info("trace ✓ %s/%s/%s → %s p=%.4f（一致 %d/%d，票数 %s）",
                         host, model, proto, win, max(probs), len(probs), samples,
                         {k: len(v) for k, v in votes.items()})
            except Exception as e:  # noqa: BLE001
                log.warning("写 model_identity 失败 %s/%s: %s", host, model, type(e).__name__)

    mgr = SessionManager({"resin": cfg["resin"]}, lambda: [], lambda s: [])
    try:
        await asyncio.gather(*[one(s, m, p) for s, m, p in plan])
    finally:
        _TRACE_RUNNING["v"] = False
    try:
        from .modeltrace import cluster_trace_fps
        cstats = cluster_trace_fps(
            reg,
            migrate_check=bool(tc.get("migrate_check", True)),
            thr_join=float(tc.get("cluster_join", 0.25)),
            thr_merge=float(tc.get("cluster_merge", 0.9)),
            do_merge=bool(tc.get("cluster_merge_enabled", True)),
            rebuild=bool(tc.get("cluster_rebuild", False)),
            merge_small_max=int(tc.get("cluster_merge_small_max", 3)),
            pool_window=float(tc.get("cluster_pool_seconds", 86400)),
        )
        if cstats:
            log.info("指纹簇：%s", cstats)
    except Exception as e:  # noqa: BLE001
        log.warning("指纹聚类失败: %s", e)
    log.info("trace_all 完成：目标 %d，confident %d，inconclusive %d（其中 low_conf %d / 无票 %d / no_answer %d），unstable %d，健康事件 %d（未到期跳过 %d）",
             stats["targets"], stats["confident"], stats["inconclusive"],
             stats.get("low_conf", 0),
             max(0, stats["inconclusive"] - stats.get("low_conf", 0) - stats.get("no_answer", 0)),
             stats.get("no_answer", 0),
             stats.get("unstable", 0), stats["health_events"], stats.get("skipped_not_due", 0))
    return stats


def keymap_prepare(cred: dict) -> str:
    """凭据 key → 明文（hex: 前缀兼容）。"""
    from .config import decode_hex_or_plain
    return decode_hex_or_plain(cred.get("key_hex") or "")
