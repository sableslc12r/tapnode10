"""路由层：**不排除任何账号**，概率按健康度加权随机。

用户 2026-10-07 定案（第二版）：
  ① **不把任何账号排除出路由**（原来按 >10% 过滤的做法已取消）；
  ② 权重 = 该账号该 (协议,模型) 的 24h 健康度，**最低 1%**（`health.route_min_rate`）——
     所以健康度 0% 的账号仍会拿到约 1% 的流量（保持有数据流动，能自然恢复或被规则禁用）；
  ③ 无数据（新号/新模型）按 `health.default_rate`（默认 0.70）算，让新号有机会被调用；
  ④ 站点被禁用、协议不支持、模型不匹配、账号被禁用 → 不参与。

⚠️ 模型列表是另一条线：**只有 (账号×模型) 健康度达到 10% 才让模型出现在列表里**（见 `catalog.py`）。

健康度查询有 10s 内存缓存（避免每个请求都打 sqlite）。
"""
from __future__ import annotations

import logging
import random
import threading
import time

log = logging.getLogger("tap.routing")

_CACHE: dict = {"ts": 0.0, "data": {}}
_CACHE_TTL = 10.0
_LOCK = threading.Lock()


def _rate_map(reg, window_hours: float) -> dict:
    """{(credential_id, protocol, model): (rate, samples)}，带 TTL 缓存。"""
    now = time.time()
    with _LOCK:
        if now - _CACHE["ts"] < _CACHE_TTL and _CACHE["data"]:
            return _CACHE["data"]
    rows = reg.credential_triple_stats(window_hours)
    data = {(r["credential_id"], r["protocol"], r["model"]): (r["rate"], r["samples"]) for r in rows}
    with _LOCK:
        _CACHE["ts"] = now
        _CACHE["data"] = data
    return data


def invalidate_cache() -> None:
    with _LOCK:
        _CACHE["ts"] = 0.0
        _DIS["ts"] = 0.0
        _FP["ts"] = 0.0
        # ★ 2026-12-27 postgres-base：sites / bans / credentials 也加了 10s 缓存
        #   （PG 下列表/凭据查询的解码成本远高于 sqlite，per-request 全量读会把 CPU 打满）
        _SITES["t"] = 0.0
        _BANNED["t"] = 0.0
        _CREDS.clear()
        _CREDS_ALL["t"] = 0.0
        _CREDS_ALL["d"] = None
        # ★ fanout（`$any$contains$…$`）的两级缓存也一起失效 —— 否则改了模型/指纹后
        #   客户端拿到的池子最多要等 10s 才更新（与其它缓存同口径）。
        _ANY_IDS["t"] = 0.0
        _ANY_POOL.clear()
        try:
            _FP_CACHE["t"] = 0.0
        except Exception:  # noqa: BLE001
            pass
    try:                    # ★ 2026-12-27：pgstore 的 disabled_credentials() 10s 缓存一起失效
        from . import pgstore
        pgstore.invalidate_cred_cache()
    except Exception:       # noqa: BLE001
        pass


# ★ 2026-12-27：这三个读集原来没有缓存（每个 candidates() 都打 DB）。sqlite 下便宜，
#   postgres 下 psycopg 逐行解码很贵（实测 candidates 子树吃 84% CPU）→ 同 10s TTL 缓存。
_SITES: dict = {"t": 0.0, "d": None}
_BANNED: dict = {"t": 0.0, "d": None}
_CREDS: dict = {}
_CREDS_ALL: dict = {"t": 0.0, "d": None}   # {site: [enabled 凭据行]}（一次全量读，TTL 同 _CACHE_TTL）


def _sites(reg):
    now = time.time()
    with _LOCK:
        d = _SITES["d"]
        if d is not None and now - _SITES["t"] < _CACHE_TTL:
            return d
    d = reg.list_sites()
    with _LOCK:
        _SITES.update({"t": now, "d": d})
    return d


def _banned(reg) -> set:
    now = time.time()
    with _LOCK:
        d = _BANNED["d"]
        if d is not None and now - _BANNED["t"] < _CACHE_TTL:
            return d
    b = {h for h, v in reg.banned_hosts().items() if v.get("active")}
    with _LOCK:
        _BANNED.update({"t": now, "d": b})
    return b


def _creds(reg, host: str) -> list:
    # ★ 2026-12-31：一次读全量 enabled 凭据（credentials_grouped）+ 10s 缓存。
    #   原来每站一次 credentials_for() → 节点侧（PG 走 iroh 往返 ~50ms）光这一段就
    #   284 站 × 54ms ≈ 15s，/v1/models 打到入口 15s 超时 000（node8 实测 16s）。
    now = time.time()
    if _CREDS_ALL["d"] is not None and now - _CREDS_ALL["t"] < _CACHE_TTL:
        return _CREDS_ALL["d"].get(host, [])
    fn = getattr(reg, "credentials_grouped", None)
    if fn is not None:
        d = fn()
        _CREDS_ALL["t"] = now
        _CREDS_ALL["d"] = d
        return d.get(host, [])
    hit = _CREDS.get(host)
    if hit and now - hit[0] < _CACHE_TTL:
        return hit[1]
    d = reg.credentials_for(host)
    _CREDS[host] = (now, d)
    return d


# (站点×协议×模型) 主动测试禁用表（用户 2026-10-08）—— 10s 缓存，与健康率同 TTL
_DIS: dict = {"ts": 0.0, "data": set()}

# ★ 已产出指纹的 (site, model, protocol) 集合（用户 2026-10-15 定案）—— 10s 缓存
_FP: dict = {"ts": 0.0, "data": (set(), set(), False)}


def _fp_set(reg):
    """已有指纹的 `{(site, model)}` 集合（TTL 10s）。

    ★ 用户 2026-10-15 定案：**指纹必须测；测不出的客户端看不到**。
      暴露（catalog）与路由（candidates）共用这一门槛 —— 理由是「不烧额度证明模型能用，
      客户会用得很难受」，所以只有已交付指纹（客户端 id 的 `-fp-<簇号>` 后缀）的目标才算「证明过」。

    ★★ **键按 (site, model) 判，不按协议** —— 为什么（两条都实测过）：
      ① 指纹标识的是**后端**，与协议无关；而 L2 只跑 `trace.protocols` 里那几档（当前 chat）→
         若按三元组判，`messages`/`responses` 会**永远 no_route** ✗
         （2026-10-15 真踩：messages 累计 491 条 no_route、近 3h ok=0）。
      ② **协议维度的可用性由 L1 逐协议独立探测**（`run_cycle` 的 `protos` = 该站所有启用协议），
         所以"这个协议到底通不通"已经被证明了，L2 只补"后端是谁" ✓。
      ★ 反向也成立：**只启用 `messages` 的站/模型照样会被指纹探测** ——
        `trace_all` 的 `protos` 取该站全部启用协议，只有**当 chat 也在其中**时才收窄成 `["chat"]`
        → messages-only 的站会直接以 `messages` 进入 L2 ✓（无需改配置）。
      ✗ 不要引入"按协议集合自适应"的全局开关 —— 一个 messages-only 的站会把全局切成按三元组判，
        反而把其它站的 messages/responses 暴露面全砍掉（2026-10-15 设计陷阱）。
    """
    now = time.time()
    with _LOCK:
        if now - _FP["ts"] < _CACHE_TTL:
            return _FP["data"]
    data = set()
    try:
        data = {(r["site"], r["model"])
                for r in (reg.trace_fps() if hasattr(reg, "trace_fps") else [])
                if (r.get("fp") or "").strip()}
    except Exception:  # noqa: BLE001
        data = set()
    with _LOCK:
        _FP["ts"] = now
        _FP["data"] = data
    return data


def _disabled_set(reg) -> set:
    """已被主动 chat 测试禁用路由的 (site, protocol, model) 集合（TTL 10s）。"""
    now = time.time()
    with _LOCK:
        if now - _DIS["ts"] < _CACHE_TTL:
            return _DIS["data"]
    try:
        data = set(reg.disabled_models().keys())
    except Exception:  # noqa: BLE001
        data = set()
    with _LOCK:
        _DIS["ts"] = now
        _DIS["data"] = data
    return data


def _model_match(site: dict, model: str, allow_wildcard: bool = False) -> bool:
    """站点是否接这个模型（**按真实名**）。已由 `candidates()` 内的逐站别名解析 +
    `model_allowed` 取代；保留供历史脚本/调试引用，勿在新代码里用。"""
    models = site.get("models") or []
    if not models:
        return False
    ok = (model in models) or (allow_wildcard and "*" in models)
    if not ok:
        return False
    # ★ 模型价值 top-N 过滤（用户 2026-10-08）：该站价值排名之外的模型**不路由**
    from .modelvalue import model_allowed
    return model_allowed(site, model)


_FP_CACHE: dict = {"t": 0.0, "by3": {}, "by2": {}, "cid": {}}


def _fp_cache(reg, trace_cfg: dict | None = None) -> dict:
    """trace_fp 的 10s 缓存：按三元组 / 按 (站,模型) / 按客户端指纹 id。"""
    now = time.time()
    with _LOCK:
        if _FP_CACHE["t"] and now - _FP_CACHE["t"] < _CACHE_TTL:
            return _FP_CACHE
    try:
        rows = reg.trace_fps() if hasattr(reg, "trace_fps") else []
    except Exception:  # noqa: BLE001
        rows = []
    by3, by2, cid = {}, {}, {}
    from .catalog import _row_ident, ident_to_client_id, UNKNOWN_LABEL
    for x in rows:
        by3[(x["site"], x["model"], x["protocol"])] = x
        k = (x["site"], x["model"])
        cur = by2.get(k)
        if cur is None or (not cur.get("fp") and x.get("fp")):
            by2[k] = x
        try:
            c = ident_to_client_id(_row_ident(x, trace_cfg))
        except Exception:  # noqa: BLE001
            c = ""
        if c and c != UNKNOWN_LABEL:
            cid.setdefault(c, set()).add(k)
    with _LOCK:
        _FP_CACHE.update({"t": now, "by3": by3, "by2": by2, "cid": cid})
    return _FP_CACHE


def candidates(reg, protocol: str, model: str, health_cfg: dict, allow_wildcard: bool = False,
               trace_cfg: dict | None = None) -> list[dict]:
    """返回 [{site, credential, rate, samples, weight}] —— **粒度到账号，且不排除任何账号**。

    权重 = max(健康度, `route_min_rate`)：健康度 0% 的账号也有 1% 的权重（不排除出路由）。

    ★ 但有一层 **(站点 × 协议 × 模型) 聚合过滤**（用户 2026-10-08 定案）：
      把该站**所有启用账号**在该模型上的样本聚合，若 `样本 ≥ model_filter_min_samples`
      且 `聚合成功率 < min_route_rate` → **该站不再作为这个模型的候选**。
      理由：单个 (账号×模型) 的失败不该拖累整站/整账号，但「某站某模型整体就是坏的」
      （如 kapibala 的 deepseek-v4-flash-0731 全 403、lxg2it 的 claude-opus-5-5 全 429/402）
      就不该继续吃流量 —— 只切这一个「站点×模型」组合，别的站/别的模型不受影响。
      样本不足门槛的模型（如 lxg2it 的 voxtral-small n=1）**不会被这条误伤**。
    """
    banned = _banned(reg)
    # ★ 2026-10-13（Phase 3）/ 2026-11-22 换格式：模型 id 可能带身份后缀
    #   （`gpt-5.5-inferred-gpt-5.6-luna` / `gpt-5.5-fp-k11`，旧括号形态仍兼容）
    #   → 一律用裸名做匹配/过滤/统计；后缀只用来筛「身份匹配的站点」。
    from .catalog import (ID_FP, ID_INFERRED, UNKNOWN_LABEL, parse_model_id,
                          resolve_model)
    from .modelvalue import model_allowed
    model, _want_ident = parse_model_id(model)
    # ★ 2026-12-25 用户定案：客户端 id 只显示指纹本身（真身名 / kNN 簇号）。
    #   无后缀的裸 id 先按「指纹身份」匹配（跨站点/跨真实模型），命中就用指纹身份路由；
    #   未命中才走旧的「真实名/显示名」解析路径。
    from .catalog import _row_ident, ident_to_client_id
    _fp = _fp_cache(reg, trace_cfg) if not _want_ident else None
    _cid_pairs = _fp["cid"].get(model) if _fp is not None else None
    wfloor = float(health_cfg.get("route_min_rate", 0.01))    # ★ 权重地板 1%
    floor = float(health_cfg.get("min_route_rate", 0.10))      # 站点×模型过滤阈值
    mf_on = bool(health_cfg.get("model_filter_enabled", True))
    mf_min = int(health_cfg.get("model_filter_min_samples", 3))
    default_rate = float(health_cfg.get("default_rate", 0.70))
    win = float(health_cfg["window_hours"])
    rates = _rate_map(reg, win)
    disabled = _disabled_set(reg)             # ★ 主动测试禁用（用户 2026-10-08）
    fps = _fp_set(reg)                        # ★ 已产出指纹（用户 2026-10-15）；按 (站,模型) 判
    out: list[dict] = []
    for site in _sites(reg):
        host = site["host"]
        if host in banned:
            continue
        if not site["protocols"].get(protocol):
            continue
        # ★ 2026-10-10：站点可能「声明了协议但没配 endpoint」→ 这里必须过滤掉，
        #   否则 gateway 取 site["endpoints"][protocol] 会 KeyError → 客户端拿到 500。
        if protocol not in (site.get("endpoints") or {}):
            continue
        if _cid_pairs is not None:
            # ★ 2026-12-25：客户端 id 是指纹身份 → 直接用指纹库里的 (站, 真实名) 候选
            reals = sorted({real for (s, real) in _cid_pairs if s == host})
        else:
            # ★ 2026-10-15 用户定案：客户端清单里的模型名已删掉 free（`catalog.display_model`）
            #   → 客户端会带**显示名**来请求。这里先**逐站**把它解析成上游真实名 `real`，
            #   其后所有查表（身份/指纹/禁用/健康率）一律用 `real` —— 与 L1/L2 探测同口径。
            #   ⚠️ 不能建全局映射：实测 22 个显示名**同时是别的站的真实名**
            #      （`auto` / `deepseek-v4.1-flash` / `google/gemma-3-4b-it` …）→ 全局改名会漏候选。
            _r = resolve_model(site, model, allow_wildcard)
            reals = [_r] if _r is not None else []
        for real in reals:
            _smodels = site.get("models") or []
            if real not in _smodels and not (allow_wildcard and "*" in _smodels):
                continue                             # 指纹行可能来自已下架的模型名 → 不路由
            if not model_allowed(site, real):        # ★ 价值 top-N（按真实名；显示名不在站点清单里）
                continue
            if _want_ident:
                # ★ 2026-10-13：`-fp-<簇号>` 按【指纹】筛站（同指纹 = 同后端）；`-inferred-<真身>` 按身份筛
                # ★ 2026-10-16 用户定案：`≈X` 的「身份」改为**与显示层同一判据**（prob + margin 门槛，
                #   见 `catalog.name_gate`）——否则客户端拿到的 `-inferred-<真身>` 会路由到不以该名显示的目标。
                _got = None
                try:
                    _cache = _fp_cache(reg, trace_cfg)
                    _row = _cache["by3"].get((host, real, protocol)) or _cache["by2"].get((host, real)) or {}
                    if str(_want_ident).startswith(ID_FP):
                        _got = ID_FP + (_row.get("fp") or "")
                    else:
                        from .catalog import name_gate
                        _nm = name_gate(_row, trace_cfg)
                        _got = (ID_INFERRED + _nm) if _nm else UNKNOWN_LABEL
                except Exception:  # noqa: BLE001
                    _got = None
                if _want_ident and _got != _want_ident:
                    continue
            elif _cid_pairs is not None:
                # 新格式：该协议有精确行时，行的指纹身份必须仍等于请求的 id
                _ex = _fp["by3"].get((host, real, protocol))
                if _ex is not None:
                    try:
                        if ident_to_client_id(_row_ident(_ex, trace_cfg)) != model:
                            continue
                    except Exception:  # noqa: BLE001
                        continue
            if (host, protocol, real) in disabled:   # 主动测试判失败 → 该站不接这个模型
                continue
            # ★ 用户 2026-10-15 定案：**指纹测不出的客户端看不到** —— 没有指纹 = 没被证明过可用。
            #   裸名请求与带后缀请求一视同仁；**按 (site, model) 判**（指纹=后端身份，与协议无关；
            #   协议可用性由 L1 逐协议证明。按协议判会把 messages/responses 全打死 ✗）。
            if (host, real) not in fps:
                continue
            creds = _creds(reg, host)
            if mf_on and creds:
                # (站点 × 协议 × 模型) 聚合：跨该站所有启用账号
                agg_n, agg_ok = 0, 0.0
                for cred in creds:
                    rr = rates.get((cred["id"], protocol, real))
                    if rr:
                        agg_n += rr[1]
                        agg_ok += rr[0] * rr[1]
                if agg_n >= mf_min and agg_n and (agg_ok / agg_n) < floor:
                    continue                      # 该站这个模型整体不健康 → 不接
            for cred in creds:
                rate, n = rates.get((cred["id"], protocol, real), (None, 0))
                if rate is None:
                    rate = default_rate          # 没数据 → 默认率（新号有机会被调用）
                _cand = {"site": site, "credential": cred, "rate": rate, "samples": n,
                         "weight": max(rate, wfloor),   # 概率 = 健康度，最低 1%
                         # ★ 2026-10-15：客户端可见名 → **该站的上游真实名**（gateway 用它转发+记账）
                         "upstream_model": real}
                if _cid_pairs is not None:
                    # 响应 model 回请求的指纹 id（跨协议兜底时也不漂到别的簇）
                    _cand["client_model"] = model
                out.append(_cand)
    if not out and _want_ident:
        # ★ 2026-11-22 用户定案：**固定指纹要锁住协议簇**。
        #   簇仍在库里、只是不属于本次请求的协议（例：`kilo.ai/stealth/glyph-cluster`
        #   chat=k18 / messages=k31 / responses=k285，客户端拿 k31 发 chat）→ **不回落裸名**，
        #   让客户端拿到 503 + "IS routable via: messages" 的提示，而不是被悄悄路由到别的簇。
        #   只有「这个簇在任意协议下都不存在」（客户端缓存了早已消失的簇）才回落裸名救场。
        if str(_want_ident).startswith(ID_FP):
            _want_fp = str(_want_ident)[len(ID_FP):]
            try:
                _rows = (reg.trace_fps() if hasattr(reg, "trace_fps") else [])
            except Exception:  # noqa: BLE001
                _rows = []
            if any((r.get("fp") or "") == _want_fp for r in _rows):
                log.info("fp_ident_protocol_mismatch model=%s ident=%s protocol=%s -> 不回落",
                         model, _want_ident, protocol)
                return out
        # ★ 2026-10-20：客户端可能缓存了**已过期的身份后缀** —— 旧格式 `X(≈真名)`，或复测后指纹降级
        #   使 `name_gate` 回落到 `unknown`。带后缀筛完全部站点 = 0 候选 → 该 id **永久 503**
        #   （实测：Claude Code 持 `DeepSeek/DeepSeek-V4.1-Flash(≈deepseek-v4.1-flash)` 在 chat 上也是 0 候选，
        #    30 分钟内 400+ 条 no_route）。
        #   用户口径「测不出指纹的不暴露」仍由下面的指纹门槛（`(host, real) not in fps`）与
        #   禁用/健康过滤保证：裸名重试**不绕过**任何一道门槛，只是不再拿**过期身份**当筛子。
        log.info("stale_ident_fallback model=%s ident=%s -> retry without ident", model, _want_ident)
        return candidates(reg, protocol, model, health_cfg, allow_wildcard, trace_cfg)
    return out


def pick(reg, protocol: str, model: str, health_cfg: dict, allow_wildcard: bool = False,
         trace_cfg: dict | None = None, exclude_hosts: set | None = None,
         only_hosts: set | None = None) -> dict | None:
    cands = candidates(reg, protocol, model, health_cfg, allow_wildcard, trace_cfg)
    if only_hosts:
        # ★ 2026-12-26：跨站互审——按 (model id, host) 钉死裁判站点（身份路由会拉到完全不同的真身模型）
        cands = [c for c in cands if (c.get("site") or {}).get("host") in only_hosts]
    if exclude_hosts:
        # ★ 2026-12-26：跨站模型互审——把被审站点从候选里剔除（裁判模型不得来自被审站点）
        cands = [c for c in cands if (c.get("site") or {}).get("host") not in exclude_hosts]
    if not cands:
        return None
    total = sum(c["weight"] for c in cands)
    r = random.random() * total
    acc = 0.0
    chosen = cands[-1]
    for c in cands:
        acc += c["weight"]
        if r <= acc:
            chosen = c
            break
    return {"site": chosen["site"], "credential": chosen["credential"],
            "rate": chosen["rate"], "samples": chosen["samples"], "candidates": len(cands),
            # ★ 2026-10-15：客户端可见名可能与站点真实名不同（清单层删了 free）
            #   → 把该站解析出的真实名一起交回调用方（gateway 用它转发 + 记健康/审计）。
            "upstream_model": chosen.get("upstream_model")}


# ------------------------------------------- `$any$contains$<needle>$`（fanout 语法）
# ★ 2026-11-23 用户定案：请求 model 写成 `$any$contains$X$` 时，
#   把**所有客户端可见 id 里含 X 的模型**并成一个候选池，按各自健康度权重加权随机；
#   响应里的 `model` 字段回「实际命中的那个客户端 id」（如 `openai/gpt-oss-20b-fp-k00`），
#   **不回** `$any$contains$X$` 本身。
#   匹配对象是 `/v1/models` 的 id（`display_model(real)` + `-fp-<簇号>`/`-inferred-<真身>` 后缀），
#   不是上游真实名 —— 用户原话「我们格式化后的模型名……这样的里面再找字符串」。
#   所以这里以 `catalog.openai_list()` 为**唯一口径**，不自己拼 id（拼法一变就漏匹配）。
ANY_PREFIX = "$any$contains$"

_ANY_IDS: dict = {"t": 0.0, "data": []}
_ANY_POOL: dict = {}                      # (protocol, needle_lower) -> (ts, pool)
_ANY_POOL_TTL = 5.0
_ANY_POOL_MAX = 512


def parse_any_query(model: str) -> str | None:
    """`$any$contains$<needle>$` → needle；不是这个语法（或 needle 为空）→ None。

    needle 里的字符原样使用，只做小写化比较（模型名大小写混用时也能命中）。
    """
    m = str(model or "")
    if not m.startswith(ANY_PREFIX) or not m.endswith("$"):
        return None
    needle = m[len(ANY_PREFIX):-1]
    return needle or None


def visible_ids(reg, health_cfg: dict, trace_cfg: dict | None = None,
                ttl: float = 10.0) -> list:
    """客户端可见 id `[(id, protocols), …]` —— 直接取 `/v1/models` 的口径，10s 缓存。

    ⚠️ 不要改成「遍历站点自己算 display_model」：`openai_list()` 里还有 require_fp 门槛、
    同 id 合并、身份分组等一层逻辑，自己算会漏条目/重复条目。
    """
    now = time.time()
    with _LOCK:
        if _ANY_IDS["data"] and now - _ANY_IDS["t"] < ttl:
            return _ANY_IDS["data"]
    data: list = []
    try:
        from .catalog import openai_list
        lst = openai_list(reg, health_cfg, trace_cfg=trace_cfg)
        data = [(m.get("id") or "", tuple(m.get("protocols") or ()))
                for m in (lst.get("data") or []) if m.get("id")]
    except Exception:  # noqa: BLE001
        log.exception("visible_ids failed")
        data = []
    with _LOCK:
        _ANY_IDS["t"] = now
        _ANY_IDS["data"] = data
    return data


def candidates_any(reg, protocol: str, needle: str, health_cfg: dict,
                   trace_cfg: dict | None = None, ttl: float = _ANY_POOL_TTL) -> list[dict]:
    """含 `needle` 的所有可见 id 的候选**并集**，每项额外带 `client_model` = 那个 id。

    · 只跑 `protocol` 在 id 的 `protocols` 里出现的那些 id（少做无用的全站扫描）；
    · 每个 id 仍走原 `candidates()` —— 指纹门槛 / 价值 top-N / 主动测试禁用 / 站点×模型
      聚合过滤**一道都不绕过**，否则 fanout 会变成绕过准入门槛的后门；
    · 去重键 `(站点, 账号, 上游真实名)`：多个可见 id 可能指向同一后端（同模型不同指纹簇、
      或归一后同名的两个真实名），不去重会把同一账号的健康度权重重复叠加，
      「权重 = 健康度」就不成立了（这是本语法最容易写错的一处）。
    """
    key = (protocol, needle.lower())
    now = time.time()
    with _LOCK:
        hit = _ANY_POOL.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1]
    pool: list = []
    seen: set = set()
    done_ids: set = set()
    for cid, protos in visible_ids(reg, health_cfg, trace_cfg):
        if key[1] not in cid.lower():
            continue
        if protos and protocol not in protos:
            continue
        if cid in done_ids:            # 清单出口已按 id 合并，这里再兜一层（防上游改动引入重复）
            continue
        done_ids.add(cid)
        try:
            cs = candidates(reg, protocol, cid, health_cfg, trace_cfg=trace_cfg)
        except Exception:  # noqa: BLE001
            log.warning("candidates_any: candidates() failed for id=%s", cid, exc_info=True)
            continue
        for c in cs:
            k = (c["site"]["host"], c["credential"]["id"], c.get("upstream_model"))
            if k in seen:
                continue
            seen.add(k)
            item = dict(c)
            item["client_model"] = cid
            pool.append(item)
    with _LOCK:
        _ANY_POOL[key] = (now, pool)
        if len(_ANY_POOL) > _ANY_POOL_MAX:      # 防「随机 needle」把内存顶爆
            for k in list(_ANY_POOL)[: _ANY_POOL_MAX // 2]:
                _ANY_POOL.pop(k, None)
    return pool


def pick_any(reg, protocol: str, needle: str, health_cfg: dict,
             trace_cfg: dict | None = None) -> dict | None:
    """fanout 池里按权重加权随机挑一个；回 `pick()` 同形状 + `client_model`。

    加权算法与 `pick()` 逐行一致（同一套「权重 = max(健康度, 地板)」语义），
    唯一区别是池子跨了多个可见 id。
    """
    pool = candidates_any(reg, protocol, needle, health_cfg, trace_cfg)
    if not pool:
        return None
    total = sum(c["weight"] for c in pool)
    r = random.random() * total
    acc, chosen = 0.0, pool[-1]
    for c in pool:
        acc += c["weight"]
        if r <= acc:
            chosen = c
            break
    return {"site": chosen["site"], "credential": chosen["credential"],
            "rate": chosen["rate"], "samples": chosen["samples"],
            "candidates": len(pool),
            "upstream_model": chosen.get("upstream_model"),
            "client_model": chosen.get("client_model")}
