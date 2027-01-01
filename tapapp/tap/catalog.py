"""模型目录：把「可用账号」的模型聚合成可拉取的清单。

可用性判据（用户 2026-10-07）：
  站点未被禁用（JEV 采样命中会被禁）**且** 至少有一个 `enabled=1` 的凭据。
  （凭据本身若被「连续 24h 成功率 <10%」规则自动禁用，就不再贡献模型。）

输出两份：
  * openai_list()  → OpenAI 兼容的 /v1/models 形状（去重后的模型 id）
  * catalog()      → 按提供商分组的详表（含协议、健康率、样本数、凭据数）
"""
from __future__ import annotations

import re


def _unavailable(reg, host: str, banned: set[str]) -> bool:
    if host in banned:
        return True
    return not reg.credentials_for(host)          # 没有 enabled 凭据 = 不可用


def catalog(reg, health_cfg: dict, require_fp: bool = True) -> dict:
    """按提供商分组的目录。

    ★ 用户 2026-10-15 定案：`require_fp=True`（默认 = 客户端路径）时**只列已产出指纹的目标**
      —— 「指纹必须测；测不出的客户端看不到」。`/admin/models` 传 `False` 保留全量视图。

    用户 2026-10-07 定案（第二版）：**只有 (账号 × 模型) 健康度达到 `min_route_rate`（默认 10%）
    的，才让这个模型出现在列表里**（至少一个启用账号达标即列出）。
    无样本的账号按默认率 0.70 算，所以新模型/新号也会出现。

    注意：**路由不再排除任何账号**（见 `routing.py`，权重地板 1%）——列表阈值与路由无关。
    """
    from .routing import _banned, _creds, _rate_map, _disabled_set, _fp_set, _sites
    # ★ 2026-12-27 postgres：这些读集 routing 里已有 10s TTL 缓存（PG 全表解码贵），
    #   原来 catalog 直接调 reg.xxx() 绕过了缓存 → 每次 /v1/models 都全表读。
    banned = _banned(reg)
    disabled = _disabled_set(reg)        # ★ 主动测试禁用（用户 2026-10-08）
    # ★ 用户 2026-10-15：指纹测不出的目标客户端看不到 —— 客户端路径只列已产出指纹的。
    #   `/admin/models` 传 require_fp=False 保留全量，否则运维无从看出「为什么某模型不出现」。
    fps = _fp_set(reg) if require_fp else None
    floor = float(health_cfg.get("min_route_rate", 0.10))
    mf_on = bool(health_cfg.get("model_filter_enabled", True))
    mf_min = int(health_cfg.get("model_filter_min_samples", 3))
    default_rate = float(health_cfg.get("default_rate", 0.70))
    win = float(health_cfg["window_hours"])
    rates = _rate_map(reg, win)
    disabled_by_site = {}
    for d in reg.disabled_credentials():
        disabled_by_site[d["site"]] = disabled_by_site.get(d["site"], 0) + 1
    providers = []
    flat: dict[str, dict] = {}
    for site in _sites(reg):
        host = site["host"]
        creds = _creds(reg, host)
        info = {
            "provider": host,
            "available": (host not in banned) and bool(creds),
            "banned": host in banned,
            "credentials_enabled": len(creds),
            "credentials_disabled": disabled_by_site.get(host, 0),
            # ★ 只列「既声明协议、又真有该协议 endpoint」的协议：
            #   routing.py 会跳过 `protocol not in endpoints`（否则 gateway 取 ep 会 KeyError），
            #   若这里仍按 protocols 列出，客户端会拿到必然 503 no_route 的 id。
            "protocols": [
                proto for proto, on in site["protocols"].items()
                if on and proto in (site.get("endpoints") or {})
            ],
            "base_url": site["base_url"],
            "models": [],
        }
        from .modelvalue import model_allowed
        for proto in info["protocols"]:
            for model in site["models"]:
                if model == "*":
                    continue
                if not model_allowed(site, model):     # ★ 价值 top-N 之外 → 不列出
                    continue
                if (host, proto, model) in disabled:      # ★ 主动测试判失败 → 不列出
                    continue
                # ★ 用户 2026-10-15：未产出指纹 → 不列出（客户端看不到未证明可用的目标）
                #   ★ 按 (site, model) 判、不按协议 —— 指纹标识后端；协议可用性由 L1 逐协议证明。
                #   按协议判会把 messages/responses 全打死（2026-10-15 真踩）。
                if fps is not None and (host, model) not in fps:
                    continue
                if not info["available"]:
                    continue
                # (站点 × 协议 × 模型) 聚合口径 —— 与 routing 完全一致（用户 2026-10-08 定案）：
                #   该站所有账号在该模型上的样本聚合，≥ min(3) 且 成功率 <10% → 不列出、不路由
                agg_n, agg_ok = 0, 0.0
                best, best_n = None, 0
                for cred in creds:
                    rr = rates.get((cred["id"], proto, model))
                    if rr:
                        agg_n += rr[1]
                        agg_ok += rr[0] * rr[1]
                        if best is None or rr[0] > best:
                            best, best_n = rr[0], rr[1]
                agg_rate = (agg_ok / agg_n) if agg_n else None
                if mf_on and agg_n >= mf_min and agg_rate is not None and agg_rate < floor:
                    continue                              # 该站这个模型整体不健康 → 不列出
                if agg_rate is None:
                    agg_rate = default_rate               # 无样本 → 默认 0.70（新号/新模型可见）
                live_creds = sum(1 for cred in creds
                                 if (rates.get((cred["id"], proto, model), (default_rate, 0))[0]) >= floor)
                if best is None:
                    best, best_n = agg_rate, agg_n
                info["models"].append({"id": model, "protocol": proto,
                                       "rate": round(best, 4), "samples": best_n,
                                       "site_agg_rate": round(agg_rate, 4), "site_agg_n": agg_n,
                                       "credentials_routable": live_creds})
                e = flat.setdefault(model, {"id": model, "object": "model", "providers": [],
                                            "protocols": [], "best_rate": 0.0})
                e["providers"].append(host)
                if proto not in e["protocols"]:
                    e["protocols"].append(proto)
                e["best_rate"] = max(e["best_rate"], round(best, 4))
        providers.append(info)
    for m in flat.values():                     # 去重（同一站点多协议会重复 append）
        m["providers"] = sorted(set(m["providers"]))
    return {"providers": providers, "models": sorted(flat.values(), key=lambda x: x["id"]),
            "min_route_rate": floor}


# --------------------------------------------------------------- 客户端显示名
# ★ 2026-10-15 用户定案：客户端看到的模型名里**不含 free** ——
#   「重命名含有 free 的模型，删掉 free，并把它旁边的符号也一起吃掉」。
#   实测形态（生产库 50 条）：`free/xxx`、`xxx-free`、`xxx:free`、`free-xxx`
#   例：`free/cat-jam-free` → `cat-jam`；`liquid/lfm-2.5-2.6b:free` → `liquid/lfm-2.5-2.6b`。
#   两条护栏（都必要）：
#     ① free 必须是**独立 token**（前面是串首/分隔符，后面是串尾/分隔符）——
#        否则 `freeform-ai` 这类把 free 当词根的名字会被改成 `form-ai`。
#     ② 相邻分隔符**只吃一个**，且**优先吃 free 后面那个** ——
#        `free/cat-jam-free` → `cat-jam`；`org/free-model-v2` → `org/model-v2`
#        （保留 provider 命名空间的 `/`，不能变成 `org-model-v2`）；
#        只有 free 在串尾（后面没有分隔符）时才吃前面那个：`openrouter-free` → `openrouter`。
_SEP_CHARS = "-_./:"
# 两趟**有序**替换 —— 正则是从左往右扫的，单条 alternation 做不到「优先吃后面」：
#   扫描先撞上 `/` 就会走「吃前分隔符」分支（`org/free-model-v2` → `org-model-v2` ✗）。
# 所以显式分两趟：① 先吃 free **后面**的分隔符；② 没有后面的，才吃**前面**的。
_FREE_DROP_TRAIL = re.compile(r"(?i)free[-_./:]")
_FREE_DROP_LEAD = re.compile(r"(?i)[-_./:]free")


def display_model(name: str) -> str:
    """站点真实名 → **客户端可见名**。

    两步（顺序不能反）：
      ① 删 `free` + 相邻一个分隔符（用户 2026-10-15：客户端名里不要 free）；
      ② 归一到 OpenRouter 权威 id（用户 2026-11-22：`@cf/openai/gpt-oss-20b` /
         `plugsky-gpt-oss-20b` / `aaaaAAgpt-oss-20b` 一律显示 `openai/gpt-oss-20b`），
         **归不了类的保留原名** —— 自建模型（`agnes-3.0-flash` / `atlas-1`）不要被瞎改。

    后缀（`-inferred-<真身>` / `-fp-<kNN>`）由 `openai_list()` 拼，**以实测指纹为准**，
    本函数不掺和身份判定。
    只用于**展示层**（`/v1/models` 的 id / base_model）。路由、健康、审计、探测一律用
    真实名 —— 见 `resolve_model()`。
    """
    m = str(name or "")
    out = m
    for _ in range(5):
        nxt = _FREE_DROP_LEAD.sub("", _FREE_DROP_TRAIL.sub("", out))
        if nxt == out:
            break
        out = nxt
    if not out.strip(_SEP_CHARS + " "):
        out = m                                    # 删完为空 → 宁可不改名
    try:
        from .modelvalue import canonical_id
        return canonical_id(out) or out
    except Exception:  # noqa: BLE001
        return out


def resolve_model(site: dict, name: str, allow_wildcard: bool = False) -> str | None:
    """客户端可见名（或真实名）→ **该站的上游真实模型名**；该站不接 → None。

    ★ 必须**逐站**解析，不能建全局映射 —— 实测（生产库 2026-10-15）有 **22 个**
      改名后的显示名**同时是别的站点上真实存在的模型名**（`auto` / `deepseek-v4.1-flash` /
      `google/gemma-3-4b-it` / `openai/gpt-oss-20b` …）。全局改名会把请求从小米缸里
      导到另一个站（丢掉能用的候选）；逐站解析则**两边都留着**，不会为了改 A 弄坏 B。

    顺序：① 真实名命中 → 原样（老的裸名请求继续可用）
          ② 显示名命中该站某真实名 → 返回那个真实名
          ③ 站点声明 `*` 且允通配 → 原样（维持既有通配行为）
          ④ 别名兜底：`plugsky-gpt-oss-20b` 这类**带自家前缀**的名字，用 OpenRouter
             权威表取出「权威名 = 该名后缀」的最长命中，再映射到该站真实名
             （只在①②未命中、且不是 `*` 通配站时启用；映射后仍要过指纹/健康门槛）
    """
    models = [m for m in (site.get("models") or []) if m != "*"]
    if name in models:
        return name
    for m in models:
        if display_model(m) == name:
            return m
    if allow_wildcard and "*" in (site.get("models") or []):
        return name
    # ④ 别名兜底（2026-11-22 用户定案，见 modelvalue.authority_alias）
    al = ""
    try:
        from .modelvalue import authority_alias, norm as _norm
        al = authority_alias(name)
    except Exception:  # noqa: BLE001
        al = ""
    if al:
        exact = [m for m in models if _norm(m) == al]
        if exact:
            return exact[0]
        part = [m for m in models if al in _norm(m)]
        if part:                       # 多个命中取「最贴近权威名」的那个
            return min(part, key=lambda m: (len(_norm(m)), m))
    return None


# --------------------------------------------------- 客户端 id 后缀（2026-11-22 用户定案）
# 客户端可见 id = `<显示名><后缀>`，后缀两族三态：
#   · 置信度够高（name_gate 过闸）→ `-inferred-<真身>`   例 `claude-opus-5.5-inferred-glm-5.3`
#   · 只有指纹簇号              → `-fp-<kNN>`           例 `@cf/openai/gpt-oss-20b-fp-k309`
#   · 连指纹都没有              → `-fp-unknown`         （require_fp 下客户端看不到）
# 旧形态 `模型(≈真身)` / `模型(fingerprint≈kNN)` / `模型(≈unknown)` **继续可解析**：
#   客户端会缓存旧清单，换格式不能让老 id 变 503（见 parse_model_id）。
#
# ★ 内部身份标识（routing/gateway 比较用的那套）与外部后缀**分离**：
#     内部：`fp:<kNN>` / `inferred:<真身>` / `unknown`
#     外部：`-fp-<kNN>` / `-inferred-<真身>` / `-fp-unknown`
#   两者只在这一组常量 + 两个纯函数里互相转换 —— 换显示格式不该改语义判定，
#   语义判定也不该被显示格式绑死（2026-11-22 定案，替代旧内部串 `fingerprint≈…`）。
ID_FP = "fp:"
ID_INFERRED = "inferred:"
SUFFIX_FP = "-fp-"
SUFFIX_INFERRED = "-inferred-"
# `-fp-` 后的值只认簇号或 unknown —— 用值形状当判据，真实模型名里偶尔出现的
# `-fp-` 片段（如 `xxx-fp-something`）才不会被误切成后缀。
_RE_FP_VAL = re.compile(r"^k\d+$")


def ident_to_suffix(ident: str) -> str:
    """内部身份标识 → 客户端可见后缀。"""
    s = str(ident or "")
    if s.startswith(ID_FP):
        return SUFFIX_FP + s[len(ID_FP):]
    if s.startswith(ID_INFERRED):
        return SUFFIX_INFERRED + s[len(ID_INFERRED):]
    return SUFFIX_FP + UNKNOWN_LABEL


def ident_to_client_id(ident: str) -> str:
    """内部身份标识 → 客户端可见 id（2026-12-25 用户定案：**只显示指纹本身**）。

    · `inferred:<真身>` → `<真身>`（例：`deepseek-v4.1-flash`）
    · `fp:<kNN>`        → `<kNN>`（例：`k01`）
    · 其它（unknown）   → `unknown`
    不再拼接基础模型名/后缀 —— 客户端 id 就是指纹判定结果。
    """
    s = str(ident or "")
    if s.startswith(ID_INFERRED):
        return s[len(ID_INFERRED):]
    if s.startswith(ID_FP):
        return s[len(ID_FP):]
    return UNKNOWN_LABEL


def parse_model_id(model: str) -> tuple:
    """客户端 id → (裸名, 内部身份标识)；无后缀 → (原名, None)。

    外部形态（2026-11-22 起）：`<名>-inferred-<真身>`、`<名>-fp-<kNN|unknown>`。
    旧形态（兼容）：`<名>(≈<真身>)`、`<名>(fingerprint≈<kNN>)`、`<名>(≈unknown)`。

    ★ 返回值一律是**内部标识**（`fp:<kNN>` / `inferred:<真身>` / `unknown`）——
      routing/gateway 只按这套口径比较与筛站，外部形状换字不影响它们。
    ★ 后缀只是**网关侧别名**：路由时用来筛站点，转发上游前必须剥掉。
    ★ `-inferred-` 没有可校验的值形状（真身是任意模型名），命中即切；真实名里若
      出现 `-inferred-` 会被误切 —— 生产 130 个真实名实测 0 命中，若将来出现需换分隔串。
    """
    m = str(model or "")
    # --- 新形态：`-fp-` 用值形状校验，`-inferred-` 取最后一个分隔符
    base, _, val = m.rpartition(SUFFIX_FP)
    if base.strip() and val:
        if _RE_FP_VAL.match(val):
            return base.strip(), ID_FP + val
        if val == UNKNOWN_LABEL:
            return base.strip(), UNKNOWN_LABEL
    base, _, val = m.rpartition(SUFFIX_INFERRED)
    if base.strip() and val.strip():
        return base.strip(), ID_INFERRED + val.strip()
    # --- 旧形态（括号）：历史 id 里的 hex 短 id 已停产，这里只做无损透传
    if m.endswith(")"):
        # 形态二：`模型(fingerprint≈a1b2c3)`（答了但不够信 / 库外 → 只给指纹，不报名字）
        if "(fingerprint≈" in m:
            base, _, val = m[:-1].rpartition("(fingerprint≈")
            if base.strip() and val.strip():
                return base.strip(), ID_FP + val.strip()
        # 形态一：`模型(≈真身)`
        if "(≈" in m:
            base, _, ident = m[:-1].rpartition("(≈")
            base, ident = base.strip(), ident.strip()
            if base and ident:
                return base, ident if ident == UNKNOWN_LABEL else ID_INFERRED + ident
    return m, None


UNKNOWN_LABEL = "unknown"

# ★★ 2026-10-16 用户定案：客户端「报名字」判据 = prob ≥ name_min_prob 且 margin ≥ name_min_margin。
#   · **只用分数**：不做任何名字匹配/归一化（用户明确否决「宣称名不在库就不给名字」的闸门
#     —— `claude-opus-5.5-20001234`、`anthropic/...`、`openrouter/...` 这类无法穷举、维护代价高）。
#   · 标定（生产 162 目标，真实链路 + 59 类新库，目标函数 = 标对 − 标错）：
#     prob≥0.9 & margin≥0.75 是平台最优（0.85–0.9 × 0.75–0.9 同档），单用 prob 或单用 margin 都更差。
#   · 阈值可被 config 的 `trace.name_min_prob` / `trace.name_min_margin` 覆盖。
NAME_MIN_PROB = 0.90
NAME_MIN_MARGIN = 0.75


def name_gate(row: dict | None, trace_cfg: dict | None = None) -> str:
    """够格报确定名 → 返回该名（`best_id`）；否则返回 ""（客户端走 `-fp-<簇号>`）。

    ★ 单一实现：catalog（显示）与 routing（按 `inferred:<真身>` 筛站）必须共用它，否则
      客户端拿到的 `-inferred-<真身>` 会路由到不以该名显示的目标。
    """
    if not row:
        return ""
    tc = trace_cfg or {}
    try:
        if float(row.get("prob") or 0.0) < float(tc.get("name_min_prob", NAME_MIN_PROB)):
            return ""
        mg = row.get("margin")
        if mg is None or float(mg) < float(tc.get("name_min_margin", NAME_MIN_MARGIN)):
            return ""
    except Exception:  # noqa: BLE001
        return ""
    return str(row.get("best_id") or "")


def _row_ident(row: dict | None, trace_cfg: dict | None = None) -> str:
    """一行 `trace_fp` → 内部身份标识（`inferred:<真身>` / `fp:<kNN>` / `unknown`）。

    ★ 2026-12-25 v3 用户定案：**置信度低于 `name_gate` 也显示最可能的指纹（`best_id`）**，
      不再退回 `fp:<kNN>` 簇号；只有完全没有 `best_id` 时才用簇号兜底。
    `openai_list()` 与 `client_model_id()` 共用它，避免「清单一套、响应一套」。
    """
    nm = str((row or {}).get("best_id") or "").strip()
    if nm and nm.lower() not in ("unknown", "none", "null"):
        return ID_INFERRED + nm
    fp = str((row or {}).get("fp") or "").strip()
    return (ID_FP + fp) if fp else UNKNOWN_LABEL


_TRACE_ROWS = {"t": 0.0, "rows": None}


def _trace_rows(reg, ttl: float = 10.0):
    """`trace_fp` 全表（10s 缓存）—— 只给 client_model_id() 用。"""
    import time as _t
    now = _t.time()
    if _TRACE_ROWS["rows"] is not None and now - _TRACE_ROWS["t"] < ttl:
        return _TRACE_ROWS["rows"]
    rows = []
    try:
        rows = reg.trace_fps() if hasattr(reg, "trace_fps") else []
    except Exception:  # noqa: BLE001
        rows = []
    _TRACE_ROWS.update({"t": now, "rows": rows})
    return rows


_PROTO_RANK = {"chat": 0, "messages": 1, "responses": 2}


def client_model_id(reg, host: str, real: str, protocol: str = "",
                    trace_cfg: dict | None = None, want_ident: str = "") -> str:
    """(站点, 上游真实名) → **客户端可见 id** —— 与 openai_list() 同源。

    ★ 2026-12-25 用户定案：客户端 id **只显示指纹本身** ——
      可信归因 → 真身名（如 `deepseek-v4.1-flash`）；只有簇号 → `kNN`。
      旧 id 的基础名/后缀不再拼接；取不到指纹行时回落旧显示名。
    `want_ident` 仅用于旧客户端的兼容（同样返回新式指纹 id）。
    """
    row: dict = {}
    try:
        cand = [r for r in _trace_rows(reg)
                if r.get("site") == host and r.get("model") == real]
        if cand:
            exact = [r for r in cand if (r.get("protocol") or "") == protocol]
            if exact:
                row = exact[0]
            else:
                cand.sort(key=lambda r: _PROTO_RANK.get(r.get("protocol") or "", 9))
                row = cand[0]
    except Exception:  # noqa: BLE001
        row = {}
    if row:
        _ident = _row_ident(row, trace_cfg)
        if _ident != UNKNOWN_LABEL:
            return ident_to_client_id(_ident)
    if want_ident:
        return ident_to_client_id(want_ident)
    return display_model(real)


def openai_list(reg, health_cfg: dict, identities: dict | None = None,
                trace_cfg: dict | None = None) -> dict:
    """客户端清单：**每个条目 id 只显示指纹本身**（2026-12-25 用户定案）。

    · 可信归因 → `真身名`（例 `deepseek-v4.1-flash`）
    · 只有指纹 → `kNN`（例 `k01`）
    · 同一指纹身份跨站点/跨真实模型合并为一个条目（providers/protocols 取并集）
    · 旧 id 格式（基础名 + 后缀）不再列出，但路由仍兼容（parse_model_id）。
    """
    cat = catalog(reg, health_cfg)
    from .routing import _fp_cache, _sites as _sites_c
    fp_map = {}
    try:
        fp_map = dict(_fp_cache(reg, trace_cfg)["by3"])     # ★ 2026-12-27：走 10s 缓存（原来每次全表读 trace_fp）
    except Exception:  # noqa: BLE001
        pass
    sites_by_host: dict = {}
    try:
        sites_by_host = {s["host"]: s for s in _sites_c(reg)}
    except Exception:  # noqa: BLE001
        sites_by_host = {}
    merged: dict = {}
    for m in cat["models"]:
        if not m["providers"]:
            continue
        for host in sorted(set(m["providers"])):
            site = sites_by_host.get(host) or {}
            enabled = {p for p, on in (site.get("protocols") or {}).items()
                       if on and p in (site.get("endpoints") or {})}
            for p in m["protocols"]:
                row = fp_map.get((host, m["id"], p))
                if not row:
                    continue
                if enabled and p not in enabled:
                    continue
                ident = _row_ident(row, trace_cfg)
                if ident == UNKNOWN_LABEL:
                    continue
                cid = ident_to_client_id(ident)
                ent = merged.get(cid)
                if ent is None:
                    if ident.startswith(ID_INFERRED):
                        _ident_val, _fp_val = ident[len(ID_INFERRED):], ""
                    else:
                        _ident_val, _fp_val = "unknown", ident[len(ID_FP):]
                    ent = {
                        "id": cid, "object": "model", "created": 0,
                        "owned_by": "", "providers": set(), "protocols": set(),
                        "health_rate": 0.0,
                        "identity": _ident_val, "fingerprint": _fp_val,
                        "base_model": cid,
                    }
                    merged[cid] = ent
                ent["providers"].add(host)
                ent["protocols"].add(p)
                try:
                    ent["health_rate"] = max(ent["health_rate"], float(m.get("best_rate") or 0.0))
                except Exception:  # noqa: BLE001
                    pass
    data = []
    for cid in sorted(merged):
        ent = merged[cid]
        ent["providers"] = sorted(ent["providers"])
        ent["protocols"] = sorted(ent["protocols"])
        ent["owned_by"] = ",".join(ent["providers"])
        data.append(ent)
    return {"object": "list", "data": data}
