"""模型价值计算器（用户 2026-10-08 定案）。

## 价值定义

    模型价值 = 模型单价 ÷ 模型年龄^age_power（`age_power` 默认 **2**，即年龄的平方）

- **单价** = 权威列表里的价格（USD / 1M tokens），默认取**输出单价**（`price_field: out`，
  另有 `in` / `blend`）。含义：越贵的模型越值得白嫖。
- **年龄** = max((now - 发布时间) / 30 天, `min_age_months`=1)。**越新 → 除数越小 → 价值越高**。
  （下限 1 个月避免除零；新模型直接拿 `单价/1`，即最高档。）
- **年龄取平方**（`age_power: 2`）：对老模型的惩罚是二次的 —— 同为 $10/1M，1 个月大 = 10.0，
  12 个月大 = 0.069（线性口径是 0.83）。要回线性把 `age_power` 设 1。

## 归一化 = 权威列表 + 子串命中（用户口径）

**权威列表**：`state/model_authority.json`（由 `state/_in/fetch_model_authority.py` 经 resin 拉
OpenRouter 公开元数据：`created` 发布时间 + `pricing.prompt/completion`）。378 条。

**命中规则**：把两边归一化（小写 / 去 provider 前缀 / 统一分隔符 / 去日期与 `:free` 类后缀）后，
**只要权威名是站点自定义模型名的子串，就认定它是那个权威模型**，单价与发布时间**全用权威值**
（所以**不去拉站点自己的价格**）。多个命中取**最长**的那个（最具体）。
  · `claude-opus-5-cos`      ← `claude-opus-5`        ✓
  · `claude-3-5-sonnet-20241022` ← `claude-3-5-sonnet` ✓
  · `anthropic/claude-opus-4.8-fast` ← `claude-opus-4-8` ✓

未命中的（站点自建模型，如 `agnes-3.0-flash` / `atlas-1` / `cehpoint-ai`）→ 标 `source=unknown`，
用兜底值（`unknown_price` / `unknown_age_months`）参与排名，并由维护 cron 检测后补进
`state/model_meta_overrides.json`（键=归一化名，值=price_in/price_out/created/source）。

## 用法

    from tap.modelvalue import value_index, top_allowed
    idx = value_index(all_model_names, cfg)     # {模型名: 价值}
    allow = top_allowed(site, cfg)              # 该站允许路由/体检的模型集合（None=不过滤）
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUTH_FILE = ROOT / "state" / "model_authority.json"
OVERRIDE_FILE = ROOT / "state" / "model_meta_overrides.json"

MONTH = 30 * 24 * 3600
_cache: dict = {"t": 0.0, "auth": None, "norm_map": None, "over": None}
# authority_alias 的结果缓存：一次请求会逐站调用（90 站 × 374 条权威名），必须缓存。
# 权威表重建（TTL 过期）时由 _load() 清空，避免长期吃到旧映射。
_alias_cache: dict = {}
# canonical_id 的结果缓存（按客户端原始名），同上。
_canon_cache: dict = {}


def norm(name: str) -> str:
    """归一化（与 fetch_model_authority.norm 保持一致）。"""
    s = (name or "").lower().strip()
    s = re.sub(r"^[a-z0-9\-\.]+/", "", s)
    s = re.sub(r":(free|batch|thinking|extended|online|nitro|floor)$", "", s)
    s = re.sub(r"(?<![0-9])\d{5,8}(?![0-9])", "", s)
    s = re.sub(r"([a-z])(\d)", r"\1-\2", s)      # ★ qwen3.7-max → qwen-3-7-max（数字贴字母也切）
    s = re.sub(r"(\d)([a-z])", r"\1-\2", s)      # ★ gpt-4o → gpt-4-o（两边一致化）
    s = re.sub(r"[\s._]+", "-", s)
    s = re.sub(r"-{2,}", "-", s).strip("-")
    return s


def _load(ttl: float = 300.0) -> dict:
    if _cache["auth"] is not None and time.time() - _cache["t"] < ttl:
        return _cache
    auth = []
    try:
        auth = json.loads(AUTH_FILE.read_text(encoding="utf-8")).get("models") or []
    except Exception:  # noqa: BLE001
        auth = []
    norm_map = {}
    for m in auth:
        nm = norm(m.get("id") or "")          # 现算，避免 json 里的旧 norm 过期
        if nm and nm not in norm_map:
            norm_map[nm] = m
    over = {}
    try:
        over = json.loads(OVERRIDE_FILE.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001
        over = {}
    _cache.update({"t": time.time(), "auth": auth, "norm_map": norm_map, "over": over})
    _alias_cache.clear()
    return _cache


_proj = {"t": 0.0, "cfg": {}}


# --------------------------------------------------------------- 客户端别名归一（2026-11-22）
# 场景：客户端（或它前面的聚合商）发来 `plugsky-gpt-oss-20b`，要求 tap 认出这是
# OpenRouter 权威表里的 `gpt-oss-20b`，等价于请求该模型（再按站点指纹/健康正常选路）。
ALIAS_MIN_LEN = 8      # 权威名 norm 后至少这么长才允许被「前缀剥离」命中


def authority_alias(name: str) -> str:
    """客户端发来的名字 → 权威模型名（norm 形，如 `gpt-oss-20-b`）；无命中返回 ""。

    口径（用户 2026-11-22 明确）：**前缀随便怎么粘都认** —— `aaaaAAgpt-oss-20b`、
    `WWaasdf/gpt-oss-20b`、`CCCDDDD-cf@cc.&22gpt-oss-20b` 都要归到 `gpt-oss-20b`。
    因此判据只有两条：权威名是请求名 norm 后的**后缀**，且权威名本身够长
    （`ALIAS_MIN_LEN`）—— 长度就是护栏，`auto` / `ai` 这种短名不会把别的模型吸走。

    多个命中取**最长**（最具体）；`provider/` 形式由 `norm()` 自己剥掉；结果有缓存
    （`_alias_cache`，权威表 TTL 重建时清空）。
    """
    n = norm(name)
    if not n:
        return ""
    cached = _alias_cache.get(n)
    if cached is not None:
        return cached
    c = _load()
    nmap = c["norm_map"] or {}
    # ★ 请求名 norm 后**本身就是权威名**（典型是 `plugsky/gpt-oss-20b`：`provider/`
    #   前缀已被 norm 剥掉）→ 直接回它，交给调用方去站点清单里找对得上的真实名。
    if len(n) >= ALIAS_MIN_LEN and n in nmap:
        best = n
    else:
        best = ""
        for nm in nmap:
            if len(nm) < ALIAS_MIN_LEN or len(nm) >= len(n):
                continue
            if not n.endswith(nm):
                continue
            if len(nm) > len(best):
                best = nm
    if len(_alias_cache) > 4096:
        _alias_cache.clear()
    _alias_cache[n] = best
    return best


def canonical_id(name: str) -> str:
    """任意客户端名 → **OpenRouter 权威 id**（如 `openai/gpt-oss-20b`）；无命中返回原名。

    客户端可见名的基准：`@cf/openai/gpt-oss-20b` / `plugsky-gpt-oss-20b` /
    `aaaaAAgpt-oss-20b` 一律展示成 `openai/gpt-oss-20b`，于是同一模型在多站上
    收敛成相同的基础名，只靠 `-inferred-` / `-fp-` 后缀区分身份。
    与 `authority_alias()` 共用同一套扫描，不另写第二套。
    """
    key = str(name or "")
    if key in _canon_cache:
        return _canon_cache[key]
    c = _load()
    al = authority_alias(key)
    m = (c["norm_map"] or {}).get(al) or {}
    out = str(m.get("id") or "") or key
    if len(_canon_cache) > 4096:
        _canon_cache.clear()
    _canon_cache[key] = out
    return out


def project_cfg(ttl: float = 60.0) -> dict:
    """自读项目 config.yaml（调用方不必传 cfg）。"""
    if not _proj["cfg"] or time.time() - _proj["t"] > ttl:
        try:
            from .config import load_config
            _proj["cfg"] = load_config(str(ROOT / "config.yaml")) or {}
        except Exception:  # noqa: BLE001
            _proj["cfg"] = {}
        _proj["t"] = time.time()
    return _proj["cfg"]


def invalidate() -> None:
    """清掉权威列表 + 允许集合缓存（权威列表刷新后调用，否则要等 TTL 才生效）。"""
    _cache.update({"t": 0.0, "auth": None, "norm_map": None, "over": None})
    _allow_cache.update({"t": 0.0, "data": {}})


def _cfg(cfg: dict | None) -> dict:
    c = cfg if isinstance(cfg, dict) else None
    if not c or "model_value" not in c:          # 传的是 health 段之类的 → 回落项目配置
        c = project_cfg()
    return (c.get("model_value") or {})


def resolve(model: str, cfg: dict | None = None) -> dict:
    """返回 {price_in, price_out, created, source, auth_id}。source ∈ authority|override|unknown。"""
    c = _load()
    n = norm(model)
    over = (c["over"] or {}).get(n)
    if over:
        return {"price_in": over.get("price_in"), "price_out": over.get("price_out"),
                "created": over.get("created"), "source": "override",
                "auth_id": over.get("auth_id"), "note": over.get("note")}
    best = None
    for nm, m in (c["norm_map"] or {}).items():
        if nm and nm in n:                        # ★ 权威名是站点模型名的子串
            if best is None or len(nm) > len(best[0]):
                best = (nm, m)
    if best:
        m = best[1]
        return {"price_in": m.get("price_in"), "price_out": m.get("price_out"),
                "created": m.get("created"), "source": "authority", "auth_id": m.get("id")}
    mv = _cfg(cfg)
    return {"price_in": None, "price_out": None, "created": None, "source": "unknown",
            "auth_id": None, "_fallback_price": mv.get("unknown_price", 3.0),
            "_fallback_age": mv.get("unknown_age_months", 12)}


def _price(r: dict, cfg: dict | None) -> float:
    field = (_cfg(cfg).get("price_field") or "out").lower()
    pin, pout = r.get("price_in"), r.get("price_out")
    if pin is None and pout is None:
        return float(r.get("_fallback_price") or 0.0)
    pin = float(pin or 0)
    pout = float(pout or 0)
    if pin < 0 or pout < 0:                       # 哨兵负价 → 当未知
        return float(r.get("_fallback_price") or 0.0)
    if field == "in":
        return pin
    if field == "blend":
        return (pin + pout) / 2.0
    return pout


def value(model: str, cfg: dict | None = None, now: float | None = None) -> float:
    """模型价值 = 单价 ÷ 年龄^age_power（用户 2026-10-08 定案：**年龄的平方**，`age_power` 默认 2）。

    平方 → 对「老模型」的惩罚是二次的：同为 $10/1M 的模型，1 个月大得 10.0，
    12 个月大只得 0.069（线性口径会是 0.83）。未知元数据用兜底年龄，仍然可排名。
    """
    r = resolve(model, cfg)
    mv = _cfg(cfg)
    now = time.time() if now is None else now
    if r.get("created"):
        age = max((now - float(r["created"])) / MONTH, float(mv.get("min_age_months", 1)))
    else:
        age = max(float(r.get("_fallback_age") or mv.get("unknown_age_months", 12)),
                  float(mv.get("min_age_months", 1)))
    power = float(mv.get("age_power", 2))
    return round(_price(r, cfg) / (age ** power), 6)


def value_index(models, cfg: dict | None = None) -> dict:
    return {m: value(m, cfg) for m in models}


def detail(model: str, cfg: dict | None = None) -> dict:
    """给报告用：价值 + 单价 + 发布时间 + 来源 + 命中的权威模型。"""
    r = resolve(model, cfg)
    v = value(model, cfg)
    return {"model": model, "value": v, "price_in": r.get("price_in"), "price_out": r.get("price_out"),
            "created": r.get("created"), "source": r.get("source"), "auth_id": r.get("auth_id")}


def top_n_for(site: dict, cfg: dict | None = None) -> int:
    """该站生效的 top-N：站点级 model_value.per_site_top_n 优先，其次全局 top_n_per_site。

    支持精确 host、`*`（全部站）与 `*.suffix`（按后缀通配，如 `*.ai`）。
    用户 2026-10-14：站点限流时把该站的 N 调小（如 50→4），只上前 N 个、其余不路由/不列/不体检。
    """
    mv = _cfg(cfg)
    n = int(mv.get("top_n_per_site", 50))
    per = mv.get("per_site_top_n") or {}
    host = str(site.get("host") or "").strip().lower()
    if not host or not per:
        return n
    best = None
    for k, v in per.items():
        k2 = str(k).strip().lower()
        try:
            nv = int(v)
        except Exception:  # noqa: BLE001
            continue
        if k2 == host:
            best = nv                      # 精确命中最高优先
            break
        if k2.startswith("*.") and host.endswith(k2[1:]) and best is None:
            best = nv
        elif k2 == "*" and best is None:
            best = nv
    return best if best is not None else n


def top_allowed(site: dict, cfg: dict | None = None) -> set | None:
    """该站「价值最高的 top_n」模型集合；站点模型数 ≤ top_n 时返回 None（不过滤）。

    用户：**每个站点只对模型价值最高的 N 个做逻辑，其他模型不路由、不做健康检查**
    （相当于另一种「站点模型不启用」）。
    """
    mv = _cfg(cfg)
    if not mv.get("enabled", True):
        return None
    n = top_n_for(site, cfg)          # ★ 站点级覆盖优先（用户 2026-10-14）
    models = [m for m in (site.get("models") or []) if m and m != "*"]
    if len(models) <= n:
        return None
    ranked = sorted(models, key=lambda m: (-value(m, cfg), m))
    return set(ranked[:n])


_allow_cache = {"t": 0.0, "data": {}}


def model_allowed(site: dict, model: str, cfg: dict | None = None, ttl: float = 120.0) -> bool:
    """该站这个模型是否在「价值 top-N」内（不在 → 不路由、不列清单、不做健康检查）。"""
    now = time.time()
    if now - _allow_cache["t"] > ttl:
        _allow_cache["t"] = now
        _allow_cache["data"] = {}
    key = (site.get("host"), len(site.get("models") or []), top_n_for(site, cfg))
    if key not in _allow_cache["data"]:
        _allow_cache["data"][key] = top_allowed(site, cfg)
    a = _allow_cache["data"][key]
    return True if a is None else (model in a)


def report(models, cfg: dict | None = None, top: int = 0) -> list[dict]:
    rows = [detail(m, cfg) for m in models]
    rows.sort(key=lambda r: (-r["value"], r["model"]))
    return rows[:top] if top else rows
