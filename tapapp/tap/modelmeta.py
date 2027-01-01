"""权威模型元数据的**自动刷新**（框架内置，用户 2026-10-08 要求「自动拉」）。

数据源：OpenRouter 公开元数据 `https://openrouter.ai/api/v1/models`
（`created` 发布时间 + `pricing.prompt/completion` 单价）→ 写 `state/model_authority.json`。

出口纪律：openrouter **不是目标站点**，但项目里任何 `.py` 的直连都会被 `tap.egress_audit` 报出来，
所以本模块**经 resin** 出去（代理 URL 由 `tap.egress.SessionManager` 生成，与其它出站一致）。

为什么要内置循环：维护 cron 只是「提示每周刷一次」，**没有任何机制保证它真的刷**；
而刷新是**确定性任务（无需 LLM 判断）** → 按用户原则放进框架内置循环（`run.py: authority_loop`）。
`model_value.authority_refresh_hours`（默认 168 = 7 天）控制新鲜度；循环每小时醒一次看要不要刷，成本≈0。
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
AUTH_FILE = ROOT / "state" / "model_authority.json"
AUTH_URL = "https://openrouter.ai/api/v1/models"
DEFAULT_REFRESH_HOURS = 168.0


def norm(name: str) -> str:
    """归一化（与 `tap/modelvalue.norm` 必须逐字一致 —— 两边不一致会让子串命中失效）。"""
    s = (name or "").lower().strip()
    s = re.sub(r"^[a-z0-9\-\.]+/", "", s)
    s = re.sub(r":(free|batch|thinking|extended|online|nitro|floor)$", "", s)
    s = re.sub(r"(?<![0-9])\d{5,8}(?![0-9])", "", s)
    s = re.sub(r"([a-z])(\d)", r"\1-\2", s)
    s = re.sub(r"(\d)([a-z])", r"\1-\2", s)
    s = re.sub(r"[\s._]+", "-", s)
    s = re.sub(r"-{2,}", "-", s).strip("-")
    return s


def age_hours() -> float:
    """当前权威列表文件的新鲜度（小时）；不存在/损坏 → 极大值（强制刷新）。"""
    try:
        d = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
        return max(0.0, (time.time() - float(d.get("fetched_at") or 0)) / 3600.0)
    except Exception:  # noqa: BLE001
        return 1e9


def refresh_hours(cfg: dict | None) -> float:
    mv = ((cfg or {}).get("model_value") or {})
    try:
        return float(mv.get("authority_refresh_hours", DEFAULT_REFRESH_HOURS))
    except Exception:  # noqa: BLE001
        return DEFAULT_REFRESH_HOURS


def is_stale(cfg: dict | None = None) -> bool:
    return age_hours() >= refresh_hours(cfg)


def _proxy(cfg: dict, inst: str) -> str:
    """经 resin 的代理 URL（resin 配置来自 config.yaml）。"""
    from .egress import SessionManager
    mgr = SessionManager({"resin": cfg["resin"]}, lambda: [], lambda s: [])
    return mgr.proxy_url("modelmeta:openrouter.ai", inst)


def fetch(cfg: dict, timeout: float = 45.0, attempts: int = 3) -> int:
    """拉一次并落盘，返回条数。

    ★ **每次失败换一个新 resin session 重试**（项目通例：没有 HTTP 状态码的失败＝出口坏了，
      实测 resin 会连续 TLS EOF / WRONG_VERSION_NUMBER，换 session 立刻成功）；
    3 次都失败才抛异常（由调用方记日志，下一轮再试）。
    """
    from .egress import SessionManager
    mgr = SessionManager({"resin": cfg["resin"]}, lambda: [], lambda s: [])
    inst = cfg["resin"].get("default_instance", "A")
    key = "modelmeta:openrouter.ai"
    r = None
    last = None
    for i in range(max(1, attempts)):
        try:
            r = httpx.get(AUTH_URL, proxy=mgr.proxy_url(key, inst), timeout=timeout,
                          headers={"User-Agent": "Mozilla/5.0 (compatible; model-meta/1.0)"})
            r.raise_for_status()
            break
        except Exception as e:  # noqa: BLE001
            last = e
            r = None
            mgr.rotate_now(key, inst)
    if r is None:
        raise last if last else RuntimeError("fetch failed")
    rows = []
    for m in ((r.json() or {}).get("data") or []):
        mid = m.get("id") or ""
        if not mid or ":" in mid:                 # 丢掉 :free / :batch 变体（价 0 会污染排名）
            continue
        p = m.get("pricing") or {}
        try:
            pin = float(p.get("prompt") or 0) * 1e6
            pout = float(p.get("completion") or 0) * 1e6
        except Exception:  # noqa: BLE001
            continue
        if pin < 0 or pout < 0:                   # 负价 = OpenRouter 的「变价」哨兵 → 未知
            pin = pout = None
        rows.append({"id": mid, "norm": norm(mid), "created": int(m.get("created") or 0),
                     "price_in": None if pin is None else round(pin, 4),
                     "price_out": None if pout is None else round(pout, 4),
                     "ctx": m.get("context_length") or 0})
    rows = [x for x in rows if x["norm"]]
    AUTH_FILE.write_text(json.dumps({"fetched_at": time.time(), "source": AUTH_URL,
                                     "count": len(rows), "models": rows},
                                    ensure_ascii=False, indent=1), encoding="utf-8")
    invalidate_cache()
    return len(rows)


def invalidate_cache() -> None:
    try:
        from . import modelvalue
        modelvalue.invalidate()
    except Exception:  # noqa: BLE001
        pass


def refresh_if_stale(cfg: dict | None) -> int | None:
    """陈旧就刷；新鲜就返回 None（不联网）。"""
    if not is_stale(cfg):
        return None
    return fetch(cfg or {})
