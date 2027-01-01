"""ModelTrace 模型归因（内嵌集成）。

来源：https://github.com/Hanmo123/ModelTrace（MIT，原作者 xqy2006/ModelTrace 与 Hanmo123）
      · `fingerprint.py` = 原样内嵌（挑战生成 + 打分：0.75×去环境方向 Hellinger 中心相似度 + 0.25×有序块数字特征）
      · `bank.json`     = 统一指纹库（19 个模型条目，2026-10-13 抓取）

**用途（用户 2026-10-13 定案）**：判断站点宣称的模型名背后**真实**是哪个模型 →
**只用于「给客户端重命名」与「路由分组」**（目录里出 `gpt-5.5(≈gpt-5.6-luna)`），
**绝不参与健康度 / 禁用 / 路由权重** ✗。

用法：
    from tap.modeltrace import trace
    res = await trace(mgr, key, base, endpoint, ua, inst, model, auth_style="bearer")
    # {"identity": "gpt-5.6-luna"|None, "prob": 0.9996, "confident": True,
    #  "valid_numbers": 288, "diag": [...], "err": "", "top": [...]}

门槛（用户定案）：`prob >= min_prob(0.8)` 且 `valid_numbers >= 80` 且非 inconclusive → `confident=True`；
不 confident 时**什么都不做**（保持原名、不告警）。
"""
from __future__ import annotations

import json
import os
import time

import httpx

from .fingerprint import analyze_outputs, generate_challenges  # noqa: F401  (generate_challenges 供外部用)
from . import dubias as _dubias  # ★ 2026-12-06 上游 Dubias 排名器（Python 移植，已与 node 版逐条对齐）
from .. import sitecaps

_HERE = os.path.dirname(os.path.abspath(__file__))
BANK_PATH = os.path.join(_HERE, "bank.json")
_BANK: dict | None = None


def bank() -> dict:
    global _BANK
    if _BANK is None:
        with open(BANK_PATH, encoding="utf-8") as f:
            _BANK = json.load(f)
    return _BANK


def bank_models() -> list[dict]:
    """模型表：以我们的 bank.json 为主，缺的 id（上游 82 类里的 swe-2.1 / qwen4-* / glm-5.4 / step-5 / ergo-1.0 / minimax-m4）从 dubias 库补。"""
    items = {m["id"]: {"id": m["id"], "family": m.get("family")} for m in bank().get("models") or []}
    try:
        for m in _dubias.load()["bank"]["models"]:
            items.setdefault(m["id"], {"id": m["id"], "family": m.get("family")})
    except Exception:  # noqa: BLE001
        pass
    return list(items.values())


class _StreamedResp:
    """强制流式站点（caps.force_stream）的最小响应替身：把 SSE 拼成非流式 JSON 文本。"""

    __slots__ = ("status_code", "text")

    def __init__(self, status_code: int, text: str):
        self.status_code = status_code
        self.text = text

    def json(self):
        import json as _json
        return _json.loads(self.text)


def _content_str(c) -> str:
    """把 `choices[0].message.content` 归一到字符串。

    2026-10-15 实测：部分站点（kilgoreai.xyz 的 gateway-krea-2-medium[-turbo]）回的是
    **多模态 parts 数组**（如 `[{"type":"text","text":"12 34 ..."}]`）而非字符串 →
    下游 `re.findall(r"\\d+", text or "")` 会抛
    `TypeError: expected string or bytes-like object, got 'list'` → 整条 L2 指纹链失败、
    该 (站点×模型) **永远产不出指纹**（客户端看不到）。这里统一把 parts 拼成纯文本。
    """
    if isinstance(c, str):
        return c
    if c is None:
        return ""
    if isinstance(c, list):
        parts: list[str] = []
        for p in c:
            if isinstance(p, str):
                parts.append(p)
            elif isinstance(p, dict) and isinstance(p.get("text"), str):
                parts.append(p["text"])
        return "".join(parts)
    return str(c)


def _build_body(protocol: str, model: str, prompt: str, max_tokens: int) -> dict:
    """按协议构造请求体。

    ★ 2026-10-17 修复：原实现一律用 chat 形状（messages/max_tokens），
      而 messages/responses 的响应结构完全不同 → 真站点恒取空正文 → 永远测不出指纹。
    """
    if protocol == "messages":
        return {"model": model, "max_tokens": max_tokens,
                "messages": [{"role": "user", "content": prompt}]}
    if protocol == "responses":
        return {"model": model, "max_output_tokens": max_tokens,
                "input": [{"role": "user", "content": [{"type": "input_text", "text": prompt}]}]}
    return {"model": model, "messages": [{"role": "user", "content": prompt}], "max_tokens": max_tokens}


def _extract_text(protocol: str, d: dict) -> str:
    """按协议取正文：chat=choices[].message.content / messages=content[] / responses=output_text|output[]。"""
    if protocol == "messages":
        parts = d.get("content") or []
        if isinstance(parts, str):
            return parts
        out = []
        for p in parts:
            if isinstance(p, dict) and p.get("type") in (None, "text") and p.get("text"):
                out.append(str(p["text"]))
        return "".join(out)
    if protocol == "responses":
        if isinstance(d.get("output_text"), str):
            return d["output_text"]
        out = []
        for item in d.get("output") or []:
            if not isinstance(item, dict):
                continue
            for c in item.get("content") or []:
                if isinstance(c, dict) and c.get("text"):
                    out.append(str(c["text"]))
        return "".join(out)
    ch = (d.get("choices") or [{}])[0]
    return _content_str((ch.get("message") or {}).get("content"))


def _finish_reason(protocol: str, d: dict) -> str:
    """统一成 chat 口径（length / stop / ""），供 trace() 的「预算×3 重试」判据使用。"""
    if protocol == "messages":
        sr = str(d.get("stop_reason") or "")
        return "length" if sr == "max_tokens" else sr
    if protocol == "responses":
        if str(d.get("status") or "") == "incomplete":
            return "length"
        det = d.get("incomplete_details") or {}
        if isinstance(det, dict) and "max_output_tokens" in str(det.get("reason") or ""):
            return "length"
        return "stop"
    ch = (d.get("choices") or [{}])[0]
    return ch.get("finish_reason") or ""


async def _send(mgr, key: str, base: str, endpoint: str, ua: str, inst: str, model: str,
                auth_style: str, prompt: str, timeout: float, max_tokens: int,
                caps: dict | None = None, protocol: str = "chat") -> tuple[str, int, str, str]:
    """发一题。复刻 tap/modelprobe._probe 的形状（auth_style / 换出口重试 / max_completion_tokens 兼容）。

    返回 (text, http_status, finish_reason, error)。

    ★ 2026-10-15：接站点能力层（tap/sitecaps.py）—— 指纹链与 gateway/主动测试**共用同一份**
    站点改写（UA 覆盖 / 身份头 / 强制流式 / 官方工具定义），否则「探测能过、指纹过不了」会
    让 L2 永远产不出指纹，模型就永远不暴露给客户端。
    """
    proxy = mgr.proxy_url("modeltrace:%s" % base, inst)
    hdr: dict = {}
    if auth_style == "x-api-key":
        hdr["x-api-key"] = key
    elif auth_style == "both":
        hdr["Authorization"] = "Bearer %s" % key
        hdr["x-api-key"] = key
    elif auth_style != "none":
        hdr["Authorization"] = "Bearer %s" % key
    if ua:
        hdr["User-Agent"] = ua
    body = _build_body(protocol, model, prompt, max_tokens)
    forced_stream = False
    if caps:
        hdr, body, forced_stream = sitecaps.apply_caps(caps, None, protocol, hdr, body)

    async def post(px, b, hh=None):
        huse = hdr if hh is None else hh
        # ★ 2026-10-25：协议转换层（caps.adapter）—— 指纹探测与 gateway 走同一份转换，
        #   否则 adapter 站点「探测 200、指纹 0」→ 永远不可路由。仍经 px（resin）出站。
        _ad = None
        try:
            _an = str((caps or {}).get("adapter") or "").strip()
            if _an:
                from ..proto import registry as _pr
                from ..proto.base import Ctx as _Ctx, Multipart as _Mpu
                from ..proto.base import Direct as _DirectP, DirectResponse as _DirectR
                _ad = _pr.get(_an)
        except Exception:  # noqa: BLE001
            _ad = None
        if _ad is not None:
            _to = httpx.Timeout(connect=10, read=timeout, write=20, pool=20)
            _host = base.split("//")[-1].split("/")[0]
            _ctx = _Ctx(site={"host": _host, "base_url": base}, cred={}, key=key, body=b,
                        stream=forced_stream, proxy=px, timeout=_to, ua=ua)
            try:
                _prep = await _ad.prepare(_ctx)
            finally:
                await _ctx.aclose()
            if isinstance(_prep.payload, _DirectP):
                _dr = _DirectR(_prep.payload)
                try:
                    _st2, _tx2 = _ad.translate_response(_prep.meta or {}, _dr.status_code, _dr.text)
                    return _StreamedResp(_st2, _tx2)
                except Exception:  # noqa: BLE001
                    return _dr
            _h2 = dict(_prep.headers or {})
            async with httpx.AsyncClient(proxy=px, timeout=_to) as c:
                if isinstance(_prep.payload, _Mpu):
                    _r = await c.post(_prep.url, data=_prep.payload.form, headers=_h2)
                else:
                    _r = await c.post(_prep.url, json=_prep.payload, headers=_h2)
            try:
                _st2, _tx2 = _ad.translate_response(_prep.meta or {}, _r.status_code, _r.text)
                return _StreamedResp(_st2, _tx2)
            except Exception:  # noqa: BLE001
                return _r
        async with httpx.AsyncClient(proxy=px,
                                     timeout=httpx.Timeout(connect=10, read=timeout, write=20, pool=20)) as c:
            if forced_stream:
                async with c.stream("POST", base + endpoint, headers=huse, json=b) as r:
                    raw = ""
                    async for ch in r.aiter_bytes():
                        raw += ch.decode("utf-8", "replace")
                    return _StreamedResp(r.status_code, sitecaps.collapse_stream(protocol, raw, model=model))
            return await c.post(base + endpoint, headers=huse, json=b)

    last = ""
    r = None
    for attempt in range(3):
        try:
            r = await post(proxy, body)
            break
        except Exception as e:  # noqa: BLE001
            last = type(e).__name__
            if attempt < 2:
                np_ = mgr.rotate_now("modeltrace:%s" % base, inst)
                if np_:
                    proxy = np_
                import asyncio
                await asyncio.sleep(0.5)
    if r is None:
        return "", 0, "", "ConnectError:%s" % last
    # ★ 2026-10-17：messages/responses 的 auth_style 常与实际不符（与 L1 探测同一坑）→ 换一种认证重试一次
    if r.status_code in (401, 403) and protocol in ("messages", "responses"):
        alt = dict(hdr)
        if "x-api-key" in alt:
            alt.pop("x-api-key", None)
            alt.setdefault("Authorization", "Bearer %s" % key)
        else:
            alt["x-api-key"] = key
        try:
            _r2 = await post(proxy, body, alt)
            if _r2.status_code == 200:
                r = _r2
        except Exception:  # noqa: BLE001
            pass
    # ★ 2026-12-07 r1364：站点级 rotate_on_status 也要接 L2（此前只 gateway+L1 接了）——
    #   站点瞬时 401/429 时 L2 不换出口，会把 trace_http_401 写进账号健康 → 账号级 churn。
    try:
        _rot, _rot_n = sitecaps.rotate_policy(caps or {})
        _n = 0
        while r is not None and r.status_code in _rot and _n < _rot_n:
            _n += 1
            _np2 = mgr.rotate_now("modeltrace:%s" % base, inst)
            if _np2:
                proxy = _np2
            r = await post(proxy, body)
    except Exception:  # noqa: BLE001
        pass
    # 有些站只认 max_completion_tokens（仅 chat 有这个兼容问题）
    if protocol == "chat" and r.status_code == 400 and "max_tokens" in r.text and "max_completion" in r.text:
        body.pop("max_tokens", None)
        body["max_completion_tokens"] = max_tokens
        try:
            r = await post(proxy, body)
        except Exception as e:  # noqa: BLE001
            return "", 0, "", type(e).__name__
    # ★ 2026-11-12：有的站返回 gzip 体却不带 Content-Encoding（实测 vexapi.xyz）→ 必须自己解压，
    #   否则 json 解析必失败、文本为空、指纹永远 no_answer。
    try:
        from ..decomp import text_of as _text_of
        _raw = _text_of(r)
    except Exception:  # noqa: BLE001
        _raw = ""
    try:
        d = json.loads(_raw)
    except Exception:  # noqa: BLE001
        return (_raw or "")[:2000], r.status_code, "", "not_json"
    if isinstance(d, dict) and d.get("error"):
        return json.dumps(d, ensure_ascii=False)[:600], r.status_code, "", "api_error"
    try:
        return _extract_text(protocol, d), r.status_code, _finish_reason(protocol, d), ""
    except Exception:  # noqa: BLE001
        return str(d)[:2000], r.status_code, "", ""


async def trace(mgr, key: str, base: str, endpoint: str, ua: str, inst: str, model: str,
                auth_style: str = "bearer", protocol: str = "chat", timeout: float = 150.0,
                max_tokens: int = 8000, min_prob: float = 0.8, min_valid_numbers: int = 80,
                challenges: int = 3, caps: dict | None = None) -> dict:
    """对一个 (站点, 模型) 做归因。永不抛异常（失败落 err 字段）。"""
    out: dict = {"model": model, "identity": None, "prob": None, "confident": False,
                 "valid_numbers": 0, "diag": [], "top": [], "err": "", "used": 0,
                 "margin": None, "challenge_stats": []}
    base = (base or "").rstrip("/")
    try:
        chs = generate_challenges(challenges)
    except Exception as e:  # noqa: BLE001
        out["err"] = "challenge_gen:%s" % type(e).__name__
        return out
    outs: list[dict] = []
    import re
    for c in chs:
        text, code, fr, err = await _send(mgr, key, base, endpoint, ua, inst, model,
                                         auth_style, c["prompt"], timeout, max_tokens, caps=caps,
                                         protocol=protocol)
        nums = len(re.findall(r"\d+", text or ""))
        need = max(min_valid_numbers, int((c.get("expected_count") or 0) * 0.55))
        # ★ 2026-10-13 实测：推理模型（DeepSeek-V4.1-Flash）会把 max_tokens 全吃进 reasoning，
        #   返回 finish=length 且可见正文 0 字符。项目既有经验：首发预算不足 → 预算×3 重试一次。
        if code == 200 and fr == "length" and nums < need and max_tokens < 24000:
            t2, c2, f2, e2 = await _send(mgr, key, base, endpoint, ua, inst, model,
                                         auth_style, c["prompt"], timeout, max_tokens * 3, caps=caps,
                                         protocol=protocol)
            n2 = len(re.findall(r"\d+", t2 or ""))
            if n2 > nums:
                text, code, fr, err, nums = t2, c2, f2, e2, n2
        out["challenge_stats"].append({"http": code, "finish": fr, "chars": len(text or ""),
                                       "numbers": nums, "err": err})
        if err:
            out["err"] = out["err"] or err
        outs.append({"text": text or "", "expected_count": int(c.get("expected_count") or 0)})
        import asyncio
        await asyncio.sleep(2)
    try:
        # ★ 2026-12-06（用户定案）：打分内核换成上游 Dubias（Ikaleio/dubias@c8bccf9）的 Python 移植。
        #   与 node 版逐条对齐：530/530 top1 相同，ranking score 最大差 5.3e-15，prob 9.1e-15。
        #   返回结构沿用旧 analyze_outputs 的键（used_outputs/results/prediction/probability/counts/diagnostics）。
        res = _dubias.analyze(outs)
    except Exception as e:  # noqa: BLE001
        out["err"] = out["err"] or ("analyze:%s" % str(e)[:120])
        return out
    out["used"] = res.get("used_outputs") or 0
    # ★ 2026-10-16（用户定案）：带出 margin = top1 − top2（标准化分数差）
    #   —— 显示层「够格报确定名」的第二判据（第一判据 = prob）。只用分数，不做名字匹配。
    try:
        _rs = res.get("results") or []
        if len(_rs) >= 2:
            out["margin"] = float(_rs[0].get("score") or 0.0) - float(_rs[1].get("score") or 0.0)
    except Exception:  # noqa: BLE001
        out["margin"] = None
    # ★ 2026-10-13：带出直方图与短指纹 id（用户规则：低置信度显示 fingerprint≈id）
    out["counts"] = res.get("counts")
    try:   # ★ 2026-10-15：带出每条回答的原始数字序列（ordered-block 那 0.25 支 / 将来全量重算要用）
        from .fingerprint import parse_numbers
        out["seqs"] = [parse_numbers(str(o.get("text") or "")) for o in outs]
    except Exception:  # noqa: BLE001
        out["seqs"] = []
    try:
        from .fingerprint import fingerprint_id
        # ★ 2026-10-13 离线标定（n=648）证明该短哈希在 3 题取样下**完全不稳定**（12 组 12 个 id）
        #   → 暂不产出 fp，避免客户端看到跳变的 fingerprint≈…；直方图仍照带（counts）供后续聚类
        out["fp"] = ""  # FP_ID_DISABLED
    except Exception:  # noqa: BLE001
        out["fp"] = ""
    out["diag"] = res.get("diagnostics") or []
    out["valid_numbers"] = max([d.get("parsed_numbers") or 0 for d in out["diag"]] or [0])
    out["identity"] = res.get("prediction")
    out["prob"] = res.get("probability")
    out["top"] = [{"model": r["model"], "p": round(r["probability"], 4)} for r in (res.get("results") or [])[:6]]
    out["confident"] = bool(out["used"] >= 1 and out["identity"]
                            and (out["prob"] or 0) >= min_prob
                            and out["valid_numbers"] >= min_valid_numbers)
    return out


def _main() -> int:
    """手动单站归因：python3 -m tap.modeltrace --site <host> [--model <m>] [--protocol chat]"""
    import argparse
    import asyncio
    import sys

    ap = argparse.ArgumentParser()
    ap.add_argument("--site", required=True)
    ap.add_argument("--model")
    ap.add_argument("--protocol", default="chat")
    ap.add_argument("--max-tokens", type=int, default=8000)
    ap.add_argument("--timeout", type=float, default=150.0)
    a = ap.parse_args()
    sys.path.insert(0, "/services/apps/tap")
    from tap.config import decode_hex_or_plain, load_config
    from tap.egress import SessionManager
    from tap.store import Registry

    cfg = load_config("/services/apps/tap/config.yaml")
    reg = Registry("/services/apps/tap/state/health.db")
    site = reg.get_site(a.site)
    if not site:
        print(json.dumps({"error": "no such site", "site": a.site}, ensure_ascii=False))
        return 2
    base = (site["base_url"] or "").rstrip("/")
    protos = [p for p, on in (site.get("protocols") or {}).items() if on] or ["chat"]
    proto = a.protocol if a.protocol in protos else ("chat" if "chat" in protos else protos[0])
    eps = site.get("endpoints") or {}
    ep = eps.get(proto) or "/v1/chat/completions"
    creds = reg.credentials_for(a.site)
    if not creds:
        print(json.dumps({"error": "no enabled credential", "site": a.site}, ensure_ascii=False))
        return 3
    key = decode_hex_or_plain(creds[0]["key_hex"])
    auth_style = (site.get("auth_style") or {}).get(proto) or (site.get("auth_style") or {}).get("chat") or "bearer"
    ua = sitecaps.ua_for(site, cfg)
    models = [a.model] if a.model else [m for m in (site.get("models") or [])][:1]

    async def run():
        mgr = SessionManager({"resin": cfg["resin"]}, lambda: [], lambda s: [])
        for m in models:
            r = await trace(mgr, key, base, ep, ua, "A", m, auth_style=auth_style,
                            protocol=proto, timeout=a.timeout, max_tokens=a.max_tokens,
                            caps=sitecaps.caps_of(site))
            print(json.dumps(r, ensure_ascii=False))
    asyncio.run(run())
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())


# ---------------------------------------------------------------- 指纹簇（用户 2026-10-13）
MIN_ROWS = 6        # 【已废弃】历史门槛，代码不再消费（迁移检测改走判定层）
THR_AGREE = 0.70    # 【已废弃】同上：单条回答层面噪声与漂移不可分，闸门一次都不触发
# ★ 2026-12-05 用户定案：半径加严 0.2 -> 0.25（实测 0.2 时簇内配对 sim 中位数仅 0.102、
#   最大簇 273 个目标；0.25 把簇数 191->425。再往上（≥0.3）会碎成近单例：1241 目标 1016 簇，
#   因为同模型跨站的结构 sim 中位数只有 ~0.115，绝对阈值不可再抬）
THR_JOIN = 0.32   # 与 config model_probe.trace.cluster_join 保持一致（手工调用也走同一口径）
# ★ 2026-12-05：合并阈值。原实现只增不合 → sim 0.98 的近重复永久并存
#   （k131 deepseek-v4 / k332 deepseek-v4-uncensored = 0.9769）。
THR_MERGE = 0.9
# ★ 2026-12-05：合并只允许「小簇(≤N 人)并入近重复大簇」。大簇之间 max 高但均值/比例极低
#   （实测 k06×k11: max 0.9955 / mean 0.0156 / frac 0.00）——整簇合并会把链式大簇加成怪物。
MERGE_SMALL_MAX = 3
# ★ 2026-12-05 用户定案：表征 = 最新一行 + 其前 24h 内同一目标的所有行（计数相加后再算相似度）。
#   原来只吃最新一行 → 一次探测 3 题只用了 1 题，同判定对 sim 中位 0.165；
#   合并后 0.260（+58%），异判定对几乎不变。窗口实测中位 2 行、最多 9 行。
POOL_WINDOW_SECONDS = 604800   # ★ 2026-12-05 用户定案：最近 7 天（原 86400=24h）
MIGRATE_MIN_PROB = 0.9  # ★ 2026-10-16：迁移检测里"算作明确判定"的最低 prob（= trace.min_prob）


def _pair_similarity(cnts_a, seq_a, cnts_b, seq_b, bank: dict) -> float:
    """官方 100% 相似度：0.75×Hellinger(直方图) + 0.25×ordered-block(原始序列)。

    输入两组（直方图, 原始序列），输出 [-1, 1] 的相似度（两支各算相关后加权）。
    任一支数据缺失时退化为单支。
    """
    import numpy as np
    from .fingerprint import hellinger_feature, ordered_block_feature
    h = bank["robust"]["hellinger"]
    ob = bank["robust"].get("ordered_blocks") or {}

    def _corr(fa, fb, mean, scale, basis):
        va = (np.asarray(fa, float) - np.asarray(mean, float)) / np.asarray(scale, float)
        vb = (np.asarray(fb, float) - np.asarray(mean, float)) / np.asarray(scale, float)
        if basis is not None and len(basis):
            va = va - (va @ np.asarray(basis, float).T) @ np.asarray(basis, float)
            vb = vb - (vb @ np.asarray(basis, float).T) @ np.asarray(basis, float)
        na = max(float(np.linalg.norm(va)), 1e-12)
        nb = max(float(np.linalg.norm(vb)), 1e-12)
        return float(va @ vb / (na * nb))

    sims, weights = [], []
    try:
        ha = hellinger_feature([max(0, int(x)) for x in cnts_a])
        hb = hellinger_feature([max(0, int(x)) for x in cnts_b])
        sims.append(_corr(ha, hb, h["feature_mean"], h["feature_scale"], h["nuisance_basis"]))
        weights.append(1.0 - W_ORDERED)
    except Exception:  # noqa: BLE001
        pass
    if seq_a and seq_b and W_ORDERED > 0:
        try:
            oa = ordered_block_feature(seq_a)
            obf = ordered_block_feature(seq_b)
            sims.append(_corr(oa, obf, ob["feature_mean"], ob["feature_scale"], ob.get("nuisance_basis")))
            weights.append(W_ORDERED)
        except Exception:  # noqa: BLE001
            pass
    if not sims:
        return 0.0
    tot = sum(weights[:len(sims)])
    return sum(s * w for s, w in zip(sims, weights[:len(sims)])) / tot


W_ORDERED = 0.25


def _pool_counts(recs, window=POOL_WINDOW_SECONDS):
    """最新一行 + 其前 window 秒内（含）同一目标的所有行。

    返回 (latest_rec, pooled_counts, ordered_mean)：
      · counts 直接**相加**（Hellinger 内部自动归一 → 等价于把多题样本并成更大样本）；
      · ordered 不能相加（位置序列拼接会破坏分段语义）→ 逐行算 ordered_block_feature
        再**取平均**，与 display 侧 analyze_outputs「3 题 fused 取均值」同口径。
        ★ 2026-12-05 实测：只吃最新一行时同判定对 sim 中位 0.272 / 分离度 0.270；
        平均后 0.310 / 0.306（+13%）。
    """
    import numpy as _np
    recs = sorted(recs, key=lambda x: x[0])
    last = recs[-1]
    cut = last[0] - float(window)
    tot = None
    _of = []
    for r in recs:
        if r[0] < cut:
            continue
        if r[4] is not None:
            arr = _np.asarray(r[4], dtype=_np.float64)
            tot = arr.copy() if tot is None else tot + arr
        if len(r) > 5 and r[5]:
            try:
                from .fingerprint import ordered_block_feature as _obf
                _of.append(_obf(r[5]))
            except Exception:  # noqa: BLE001
                pass
    if tot is None:
        tot = _np.asarray(last[4], dtype=_np.float64)
    omean = _np.mean(_np.array(_of), axis=0) if _of else None
    return last, tot, omean


def pooled_verdict(rows, window=POOL_WINDOW_SECONDS, bank_obj=None):
    """display(trace_fp) 与聚类共用的池化判定 —— 最近 window 秒（默认 7 天）。

    rows: [(ts, counts, seq)]，任意顺序；窗口以**最新一行** ts 为基准往前推。
    ★ 2026-12-06 起改用上游 Dubias 排名器（Ikaleio/dubias@c8bccf9 的 Python 移植）：
      · 窗口内**最近 3 条**数字序列一起进 rankSharedNumbers（LDA + 7-NN + 去干扰质心 + 751 维位置 LDA，各半混合）
        —— 与上游一致：τ 标定本来就是 3 条回答的尺度，多给反而过自信
      · prob = τ·ranking 的 softmax（τ=5.056，上游嵌套留一标定值）；**没有 margin 语义的旧 beta 标定**
      · margin = 上游 ranking score 的 top1 − top2（分数尺度已变，显示闸门要按新尺度重定）
      · counts 仍相加，只用于聚类相似度（那 0.75/0.25 口径不变）
    返回 {"best","prob","margin","n","counts","seq"}；无可用行/无数字序列返回 None。
    """
    import numpy as _np

    recs = [r for r in rows if r and (r[1] or r[2])]
    if not recs:
        return None
    recs = sorted(recs, key=lambda x: x[0])
    cut = float(recs[-1][0]) - float(window)
    recs = [r for r in recs if r[0] >= cut] or [recs[-1]]
    tot, seqs = None, []
    for r in recs:
        _c, _q = r[1], r[2]
        if _c:
            tot = _np.asarray(_c, float) if tot is None else tot + _np.asarray(_c, float)
        if _q and len(_q) >= 16:
            seqs.append(list(_q))
    if not seqs:
        return None
    seqs = seqs[-3:]
    data = _dubias.load()
    prep = data["_prep"]
    ranking = _dubias.rank(seqs, prep)
    probs = _dubias.calibrate(ranking, prep)
    ids = prep["model_ids"]
    order = _np.argsort(-ranking)
    i0 = int(order[0])
    i1 = int(order[1]) if len(order) > 1 else i0
    return {"best": ids[i0], "prob": float(probs[i0]) if probs is not None else 0.0,
            "margin": float(ranking[i0] - ranking[i1]), "n": len(seqs),
            "counts": [int(x) for x in tot] if tot is not None else None,
            "seq": seqs[-1]}


def cluster_trace_fps(reg, min_rows: int = 1, thr_agree: float = 0.0,
                      thr_join: float = THR_JOIN, migrate_check: bool = True,
                      thr_merge: float = THR_MERGE, do_merge: bool = True,
                      rebuild: bool = False, merge_small_max: int = MERGE_SMALL_MAX,
                      pool_window: float = POOL_WINDOW_SECONDS) -> dict:
    """每轮聚类（2026-10-13 上线 / **2026-10-16 起「已有簇号也重评」**）。

    相似度 = 官方 100%（0.75×Hellinger + 0.25×ordered-block）。规则：
      · **一个目标一轮只决策一次**（取它最近一行）—— 原先按"每题一行"逐行决策，
        同一目标会被反复评估、甚至出现 k23→k22→k23 的来回翻号 ✗；
      · 无簇号：与既有簇代表 sim ≥ `thr_join` 并入，否则新开簇 `kNN`；
      · **有簇号：不再无条件粘性跳过**（用户 2026-10-16 要求）—— 迁移检测走**判定层**：
        最近一次探测的多数判定 ≠ 上一次探测的多数判定（两边都是 confident 判定）→ 认为站点
        换了后端 → 丢弃旧簇号、按"新目标"重走并入/新开簇，并把 from/to/两次判定记进 stats。

    ★ 为什么不用相似度做迁移检测（2026-10-16 实测，生产 169 目标）：同目标**相邻两条回答**
      的官方 sim p50=0.146 / p75=0.230 / p90=0.358，而同模型跨站对 p50=0.115 ⇒
      **单条回答层面「噪声」与「漂移」不可分** ✗（用 0.70 的 THR_AGREE 做自身一致闸门 → 一次都不触发）。
      判定层（`best_id`，每次探测都重算、hist 每题一行都存着）才是可用的强信号。
    """
    import numpy as np

    samples = reg.trace_fp_samples() if hasattr(reg, "trace_fp_samples") else []
    if not samples:
        return {}
    b = bank()
    per: dict = {}
    triple_last: dict = {}      # (site, model, protocol) -> (ts, pooled_counts, seq)
    triple_rows: dict = {}      # (site, model, protocol) -> [该目标所有行]
    for s in samples:
        try:
            hist = [int(x) for x in str(s["counts"]).split(",") if x.strip().lstrip("-").isdigit()]
        except Exception:  # noqa: BLE001
            continue
        if len(hist) != 355:
            hist = (hist + [0] * 355)[:355]
        if sum(hist) <= 0:
            continue
        seq = [int(x) for x in str(s.get("seq") or "").replace("|", ",").split(",")
               if x.strip().lstrip("-").isdigit()]
        _ts = float(s.get("ts") or 0.0)
        per.setdefault((s["site"], s["model"]), []).append(
            (_ts, str(s.get("best_id") or ""), float(s.get("prob") or 0.0),
             s["protocol"], hist, seq))
        _k3 = (s["site"], s["model"], s["protocol"])
        triple_rows.setdefault(_k3, []).append((_ts, "", 0.0, s["protocol"], hist, seq))
    if not per:
        return {}
    for _k3, _recs3 in triple_rows.items():
        _l3, _pc3, _om3 = _pool_counts(_recs3, pool_window)
        triple_last[_k3] = (_l3[0], _pc3, _l3[5], _om3)

    def _probe_verdict(rows) -> str:
        """一次探测的多数判定（只算 confident 行；平票/全不 confident → ""）。"""
        votes: dict = {}
        for row in rows:
            _bid, _p = row[1], row[2]
            if _bid and _p >= MIGRATE_MIN_PROB:
                votes[_bid] = votes.get(_bid, 0) + 1
        if not votes:
            return ""
        top = sorted(votes.items(), key=lambda kv: -kv[1])
        if len(top) > 1 and top[0][1] == top[1][1]:
            return ""
        return top[0][0]

    def _probes(rows):
        out, cur = [], [rows[0]]
        for a, c in zip(rows, rows[1:]):
            if c[0] - a[0] <= 180:                 # 同一次探测（3 题间隔几秒）
                cur.append(c)
            else:
                out.append(cur)
                cur = [c]
        out.append(cur)
        return out

    # ★ 2026-12-05：向量化相似度矩阵。原实现每个目标都与全部代表逐对算 355 维相关，
    #   1244 目标 ≈ 1.5M 次 → 单轮 10+ 分钟；矩阵化后秒级，口径与 _pair_similarity 一致
    #   （直方图支 0.75 + 顺序块支 0.25；任一方无 seq 时退化为纯直方图支）。
    import numpy as _np
    from .fingerprint import hellinger_feature as _hf, ordered_block_feature as _obf
    _keys = sorted(per)
    for _k in _keys:
        per[_k].sort(key=lambda x: x[0])
    _latest = []
    for _k in _keys:
        _lrow, _pc, _om = _pool_counts(per[_k], pool_window)
        _latest.append((_lrow[0], _lrow[1], _lrow[2], _lrow[3], _pc, _lrow[5], _om))
    _pos = {_k: _i for _i, _k in enumerate(_keys)}
    _rh = b["robust"]["hellinger"]
    _rob = b["robust"].get("ordered_blocks") or {}

    def _proj(_F, _blk):
        _P = (_F - _np.asarray(_blk["feature_mean"], float)) / _np.asarray(_blk["feature_scale"], float)
        _basis = _blk.get("nuisance_basis") or []
        if len(_basis):
            _Bm = _np.asarray(_basis, float)
            _P = _P - _np.matmul(_np.matmul(_P, _Bm.T), _Bm)
        return _P / _np.maximum(_np.linalg.norm(_P, axis=1, keepdims=True), 1e-12)

    def _simmat(recs):
        _H = _np.array([_hf([max(0, int(x)) for x in r[4]]) for r in recs])
        _CH = _np.matmul(_proj(_H, _rh), _proj(_H, _rh).T)
        if not _rob:
            return _CH
        _has = _np.array([bool((len(r) > 6 and r[6] is not None) or r[5]) for r in recs])
        _O = _np.zeros((len(recs), 74))
        for _i, _r in enumerate(recs):
            if len(_r) > 6 and _r[6] is not None:      # ★ v9：窗口内逐行 ordered 特征的均值
                _O[_i] = _r[6]
            elif _r[5]:
                _O[_i] = _obf(_r[5])
        _CO = _np.matmul(_proj(_O, _rob), _proj(_O, _rob).T)
        _m = _has[:, None] & _has[None, :]
        return _np.where(_m, 0.75 * _CH + 0.25 * _CO, _CH)

    SM = _simmat(_latest)

    assigned = {(r["site"], r["model"]): (r.get("fp") or "")
                for r in (reg.trace_fps() or [])}
    if rebuild:
        assigned = {}          # ★ 全量重建：丢旧号，按当前 thr_join 重新分簇（簇号会整体重排）
        stats_rebuild = True
    reps: list = []          # [{"id":…, "idx":矩阵下标, "owner":(site,model)}]
    for k2, rows in per.items():
        rows.sort(key=lambda x: x[0])
        last = rows[-1]
        if assigned.get(k2) and last[4]:
            reps.append({"id": assigned[k2], "idx": _pos[k2], "owner": k2})

    stats = {"groups": len(per), "qualified": len(per), "assigned_new": 0, "kept": 0,
             "migrated": 0, "migrated_detail": [], "clusters": len(reps)}
    owner_proto = {k2: rows[-1][3] for k2, rows in per.items()}
    # 新簇号从「已有最大号 + 1」起（原先用 len(reps)+1，簇数与被分配过的号数不一致时会撞号）
    _used = [int(rp["id"][1:]) for rp in reps
             if str(rp["id"]).startswith("k") and str(rp["id"])[1:].isdigit()]
    _next_id = max(_used, default=0) + 1

    def _best_sim(h, s, pool, exclude_owner=None):
        """矩阵化：h/s 参数保留以兼容旧调用，实际用 SM[目标行, 代表行]。"""
        best = None
        for rp in pool:
            if exclude_owner is not None and rp.get("owner") == exclude_owner:
                continue
            sim = float(SM[_cur_idx[0], rp["idx"]])
            if best is None or sim > best[0]:
                best = (sim, rp)
        return best

    _cur_idx = [0]

    for k2 in sorted(per):
        _cur_idx[0] = _pos[k2]
        rows = per[k2]
        site, model = k2[0], k2[1]
        proto, hist, seq = rows[-1][3], rows[-1][4], rows[-1][5]
        old_id = assigned.get(k2) or ""
        if old_id:
            if not migrate_check:
                stats["kept"] += 1
                continue
            probes = _probes(rows)
            v_now = _probe_verdict(probes[-1]) if probes else ""
            v_prev = _probe_verdict(probes[-2]) if len(probes) >= 2 else ""
            if not (v_now and v_prev and v_now != v_prev):
                stats["kept"] += 1                    # 判定没翻 → 保留旧号（构造上不跳变 ✓）
                continue
            stats["migrated_detail"].append(
                {"site": site, "model": model, "protocol": proto, "from": old_id,
                 "verdict_prev": v_prev, "verdict_now": v_now})
            assigned[k2] = ""
        best = _best_sim(hist, seq, [rp for rp in reps if rp.get("owner") != k2])
        if best and best[0] >= thr_join:
            cid = best[1]["id"]
        else:
            cid = "k%02d" % _next_id
            _next_id += 1
            reps.append({"id": cid, "idx": _pos[k2], "owner": k2})
        try:
            reg.set_fp_cluster(site, model, proto, cid)
            if old_id:
                stats["migrated"] += 1
                stats["migrated_detail"][-1]["to"] = cid
            else:
                stats["assigned_new"] += 1
        except Exception:  # noqa: BLE001
            pass
        assigned[k2] = cid

    # ---------------------------------------------------------------- 簇合并（2026-12-05 用户定案）
    # 原实现只增不合：k131(deepseek-v4) 与 k332(deepseek-v4-uncensored) 实测 sim=0.9769
    # 却因簇号粘性永久并存。这里用并查集把「任意成员对 sim ≥ thr_merge」的簇并成一个号，
    # 保留成员多的号，其余成员 fp 重写进库。
    merged_pairs: list = []
    merged_owners = 0
    merge_reps: list = []
    if do_merge and len(reps) > 1:
        import numpy as np
        from .fingerprint import hellinger_feature, ordered_block_feature
        rh = b["robust"]["hellinger"]
        rob = b["robust"].get("ordered_blocks") or {}

        def _proj(F, blk):
            P = (F - np.asarray(blk["feature_mean"], float)) / np.asarray(blk["feature_scale"], float)
            basis = blk.get("nuisance_basis") or []
            if len(basis):
                Bm = np.asarray(basis, float)
                P = P - np.matmul(np.matmul(P, Bm.T), Bm)
            return P / np.maximum(np.linalg.norm(P, axis=1, keepdims=True), 1e-12)

        # ★ 必须用「赋值后」的簇号重建成员表：reps 是赋值前的快照，
        #   迁移/本轮新分配会让 rp["id"] 过期 → 会漏合并（实测漏掉 k332->k131 sim 0.9769）。
        _rows_fp = reg.trace_fps() if hasattr(reg, "trace_fps") else []
        merge_reps = [{"id": str(r.get("fp") or ""),
                       "owner": (r["site"], r["model"], r["protocol"]),
                       "counts": triple_last[(r["site"], r["model"], r["protocol"])][1],
                       "seq": triple_last[(r["site"], r["model"], r["protocol"])][2],
                       "ord": triple_last[(r["site"], r["model"], r["protocol"])][3]}
                      for r in _rows_fp
                      if str(r.get("fp") or "")
                      and (r["site"], r["model"], r["protocol"]) in triple_last]
        try:
            FH = _proj(np.array([hellinger_feature([max(0, int(x)) for x in rp["counts"]]) for rp in merge_reps]), rh)
            FO = None
            if rob:
                FO = _proj(np.array([rp["ord"] if rp.get("ord") is not None
                                     else (ordered_block_feature(rp["seq"]) if rp["seq"] else np.zeros(74))
                                     for rp in merge_reps]), rob)
            SM = 0.75 * np.matmul(FH, FH.T)
            if FO is not None:
                SM = SM + 0.25 * np.matmul(FO, FO.T)
            idx_by_c: dict = {}
            for i, rp in enumerate(merge_reps):
                idx_by_c.setdefault(rp["id"], []).append(i)
            cids = sorted(idx_by_c)
            parent = {c: c for c in cids}

            def _find(x):
                while parent[x] != x:
                    parent[x] = parent[parent[x]]
                    x = parent[x]
                return x

            # ★ 候选先按 max sim 降序，再并（原按簇号字母序：k332 会先并进 k09 而不是更近的 k131）
            cand = []
            for i in range(len(cids)):
                for j in range(i + 1, len(cids)):
                    a, c2 = cids[i], cids[j]
                    block = SM[np.ix_(idx_by_c[a], idx_by_c[c2])]
                    mx = float(block.max()) if block.size else -9.0
                    if mx >= thr_merge:
                        cand.append((mx, a, c2, int(block.size),
                                     len(idx_by_c[a]), len(idx_by_c[c2])))
            cand.sort(key=lambda x: -x[0])
            for mx, a, c2, nb, sa_, sb_ in cand:
                ra0, rb0 = _find(a), _find(c2)
                if ra0 == rb0:
                    continue
                # ★ 只允许「小簇并入近重复大簇」：大簇之间块均值 ~0.015、frac(≥0.5) ~0
                #   → 内部是链式混合，整簇合并会造几百人的怪物（实测 k06×k11 → 450 人）。
                if min(sa_, sb_) > merge_small_max:
                    continue
                keep, drop = (ra0, rb0) if sa_ >= sb_ else (rb0, ra0)
                parent[drop] = keep
                merged_pairs.append({"from": drop, "to": keep, "sim": round(mx, 4),
                                     "n": nb, "sizes": [sa_, sb_]})
            final = {c: _find(c) for c in cids}
            for rp in merge_reps:
                f = final.get(rp["id"], rp["id"])
                if f == rp["id"]:
                    continue
                site, model, proto3 = rp["owner"]
                try:
                    reg.set_fp_cluster(site, model, proto3, f)
                    rp["id"] = f
                    assigned[rp["owner"]] = f
                    merged_owners += 1
                except Exception:  # noqa: BLE001
                    pass
        except Exception as _e:  # noqa: BLE001
            stats["merge_error"] = "%s:%s" % (type(_e).__name__, str(_e)[:120])
    stats["merged_pairs"] = merged_pairs[:20]
    stats["merged_owners"] = merged_owners
    stats["rebuild"] = bool(rebuild)
    stats["thr_join"] = thr_join
    stats["thr_merge"] = thr_merge
    stats["clusters"] = len({rp["id"] for rp in (merge_reps or reps)})
    return stats
