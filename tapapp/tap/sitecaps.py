"""站点能力层（caps）—— 按站点改写出站请求（用户 2026-10-15 规格）。

设计原则（逐字遵守用户口径）：
  * **默认 UA 仍是 `upstream.force_user_agent`（codex UA）**：站点不显式声明就完全按今天的行为走，
    「忘记设置 UA」不会泄露/偏离默认；
  * 覆盖必须**显式、按站点**（`sites.caps`）—— 不做全局开关、不做隐式推断；
  * 三条出站链**共用同一份实现**，避免平行子系统：
      gateway（客户端推理转发） / modelprobe（L1 主动测试） / modeltrace（L2 指纹）。

`sites.caps` 的 JSON（全部可选；缺省/空 = 行为与改动前**逐字节一致**）：

    {
      "user_agent": "opencode/latest/2.0.29/cli",   # 覆盖默认 UA
      "extra_headers": {"x-opencode-client": "cli"},# 追加/覆盖静态头
      "identity": "opencode",                       # 生成 OpenCode 客户端身份头
      "force_stream": true,                         # 上游必须 stream:true
      "ensure_tools": ["shell", "read"],            # 用官方定义补齐/覆盖 tools
      "drop_client_headers": ["x-opencode-request"] # 绝不转发给上游的头
    }

`identity: opencode` 的依据（opencode2api 上游 2026-10-14 门禁反解，实测 5/8 通）：
  UA 必须是 `opencode/<channel>/<version>/cli`；
  必须同时带 `x-opencode-session` 与 `x-opencode-session-id`（OpenCode 规范 `ses_` 形状：
  12 位十六进制降序时间戳 + 14 位 base62）；`x-opencode-project` 用裸 40 位 hex；
  **不能**带旧的 `x-opencode-request`；请求体必须 `stream:true` 且 `tools` 里含官方 `shell`/`read`
  定义（逐字节比对，自造 stub 一律 403）。
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from pathlib import Path

log = logging.getLogger("tap.sitecaps")

ROOT = Path(__file__).resolve().parent.parent
TOOLS_PATH = ROOT / "tap" / "data" / "opencode_tools.json"

DEFAULT_UA = "codex-tui/0.159.2 (Ubuntu 24.4.0; x86_64) xterm (codex-tui; 0.159.2)"

# 模型自己产生的推理块（Anthropic 形状）；站点/模型不支持时按 caps 剔除（见 apply_caps 第 7 步）
_THINK_BLOCK_TYPES = ("thinking", "redacted_thinking")


def is_html_payload(text: str, content_type: str = "") -> bool:
    """★ 2026-10-23 r369：HTTP 200 但正文是 HTML 页面（停服/停机 SPA 壳）→ **不是** chat 响应。

    实测 15ai.xyz（cPanel 停服主机）会间歇对 chat 请求回 `200 + <!DOCTYPE html>` 的 SPA 页：
    旧判据「status < 300 即 ok」把它记成健康、并让客户端拿到「200 + HTML」的静默垃圾，
    同时 L1 探测的 200 还会把已禁用的模型「恢复」回来（假活）。
    """
    if "html" in (content_type or "").lower():
        return True
    s = (text or "").lstrip()[:64].lower()
    return (s.startswith("<!doctype") or s.startswith("<html")
            or s.startswith("<head") or s.startswith("<?xml"))


def error_body_types(site: dict | None) -> set[str]:
    """★ 2026-11-19：**站点把限流/报错包在 HTTP 200 里返回**时，靠 caps 声明哪些 `error.type` 算失败。

    实测 tokenharbor.ai：免费档超额度时回 `HTTP 200 + {"error":{"type":"rate_limit_exceeded",...}}`
    （另一部分请求才回真 429）。旧判据「status<300 即 ok」的后果有二：客户端拿到「200 + 错误 JSON」
    的静默垃圾；健康表把限流的号记成健康（该换号的时候不换）。
    默认空集 = 行为完全不变，必须站点级 opt-in（caps.error_body_types）。
    """
    raw = caps_of(site).get("error_body_types") or []
    if isinstance(raw, str):
        raw = [raw]
    return {str(x).strip().lower() for x in raw if str(x).strip()}


def error_body_status(site: dict | None, default: int = 429) -> int:
    """命中 error_body_types 后回给客户端的状态码（默认 429：可退避、可换号重试）。"""
    try:
        return int(caps_of(site).get("error_body_status") or default)
    except Exception:  # noqa: BLE001
        return default


def upstream_error_in_body(text: str, types: set[str]) -> str:
    """正文里命中 caps.error_body_types 的 `error.type`（未命中返回空串）。

    只看 JSON 顶层 `error.type` / `error.code`，不做模糊匹配 —— 正常 chat 响应里不会有这两者。
    """
    if not types or not text:
        return ""
    s = text.lstrip()
    if not s.startswith("{"):
        return ""
    try:
        j = json.loads(s)
    except Exception:  # noqa: BLE001
        return ""
    if not isinstance(j, dict) or "choices" in j:
        return ""
    e = j.get("error")
    if not isinstance(e, dict):
        return ""
    for k in ("type", "code"):
        v = str(e.get(k) or "").strip().lower()
        if v in types:
            return v
    return ""

# OpenCode 会话形状（opencode2api: identity/request.go）
_SESSION_PREFIX = "ses_"
_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

_TOOLS_CACHE: dict | None = None


# ------------------------------------------------------------------ caps 读取
def caps_of(site: dict | None) -> dict:
    """取站点 caps（兼容 dict / JSON 字符串 / NULL）。"""
    if not site:
        return {}
    c = site.get("caps")
    if not c:
        return {}
    if isinstance(c, str):
        try:
            c = json.loads(c)
        except Exception:  # noqa: BLE001
            return {}
    return c if isinstance(c, dict) else {}


def ua_for(site: dict | None, cfg: dict | None) -> str:
    """站点 UA：**显式覆盖优先**，否则回落全局 codex UA（用户 2026-10-15 规格）。"""
    cap = str(caps_of(site).get("user_agent") or "").strip()
    if cap:
        return cap
    up = (cfg or {}).get("upstream") or {}
    return str(up.get("force_user_agent") or "").strip() or DEFAULT_UA


# ------------------------------------------------------------------ 身份头
def verify_spec(site: dict | None) -> dict:
    """站点级"新号验活"规格（caps.verify）：header 名称、可选额度闸门路径/字段。

    backboard.io 的 key 只认 `X-API-Key`，用 `Authorization: Bearer` 打 /models 会 401
    "Invalid or expired session"，旧验活会把**刚注册成功**的号判成 unusable 直接丢掉。
    """
    cap = caps_of(site).get("verify")
    return cap if isinstance(cap, dict) else {}


def _base62_fixed(n: int, width: int = 14) -> str:
    out: list[str] = []
    for _ in range(width):
        n, r = divmod(n, 62)
        out.append(_BASE62[r])
    return "".join(reversed(out))


def canonical_session(signal: str) -> str:
    """把任意信号映射成 OpenCode 规范会话 id（`ses_` + 降序时间戳 + base62）。

    形状判据（上游 2026-10-14 门禁）：`^ses_[0-9a-f]{12}[0-9A-Za-z]{14}$`，
    且时间部分须匹配 `^[0-9a-f]{9}f[c-f][0-9a-f]$`（低位 12 bit = 0xFFE，即 counter=1）。
    """
    h = hashlib.sha256(("ses\x00" + (signal or "")).encode()).digest()
    cur = ((int.from_bytes(h[:6], "big") >> 12) << 12 | 1) & 0xFFFFFFFFFFFF
    return _SESSION_PREFIX + f"{(~cur) & 0xFFFFFFFFFFFF:012x}" + _base62_fixed(int.from_bytes(h[6:16], "big"))


def _project_id(signal: str) -> str:
    """裸 40 位小写 hex（`prj_*` 与规范前缀会被上游 403）。"""
    return hashlib.sha256(("opencode-project\x00" + (signal or "global")).encode()).hexdigest()[:40]


def identity_headers(profile: str, signal: str = "") -> dict:
    """按身份档案生成头。目前只有 `opencode`。"""
    if profile != "opencode":
        return {}
    ses = canonical_session(signal or "tap")
    return {
        "x-opencode-client": "cli",
        "x-opencode-session": ses,
        "x-opencode-session-id": ses,
        "x-session-affinity": ses,
        "X-Session-Id": ses,
        "x-opencode-project": _project_id(signal or "tap"),
    }


def conversation_signal(body: dict) -> str:
    """取「首条 user 消息」做会话亲和信号（同一会话稳定 → 上游 prompt cache 命中）。"""
    for m in (body or {}).get("messages") or []:
        if not isinstance(m, dict) or m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, str) and c:
            return c[:400]
        try:
            enc = json.dumps(c, ensure_ascii=False)
        except Exception:  # noqa: BLE001
            enc = ""
        if enc and enc != "null":
            return enc[:400]
    return ""


# ------------------------------------------------------------------ 官方工具定义
def official_tools(names: list[str]) -> list[dict]:
    """取官方 OpenCode 工具定义（wire 形状）；文件缺失/名字未知则跳过。"""
    allt = official_tools_all()
    return [allt[n] for n in (names or []) if n in allt]


def official_tools_all() -> dict[str, dict]:
    """全部官方 OpenCode 工具定义（name → wire 形状），带缓存。"""
    global _TOOLS_CACHE
    if _TOOLS_CACHE is None:
        try:
            _TOOLS_CACHE = json.loads(TOOLS_PATH.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001
            log.warning("无法读取官方工具定义 %s: %s", TOOLS_PATH, e)
            _TOOLS_CACHE = {}
    out: dict[str, dict] = {}
    for n, t in (_TOOLS_CACHE or {}).items():
        if not isinstance(t, dict) or not t.get("parameters"):
            continue
        out[n] = {"type": "function",
                  "function": {"name": n, "description": t.get("description") or "",
                               "parameters": t["parameters"]}}
    return out


def _tool_name(tool: dict) -> str:
    if not isinstance(tool, dict):
        return ""
    return str((tool.get("function") or {}).get("name") or tool.get("name") or "")


def rotate_policy(cap: dict) -> tuple[set[int], int]:
    """站点级「哪些上游状态码要换出口重试」（用户 2026-10-15 定案）。

    **必须站点级 opt-in，默认空**：
      * opencode 免费档这类**按出口 IP 计**的限流 → 429 换 session（换 IP）**有用**；
      * 多数站点是账号/模型级限流 → 换 IP 无用，且会打断 `ses_`/会话的 prompt-cache 亲和。
    caps 字段：`rotate_on_status: [429]` + `rotate_on_status_attempts`（默认 2 次额外请求）。
    """
    raw = cap.get("rotate_on_status") or []
    if isinstance(raw, (int, str)):
        raw = [raw]
    out: set[int] = set()
    for x in raw:
        try:
            out.add(int(x))
        except Exception:  # noqa: BLE001
            continue
    try:
        n = int(cap.get("rotate_on_status_attempts", 2))
    except Exception:  # noqa: BLE001
        n = 2
    return out, max(0, n)


def rotate_policy_of(site: dict | None) -> tuple[set[int], int]:
    return rotate_policy(caps_of(site))


# ------------------------------------------------------------------ 统一应用
def apply(site: dict | None, cfg: dict | None, protocol: str,
          headers: dict, body: dict) -> tuple[dict, dict, bool]:
    """把站点 caps 应用到（headers, body）。

    返回 `(headers, body, forced_stream)`。**永远是返回副本**，不改调用方的对象。
    `forced_stream=True` 表示「上游必须流式」，调用方需自行决定客户端侧怎么回。
    """
    return apply_caps(caps_of(site), cfg, protocol, headers, body)


def apply_caps(cap: dict, cfg: dict | None, protocol: str,
               headers: dict, body: dict) -> tuple[dict, dict, bool]:
    """同 `apply`，但直接收 caps 字典（探测/指纹只拿到 caps 时用）。"""
    if not cap:
        return headers, body, False
    h = dict(headers)
    b = dict(body)

    # 3b) 顶层请求参数剔除（★ 2026-12-07 r1361，站点级显式开关 `drop_params`）
    #     实测 app.vllm-sr.ai 的 chat 端点对 Anthropic 形状顶层 `thinking` 直接 400
    #     `{"type":"invalid_request_error","code":"unknown_parameter",
    #       "message":"Unrecognized request argument supplied: thinking","param":"thinking"}`
    #     （1h 29 次；客户端是 Anthropic 形状却走 OpenAI chat）。这是**客户端载荷 + 站点严格校验**
    #     组合问题，持续 400 会把 (站点,协议,模型) 聚合健康打到 10% 以下 → 该模型自锁 → 客户端 503。
    #     → 只对**显式声明** `drop_params: ["thinking"]` 的站点做等价剔除；未声明站点逐字节不变。
    _dp = cap.get("drop_params")
    if isinstance(_dp, (list, tuple)):
        for _p in _dp:
            b.pop(str(_p), None)

    # 1) UA：显式覆盖 → 否则保持调用方已设的默认（codex）
    ua = cap.get("user_agent")
    if ua:
        h["User-Agent"] = str(ua)

    # 2) 绝不转发给上游的头（客户端可能自带的）
    for k in cap.get("drop_client_headers") or []:
        for hk in [x for x in h if x.lower() == str(k).lower()]:
            h.pop(hk, None)

    # 3) 身份档案头（覆盖客户端/默认值）
    ident = str(cap.get("identity") or "")
    if ident:
        sig = conversation_signal(b)
        for k, v in identity_headers(ident, sig).items():
            h[k] = v

    # 4) 静态追加头
    for k, v in (cap.get("extra_headers") or {}).items():
        h[str(k)] = str(v)

    # 5) 请求体补丁
    forced = bool(cap.get("force_stream"))
    if cap.get("ensure_tools") and protocol == "chat":   # ★ 2026-10-17：官方工具是 OpenAI 形状，不能塞进 Anthropic/Responses body
        # ★ 2026-10-15 实测规则（zen 免费档门禁）：**凡名字命中官方 12 个工具名的，
        #   定义必须逐字节官方** —— 客户端自带同名工具（read/write/grep/glob/execute…）
        #   若不换掉会直接 403；非官方名的客户端工具**允许**原样带上。
        #   故 `ensure_tools` = ①这些名字**必须存在**（没有就补）②**任何**官方同名一律换官方定义。
        want = [str(x) for x in cap["ensure_tools"]]
        allt = official_tools_all()
        client_tools = list(b.get("tools") or [])
        brought = {_tool_name(t) for t in client_tools} & set(allt)
        kept = [t for t in client_tools if _tool_name(t) not in allt]
        for n in sorted(set(want) | brought):
            if n in allt:
                kept.append(allt[n])
        if kept:
            b["tools"] = kept
        if protocol == "messages":
            b["stream"] = True if forced else b.get("stream")
    if forced:
        b["stream"] = True
        # ★ 2026-10-15 对齐 opencode2api：非流式客户端被强制走 SSE 后，Chat 流需要
        #   `stream_options.include_usage` 才会带 usage → 拼装回非流式响应时才有用量。
        if protocol == "chat":
            opts = b.get("stream_options")
            if not isinstance(opts, dict):
                b["stream_options"] = {"include_usage": True}
            elif not opts.get("include_usage"):
                opts = dict(opts)
                opts["include_usage"] = True
                b["stream_options"] = opts
    # 5a) system → user 转写（★ 2026-11-17，站点级显式开关 `caps.system_as_user`）
    #     实测 ai.grvm.lol：上游**完全无视** chat 里的 system 角色（无论有无 system，
    #     都按它自己注入的系统提示作答 → 客户端 system 金丝雀 0/3 通过）；把同一段指令
    #     写进首条 user 消息则会 3/3 服从。
    #     → 只对**显式声明**该 cap 的站点生效；默认关闭，未声明站点的行为逐字节不变。
    if cap.get("system_as_user") and protocol == "chat":
        _msgs = b.get("messages")
        if isinstance(_msgs, list) and _msgs:
            _sys_txts = []
            _kept = []
            for _m in _msgs:
                if not isinstance(_m, dict):
                    _kept.append(_m)
                    continue
                if _m.get("role") == "system":
                    _c = _m.get("content")
                    if isinstance(_c, str):
                        _sys_txts.append(_c)
                    elif isinstance(_c, list):
                        _sys_txts.append("".join(
                            str(_x.get("text") or "") for _x in _c if isinstance(_x, dict)))
                    continue
                _kept.append(dict(_m))
            _pre = "\n\n".join(t.strip() for t in _sys_txts if t and t.strip())
            if _pre:
                _block = "[SYSTEM INSTRUCTIONS]\n" + _pre + "\n[/SYSTEM INSTRUCTIONS]\n\n"
                _placed = False
                for _m in _kept:
                    if isinstance(_m, dict) and _m.get("role") == "user":
                        _c = _m.get("content")
                        if isinstance(_c, str):
                            _m["content"] = _block + _c
                        elif isinstance(_c, list):
                            _m["content"] = [{"type": "text", "text": _block}] + list(_c)
                        else:
                            _m["content"] = _block
                        _placed = True
                        break
                if not _placed:
                    _kept.insert(0, {"role": "user", "content": _block.rstrip()})
                b["messages"] = _kept

    # 6) Anthropic messages 缺 `max_tokens` 时补默认（★ 2026-10-24 r373，站点级显式开关）
    #    实测 lunaroute.com 的 `/v1/messages` 是严格校验器：缺 max_tokens → 400
    #    `{"error":{"code":"INVALID_REQUEST","message":"missing field `max_tokens`"}}`
    #    （fail-closed 树脂探针：无 max_tokens 2/2×400、带 max_tokens=1024 2/2×200）。
    #    这是**客户端载荷问题**（Anthropic 规范里 max_tokens 必填），但持续 400 会把
    #    (站点,协议,模型) 聚合健康打到 0% → 该模型 messages 自锁 → 客户端 503 no_route 循环。
    #    → 只对显式声明 `ensure_max_tokens` 的站点补，**不给全局加强制截断上限**
    #      （默认/空 caps 时行为与改动前逐字节一致）。
    # 5b) 请求体消息数上限（★ 2026-11-03 r-boom，站点级显式开关）
    #   实测 llmrpc.com 对 >10 条 messages 直接回 400 `{"error":"Maximum 10 messages per request"}`
    #   → 客户端带长上下文的请求全 400（24h 445 次、成功率 25.6%），而号本身是好的。
    #   只对显式声明 `max_messages` 的站点生效：保留首个 system，再取最后 N-1 条对话。
    #   （默认 caps 时空值 → 直接跳过，行为与改动前逐字节一致）
    mm = cap.get("max_messages")
    if mm:
        try:
            _limit = int(mm)
        except (TypeError, ValueError):
            _limit = 0
        _msgs = b.get("messages")
        if _limit > 0 and isinstance(_msgs, list) and len(_msgs) > _limit:
            _head = [x for x in _msgs[:1] if isinstance(x, dict) and x.get("role") == "system"]
            _keep = _limit - len(_head)
            if _keep > 0:
                b["messages"] = _head + _msgs[len(_head):][-_keep:]
                h["X-Tap-Truncated-Messages"] = str(len(_msgs))
    # 6b) max_tokens 上限钳制（★ 2026-11-25 r1142，站点级显式开关）
    #    实测 devseek.space 的 chat 对 max_tokens > 65536 直接 400
    #    `{"error":{"message":"max_tokens must be at most 65536 for this model.",
    #               "code":"invalid_max_tokens","param":"max_tokens"}}`
    #    （单 UA `Go-http-client/1.1`，01:22–01:52Z 30 分钟 387 次；该站是
    #      `deepseek-v4.1-flash-free` 的唯一供给方 → 客户端真实失败，不是探测假阴性）
    #    → 只对显式声明 `max_tokens_cap` 的站点钳制；未声明的站点逐字节不变。
    cap_mt = cap.get("max_tokens_cap")
    if cap_mt:
        try:
            _mtcap = int(cap_mt)
        except (TypeError, ValueError):
            _mtcap = 0
        if _mtcap > 0:
            # 6b-2) 可选 `context_budget`：站点把「输入 + 输出」算作一个总预算
            #   实测 devseek.space 钳到 65536 后仍有 400
            #   `Input plus output budget exceeds this account's 200000-token context limit`，
            #   说明大上下文请求需要按剩余预算收窄输出（估算：JSON 字符数 / 3，留 256 token 余量）。
            try:
                _cb = int(cap.get("context_budget") or 0)
            except (TypeError, ValueError):
                _cb = 0
            if _cb > 0:
                _payload = b.get("messages") or b.get("input") or ""
                _est = int(len(json.dumps(_payload, ensure_ascii=False)) / 3)
                _mtcap = max(512, min(_mtcap, _cb - _est - 256))
            for _k in ("max_tokens", "max_completion_tokens"):
                _cur = b.get(_k)
                if isinstance(_cur, int) and _cur > _mtcap:
                    b[_k] = _mtcap
                    h["X-Tap-Max-Tokens-Clamped"] = "%s:%s->%s" % (_k, _cur, _mtcap)

    mt = cap.get("ensure_max_tokens")
    if mt and protocol == "messages" and not b.get("max_tokens"):
        try:
            b["max_tokens"] = int(mt)
        except (TypeError, ValueError):
            log.warning("caps.ensure_max_tokens 非法：%r（已忽略）", mt)

    # 7) 丢弃模型不支持的 `thinking` 内容块（★ 2026-10-25 r396，站点级显式开关 + 模型匹配）
    #    实测 lunaroute.com 的 chat 端点会把客户端（Go agent，Anthropic 形状历史）assistant
    #    消息里的 `{"type":"thinking"}` 块原样转给上游 → `deepseek-4.1-flash-background` 不支持推理块
    #    → 400 `capability_rejected: thinking thinking is not supported`（78 分钟内 3 次）。
    #    fail-closed 树脂探针（同站/同号/同模型，仅改这一处）：带 thinking 块 → 400；去掉该块 → 200。
    #    → 只对显式声明 `drop_thinking_blocks_for`（模型名子串列表）的站点做**等价降级**：
    #      删掉 assistant 历史里的 reasoning 块（模型自己产生的思考，不含用户内容）；
    #      没有 thinking 块的请求、以及未声明该 caps 的站点**逐字节不变**。
    dtt = cap.get("drop_thinking_blocks_for")
    if dtt:
        mdl = str(b.get("model") or "")
        wants = [str(x).lower() for x in (dtt if isinstance(dtt, list) else [dtt]) if str(x)]
        if mdl and any(w in mdl.lower() for w in wants):
            msgs = b.get("messages")
            if isinstance(msgs, list):
                out_msgs: list = []
                changed = False
                stripped = 0
                for m in msgs:
                    c = m.get("content") if isinstance(m, dict) else None
                    if isinstance(c, list) and any(
                            isinstance(x, dict) and x.get("type") in _THINK_BLOCK_TYPES for x in c):
                        kept = [x for x in c
                                if not (isinstance(x, dict) and x.get("type") in _THINK_BLOCK_TYPES)]
                        m2 = dict(m)
                        m2["content"] = kept if kept else ""
                        out_msgs.append(m2)
                        changed = True
                        stripped += 1
                    else:
                        out_msgs.append(m)
                if changed:
                    b = dict(b)
                    b["messages"] = out_msgs
                    log.info("caps.drop_thinking_blocks_for 命中 %s：从 %d 条历史消息里剔除 reasoning 块",
                             mdl, stripped)

    return h, b, forced


# ------------------------------------------------------- Anthropic 工具形状规范化
def _fix_tool_choice(tc):
    """把非 Anthropic 形状的 `tool_choice` 规范化 → (新值, 是否改动)。新值 None 表示删掉该字段。

    ★ 2026-10-20（r294）fail-closed 树脂实测（kilo.ai `POST /v1/messages`，
      `minimax/minimax-m3.1-flash:free`，tools 已是 Anthropic 形状）：
        · `tool_choice` 缺失            → **200**
        · `tool_choice: {"type":"auto"}` → **200**
        · `tool_choice: "auto"`（字符串）→ **400** `invalid_type / path ["tool_choice"] / expected object`
        · `tool_choice: {"type":"function","function":{...}}`（OpenAI 形状）→ **400**
      ⇒ 与 r293 的 tools 形状同族：**客户端把 OpenAI 形状塞进 Anthropic 请求体**。
      Anthropic 只认 `{"type": auto|any|tool|none, name?}`；字符串形态一律是 OpenAI 记忆。
    """
    if isinstance(tc, str):
        t = {"auto": "auto", "any": "any", "required": "any", "none": "none"}.get(tc.strip().lower())
        return ({"type": t} if t else None), True
    if isinstance(tc, dict):
        ty = tc.get("type")
        if ty == "function":                       # OpenAI 指定函数 → Anthropic tool
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            name = fn.get("name") or tc.get("name")
            return ({"type": "tool", "name": str(name)} if name else {"type": "auto"}), True
        if ty == "tool" and not tc.get("name"):    # type=tool 但名字套在 function 里
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            name = fn.get("name")
            return ({"type": "tool", "name": str(name)} if name else {"type": "auto"}), True
        if ty in ("auto", "any", "tool", "none"):
            return tc, False
        return None, True                          # 未知类型 → 删掉（缺失=200）
    return None, True


def normalize_anthropic_tools(protocol: str, body: dict) -> dict:
    """Anthropic 协议：把 OpenAI 形状的 `tools` / `tool_choice` 改写成 Anthropic 形状。

    ★ 2026-10-20（r293）实测（kilo.ai `POST /v1/messages`，minimax/minimax-m3.1-flash:free）：
      · tools 无 `type`        → **200**
      · `type:"custom"`         → **200**
      · `type:"function"`       → **400** `Invalid Anthropic Messages API request`
                                  （`metadata.raw` 每个 tool 一条 `Unknown server-tool shorthand`）
    ★ 2026-10-20（r294）同站同模型再实测：`tool_choice` 字符串 / OpenAI 形状 → 同样 400
      （`invalid_type path ["tool_choice"]`）；`{"type":"auto"}` 与缺失均 200。见 `_fix_tool_choice`。

    只做**等价规范化**：工具不丢、语义不变（`function.parameters` → `input_schema`；
    字符串 `"auto"/"required"` → `{"type":"auto"/"any"}`）。非 messages 协议一律原样返回。
    """
    if protocol != "messages" or not isinstance(body, dict):
        return body

    b = body
    changed = False

    tools = body.get("tools")
    if isinstance(tools, list) and tools:
        def _fix(t):
            if not isinstance(t, dict) or t.get("type") != "function":
                return t
            fn = t.get("function")
            if isinstance(fn, dict):                       # 纯 OpenAI 形状 → 逐字段搬过去
                schema = fn.get("parameters")
                if not isinstance(schema, dict):
                    schema = t.get("input_schema")
                out = {"name": str(fn.get("name") or t.get("name") or "tool"),
                       "description": str(fn.get("description") or t.get("description") or "")}
                out["input_schema"] = schema if isinstance(schema, dict) else {"type": "object", "properties": {}}
                return out
            # 已是 Anthropic 形状，只多了 `type:"function"` 标记 → 去掉标记即可
            out = {k: v for k, v in t.items() if k != "type"}
            if not isinstance(out.get("input_schema"), dict):
                out["input_schema"] = {"type": "object", "properties": {}}
            if not out.get("description"):
                out["description"] = ""
            return out

        fixed = [_fix(t) for t in tools]
        if fixed != tools:
            b = dict(b)
            b["tools"] = fixed
            changed = True

    if "tool_choice" in b:
        ntc, tc_changed = _fix_tool_choice(b["tool_choice"])
        if tc_changed:
            if not changed:
                b = dict(b)
                changed = True
            if ntc is None:
                b.pop("tool_choice", None)
            else:
                b["tool_choice"] = ntc

    return b


def normalize_openai_tools(protocol: str, body: dict) -> dict:
    """OpenAI chat 协议：把**Anthropic 形状**的 `tools` / `tool_choice` 改写成 OpenAI 形状。

    ★ 2026-10-24（r394）实测（lunaroute.com `POST /v1/chat/completions`，deepseek-4.1-flash）：
      客户端把 Anthropic 形状工具塞进 OpenAI chat 体（`{"name","description","input_schema"}`，
      没有嵌套 `function`）→ 站点 pydantic 校验 400
      `body.tools.0.function Field required`（6h 内 26 次，全部落在同一站）。

    只做**等价规范化**（工具不丢）：顶层 `name/description` + `input_schema` → `function` 包一层；
    `tool_choice`：`{"type":"tool","name":X}` → `{"type":"function","function":{"name":X}}`；
    `{"type":"any"} -> "required"`、`{"type":"auto"/"none"}` -> 对应字符串。
    已经是 OpenAI 形状的请求**逐字节不变**；非 chat 协议一律原样返回。
    """
    if protocol != "chat" or not isinstance(body, dict):
        return body

    b = body
    changed = False

    tools = body.get("tools")
    if isinstance(tools, list) and tools:
        def _fix(t):
            if not isinstance(t, dict):
                return t
            if isinstance(t.get("function"), dict):
                return t                                    # 已是 OpenAI 形状 → 不动
            if t.get("type") in ("function", "custom") and not t.get("name"):
                return t
            name = t.get("name")
            if not name:
                return t                                    # 认不出 → 不动（不改未知形状）
            schema = t.get("input_schema")
            if not isinstance(schema, dict):
                schema = t.get("parameters")
            if not isinstance(schema, dict):
                schema = {"type": "object", "properties": {}}
            return {"type": "function",
                    "function": {"name": str(name),
                                 "description": str(t.get("description") or ""),
                                 "parameters": schema}}

        fixed = [_fix(t) for t in tools]
        if fixed != tools:
            b = dict(b)
            b["tools"] = fixed
            changed = True

    if "tool_choice" in b:
        tc = b["tool_choice"]
        ntc = None
        if isinstance(tc, dict):
            ty = tc.get("type")
            if ty == "tool" and tc.get("name"):
                ntc = {"type": "function", "function": {"name": str(tc["name"])}}
            elif ty == "any":
                ntc = "required"
            elif ty in ("auto", "none"):
                ntc = ty
            elif ty == "function":
                ntc = tc
        if ntc is not None and ntc != tc:
            if not changed:
                b = dict(b)
                changed = True
            b["tool_choice"] = ntc

    return b


def normalize_chat_thinking_blocks(protocol: str, body: dict) -> dict:
    """OpenAI chat 协议：把 Anthropic 形状的 `thinking` / `redacted_thinking` 内容块
    转成 `text`（有正文时）或丢弃（空 / 加密块）。

    ★ 2026-11-29（r1221）受控 A/B（同站点 / 同 key / 同模型）：
      客户端把 Anthropic 形状历史（`content` 数组含 `{"type":"thinking","thinking":…}`）
      发到 `/v1/chat/completions` → 站点 400
      `messages[1].content[0].type must be "text" or "image_url"`；
      同一请求把 thinking 块转成 text → 200。
      ⇒ 属**客户端载荷形状**问题（不该禁站点/账号），按既有 normalize_* 家族在网关侧等价规范化。

    只动这两种类型；其余形状（text / image_url / 未知类型）**逐字节不变**；非 chat 协议原样返回。
    """
    if protocol != "chat" or not isinstance(body, dict):
        return body
    msgs = body.get("messages")
    if not isinstance(msgs, list) or not msgs:
        return body
    changed = False
    out = []
    for m in msgs:
        if not isinstance(m, dict):
            out.append(m)
            continue
        c = m.get("content")
        if not isinstance(c, list):
            out.append(m)
            continue
        blocks = []
        touched = False
        for blk in c:
            if isinstance(blk, dict) and blk.get("type") in ("thinking", "redacted_thinking"):
                touched = True
                txt = blk.get("thinking")
                if not isinstance(txt, str) or not txt.strip():
                    txt = ""
                if txt:
                    blocks.append({"type": "text", "text": txt})
                continue
            blocks.append(blk)
        if not touched:
            out.append(m)
            continue
        if not blocks:
            blocks = [{"type": "text", "text": ""}]
        nm = dict(m)
        nm["content"] = blocks
        out.append(nm)
        changed = True
    if not changed:
        return body
    b = dict(body)
    b["messages"] = out
    return b


def _oa_content_to_blocks(content):
    """OpenAI content（str / parts list）→ Anthropic 可接受形态（字符串或 blocks）。"""
    if isinstance(content, str) or content is None:
        return content
    if not isinstance(content, list):
        return content
    out = []
    for part in content:
        if not isinstance(part, dict):
            out.append({"type": "text", "text": str(part)})
            continue
        ty = part.get("type")
        if ty in ("text", "input_text", "output_text"):
            out.append({"type": "text", "text": str(part.get("text") or "")})
        elif ty in ("image_url", "input_image"):
            url = part.get("image_url")
            if isinstance(url, dict):
                url = url.get("url")
            url = str(url or "")
            if url.startswith("data:"):
                # ★ 2026-10-24（r395）：OpenAI 的 data URL 形态（`data:image/png;base64,…`）在 Anthropic 里
                #   必须写成 base64 源，`{"type":"url"}` 携带 data: 前缀会被上游转换器拒（lunaroute 实测 400）。
                head, _, data = url.partition(",")
                media = (head[5:].split(";")[0] or "image/png").strip()
                out.append({"type": "image",
                            "source": {"type": "base64", "media_type": media, "data": data}})
            elif url:
                out.append({"type": "image",
                            "source": {"type": "url", "url": url}})
            else:
                out.append(part)
        else:
            out.append(part)
    return out


def normalize_anthropic_messages(protocol: str, body: dict) -> dict:
    """Anthropic 协议：把 **OpenAI 形状的 messages 历史** 改写成 Anthropic 形状（等价、不丢内容）。

    ★ 2026-10-21（r321）实测（kilo.ai `POST /v1/messages`，minimax/minimax-m3.1-flash:free）：
      客户端是 agent harness，把 OpenAI 历史直接塞进 Anthropic 请求体：
        · `{"role":"assistant","content":null,"tool_calls":[...]}` → 400
          `invalid_union path ["messages",3,"content"] expected string|array, received null`
        · `{"role":"tool","tool_call_id":"...","content":"..."}`      → 400
          `invalid_value path ["messages",4,"role"] expected user|assistant|system`
      同站同模型、**不带工具历史的同款请求 200** ⇒ 纯形状问题（不是站点坏、不是额度）。
      影响：这类 400 会持续污染 `(站点,协议,模型)` 聚合健康 → 路由被过滤/自锁
      （实测该三元组 24h 内 51 样本 9.8%，整条 messages 路由被剔掉、客户端 503）。

    只做**等价规范化**：
      · `role:"tool"/"function"` → `{role:"user", content:[{type:"tool_result", tool_use_id, content}]}`
      · `role:"developer"` → `system`
      · `assistant` + `tool_calls` → content blocks `[text?, {type:"tool_use", id, name, input}]`
        （`arguments` 是 JSON 字符串 → 解析成 `input` 对象；解析不了则 `{"_raw": ...}`）
      · `content` 缺失/为 null → `""`（OpenAI 纯工具调用消息就是这个形态）
    ★ 2026-10-24（r395）：**content 列表**里的 OpenAI 图像块（`{"type":"image_url",…}`，含 `data:` URL）也一并
      转成 Anthropic `{"type":"image","source":{…}}` —— lunaroute 对该形态回 400
      `Unsupported feature: content block type 'image_url' cannot be represented in OpenAI format`。
    **合法 Anthropic 载荷（role ∈ user/assistant/system 且 content 是 str/list）逐字节不变**（no-op）。
    """
    if protocol != "messages" or not isinstance(body, dict):
        return body
    msgs = body.get("messages")
    if not isinstance(msgs, list) or not msgs:
        return body

    changed = False
    out = []
    for m in msgs:
        if not isinstance(m, dict):
            out.append(m)
            continue
        role = m.get("role")
        has_content = "content" in m and m.get("content") is not None
        nm = None

        if role in ("tool", "function"):
            tid = m.get("tool_call_id") or m.get("tool_use_id") or m.get("id") or ""
            inner = _oa_content_to_blocks(m.get("content"))
            if isinstance(inner, str) or inner is None:
                inner = [{"type": "text", "text": "" if inner is None else inner}]
            nm = {"role": "user",
                  "content": [{"type": "tool_result", "tool_use_id": str(tid), "content": inner}]}
        elif role == "developer":
            nm = {k: v for k, v in m.items()}
            nm["role"] = "system"
        elif role == "assistant" and m.get("tool_calls"):
            blocks = []
            c = m.get("content")
            if isinstance(c, str) and c.strip():
                blocks.append({"type": "text", "text": c})
            elif isinstance(c, list):
                conv = _oa_content_to_blocks(c)
                if isinstance(conv, list):
                    blocks.extend(conv)
                elif conv:
                    blocks.append({"type": "text", "text": str(conv)})
            for tc in m.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                args = fn.get("arguments", tc.get("arguments"))
                if isinstance(args, str):
                    s = args.strip()
                    if not s:
                        args = {}
                    else:
                        try:
                            args = json.loads(s)
                        except Exception:  # noqa: BLE001
                            args = {"_raw": s}
                if not isinstance(args, dict):
                    args = {}
                blocks.append({"type": "tool_use",
                               "id": str(tc.get("id") or ""),
                               "name": str(fn.get("name") or tc.get("name") or "tool"),
                               "input": args})
            nm = {k: v for k, v in m.items() if k not in ("content", "tool_calls")}
            nm["content"] = blocks if blocks else ""
        elif not has_content:
            # 既不是工具结果，也没有 content（OpenAI 里 assistant 纯工具调用会这样）
            nm = {k: v for k, v in m.items()}
            nm["content"] = ""

        # ★ 2026-10-24（r395）：普通 user/assistant 消息的 **content 列表**也要规范化 ——
        #   客户端（实测 Go 客户端 Content-Length 43596）把 OpenAI 的 `{"type":"image_url","image_url":{"url":"data:image/png;base64,…"}}`
        #   塞进 Anthropic 体，lunaroute 转换器直接 400
        #   `Unsupported feature: content block type 'image_url' cannot be represented in OpenAI format`
        #   （2h 14 次，占该站 messages 流量约 10%）。合法 Anthropic blocks 经此函数逐字节不变（no-op）。
        if nm is None and isinstance(m.get("content"), list):
            conv = _oa_content_to_blocks(m["content"])
            if conv != m["content"]:
                nm = dict(m)
                nm["content"] = conv

        if nm is not None and nm != m:
            out.append(nm)
            changed = True
        else:
            out.append(m)

    if not changed:
        return body
    b = dict(body)
    b["messages"] = out
    return b


# ---------------------------------------------- OpenAI-only 顶层字段（Anthropic 体）
# ★ 2026-12-09（r1392）：客户端把 OpenAI-only 顶层字段塞进 Anthropic `messages` 体，
#   实测 app.vllm-sr.ai 回 400 `Unrecognized request argument supplied: response_format`
#   （1h 内 d3-lite 25 / auto 17 / d3-flash 13 / d3-mini 5 / d3-nano 3 次）。
#   这些字段在 Anthropic Messages API 里没有对应物 ⇒ 上游必然整条拒；剥离后同一请求 200。
#   不剥则持续污染 (站点,协议,模型) 聚合健康 → 跌破 10% 门槛 → 整条 messages 路由自锁（r1391/r1392）。
#   只对 messages 协议生效；只删 Anthropic 不存在的字段；合法载荷逐字节不变。
_ANTHROPIC_ABSENT_TOPLEVEL = (
    "response_format", "parallel_tool_calls", "logprobs", "top_logprobs",
    "presence_penalty", "frequency_penalty", "seed", "logit_bias",
    "stream_options", "max_completion_tokens",
    # ★ 2026-12-09（r1392）第二/第三批：同一客户端把 OpenAI 推理相关字段也塞进来
    #   实测 400 `Unrecognized request argument supplied: reasoning_effort`（11/h）/ `store`
    "reasoning_effort", "store", "verbosity", "modalities", "audio",
    "prompt_cache_key", "safety_identifier", "extra_body",
)
# ★ 2026-12-09（r1392）：**Anthropic Messages API 的顶层字段白名单** ——
# 同一客户端会持续塞入 OpenAI 形状的新字段（response_format → reasoning_effort → store →
# prompt_cache_key → …），逐字段补 denylist 是打地鼠。这里改成白名单：
# 只保留 Anthropic Messages API 真实存在的字段，其余一律丢弃（丢弃只会把 400 变 200）。
_ANTHROPIC_MESSAGES_TOPLEVEL = frozenset({
    "model", "messages", "max_tokens", "metadata", "stop_sequences", "stream",
    "system", "temperature", "thinking", "tool_choice", "tools", "top_k", "top_p",
    "service_tier", "container", "mcp_servers",
})
# 同上，但出现在**单条 message** 里：`messages[].reasoning` / `messages[].reasoning_content`
# （实测各 20/h、6/h 的 400）。Anthropic 的 message 只认 role/content（assistant 还可后接 blocks）。
_ANTHROPIC_ABSENT_MESSAGE_KEYS = (
    "reasoning", "reasoning_content", "reasoning_effort", "refusal", "audio", "function_call",
)


def strip_openai_only_fields(protocol: str, body: dict) -> dict:
    """Anthropic `messages` 与 OpenAI `responses` 协议：剥掉 OpenAI-only 顶层字段。

    两者上游都会对 `response_format` 回 400（实测 app.vllm-sr.ai：
    `{"code":"unknown_parameter","message":"Unrecognized request argument supplied: response_format"}`；
    去掉即 200）。`chat` 协议**不动**（它合法支持 response_format）。合法载荷 no-op。
    """
    if protocol not in ("messages", "responses") or not isinstance(body, dict):
        return body
    changed = False
    b = dict(body)
    _mct = b.get("max_completion_tokens")   # 先取，再剥（它本身也在 denylist 里）
    for k in _ANTHROPIC_ABSENT_TOPLEVEL:
        if k in b:
            b.pop(k, None)
            changed = True
    if protocol == "messages" and "max_tokens" not in b:
        # ★ 2026-12-09（r1392）：Anthropic Messages API 的 `max_tokens` 是必填；
        #   同一客户端经常漏填（实测 400 `Anthropic max_tokens is required` 11/2min），
        #   若带 OpenAI 的 `max_completion_tokens` 就映射过来，否则给一个保守默认值。
        mt = _mct
        b["max_tokens"] = int(mt) if isinstance(mt, (int, float)) and mt > 0 else 4096
        changed = True
    if protocol == "messages":
        # 白名单兜底：任何 Anthropic 不认识的顶层字段都丢掉（逐字段补 denylist 治不完）
        for k in [x for x in b.keys() if x not in _ANTHROPIC_MESSAGES_TOPLEVEL]:
            b.pop(k, None)
            changed = True
    msgs = b.get("messages")
    if isinstance(msgs, list) and msgs:
        out = []
        for m in msgs:
            if isinstance(m, dict):
                bad = [k for k in _ANTHROPIC_ABSENT_MESSAGE_KEYS if k in m]
                if bad:
                    m2 = dict(m)
                    for k in bad:
                        m2.pop(k, None)
                    m = m2
                    changed = True
            out.append(m)
        if changed:
            b["messages"] = out
    return b if changed else body


# ------------------------------------------------------------------ 流式 → 非流式
def collapse_stream(protocol: str, raw: str, model: str = "") -> str:
    """把上游 SSE 拼成**非流式**响应体（客户端要非流式、站点强制流式时用）。

    只对 chat 做完整拼装；其它协议按原样返回（调用方应避免走到这里）。
    """
    if protocol != "chat":
        return raw
    cid, created, mdl, finish = "", 0, model, ""
    content: list[str] = []
    reasoning: list[str] = []
    tools: dict[int, dict] = {}
    usage = None
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload or payload == "[DONE]":
            continue
        try:
            ev = json.loads(payload)
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(ev, dict):
            continue
        cid = ev.get("id") or cid
        created = ev.get("created") or created
        mdl = ev.get("model") or mdl
        if isinstance(ev.get("usage"), dict):
            usage = ev["usage"]
        for ch in ev.get("choices") or []:
            if not isinstance(ch, dict):
                continue
            d = ch.get("delta") or {}
            if isinstance(d.get("content"), str) and d["content"]:
                content.append(d["content"])
            if isinstance(d.get("reasoning_content"), str) and d["reasoning_content"]:
                reasoning.append(d["reasoning_content"])
            for tc in d.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                idx = int(tc.get("index") or 0)
                slot = tools.setdefault(idx, {"id": "", "type": "function",
                                              "function": {"name": "", "arguments": ""}})
                if tc.get("id"):
                    slot["id"] = tc["id"]
                if tc.get("type"):
                    slot["type"] = tc["type"]
                fn = tc.get("function") or {}
                if fn.get("name"):
                    slot["function"]["name"] = fn["name"]
                if fn.get("arguments"):
                    slot["function"]["arguments"] += fn["arguments"]
            if ch.get("finish_reason"):
                finish = ch["finish_reason"]
    msg: dict = {"role": "assistant", "content": "".join(content) or None}
    if reasoning:
        msg["reasoning_content"] = "".join(reasoning)
    if tools:
        msg["tool_calls"] = [tools[k] for k in sorted(tools)]
    if not cid:
        cid = "chatcmpl-" + hashlib.sha256((raw or str(time.time())).encode()).hexdigest()[:24]
    out = {"id": cid, "object": "chat.completion", "created": created or int(time.time()),
           "model": mdl, "choices": [{"index": 0, "message": msg,
                                      "finish_reason": finish or ("tool_calls" if tools else "stop")}]}
    if usage:
        out["usage"] = usage
    return json.dumps(out, ensure_ascii=False)
