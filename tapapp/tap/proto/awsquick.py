"""tap/proto/awsquick.py — AWS Quick（web 网关）协议适配器（WebSocket transport）。

为什么是「适配器自己做传输」：Quick 的对话通道是 WebSocket + AWS eventstream + CBOR，
不是 HTTP，`ctx.post()` 覆盖不到。适配器**只允许**用 `ctx.proxy`（该账号的 resin 出口）
建连，出口纪律与其它站完全一致；不引入本地 shim、不开直连白名单。

凭据形态（写进 `credentials.key_hex`，序列化为 JSON 字符串）：
    {"account_id": "207781641692", "mbtc": "<from ws url>",
     "cookies": [ ...CDP Network.getAllCookies 的 cookie 对象... ]}
    或 {"account_id": ..., "mbtc": ..., "cookie_header": "a=b; c=d"}
cookie 会过期：用 `scripts/wshs.py`（aws-quick-relay-ops skill）重导后更新 key。

返回形状：`prepare()` 已完成整轮对话，返回
    Prepared(url="", headers={}, payload=Direct(200, <neutral SSE>),
             meta={"model": ..., "account_id": ...})
中性 SSE 行长这样（协议无关，由 translate_response / sse_translator 转成客户端形状）：
    data: {"t": "<delta>"}
    data: {"u": {"input_tokens": 4, "output_tokens": 8, ...}}
    data: [DONE]
"""
from __future__ import annotations

import asyncio
import binascii
import json
import logging
import time
import uuid
from typing import Any, Dict, Optional

from .base import Ctx, Direct, Prepared, ProtocolAdapter

log = logging.getLogger("tap.proto.awsquick")

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
WS_TPL = ("wss://quick.aws.com/sn/account/{aid}/wsproxy/service/"
          "SpaceNeedleConversationService/operation/ChatBidirectionalStream"
          "?wsproxy-protocol=rpc-v2-cbor&awsAccountId={aid}&surfaceType=WEB_EXPERIENCE"
          "&agentServiceType=UNIFIED_QUICK&outpostId={outpost}&workingSessionId={wsid}&mbtc={mbtc}")
TURN_TIMEOUT = 300.0

# ★ 2026-11-22 实测边界（ASCII 与中文各测一遍）：单轮 prompt 负载 ≤ 64 KiB 时正常，
#   > 64 KiB 上游直接 `1001 Tenant service streaming closed`（wsproxy 的帧上限），
#   重试也没用。超过就在本地判 413，别把「客户端送太长」记成上游坏。
MAX_PROMPT_BYTES = 56000

# ★ 2026-11-22：Quick 一个账号只允许**一条活跃 WS 会话** —— 并发第二路会被
#   `1011 Tenant service stream error` 打断（实测：客户端与别的请求撞上就炸）。
#   按 account_id 串行化：同账号排队，跨账号不影响。
LOCK_WAIT = 180.0
_ACCT_LOCKS: dict = {}

# 工具桥 / prompt 渲染（吸收 aws-quickwork-2api 的做法，见 awsquick_tools.py）
from .awsquick_tools import (  # noqa: E402
    UPSTREAM_PROMPT_OVERRIDE, anthropic_tool_blocks, collect_tools,
    extract_tool_calls, format_prompt, sse_tool_delta, split_system, tool_bridge_prompt,
)


# ------------------------------------------------------------------ 最小 CBOR
def _cbor_head(major: int, n: int) -> bytes:
    """CBOR 头（major<<5 | 长度），覆盖 24 / 256 / 65536 / 2**32 / 2**64 各档。

    ★ 2026-11-22 修：原实现只到 2 字节长度（0x59 / 0x79），**payload 一旦超过 64KB
      （长对话 / 大 system prompt）就抛 `OverflowError: int too big to convert`**，
      表现为「短请求 200、长请求全 502」。CBOR 允许 4/8 字节长度，直接补全。
    """
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    if n < 2 ** 32:
        return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + n.to_bytes(8, "big")


def _cbor_dumps(obj) -> bytes:
    if isinstance(obj, dict):
        out = _cbor_head(5, len(obj))
        for k, v in obj.items():
            out += _cbor_dumps(k) + _cbor_dumps(v)
        return out
    if isinstance(obj, (bytes, bytearray)):
        return _cbor_head(2, len(obj)) + bytes(obj)
    if isinstance(obj, str):
        b = obj.encode()
        return _cbor_head(3, len(b)) + b
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_head(0, obj)
        return _cbor_head(1, -1 - obj)
    if isinstance(obj, (list, tuple)):
        return _cbor_head(4, len(obj)) + b"".join(_cbor_dumps(x) for x in obj)
    if obj is None:
        return b"\xf6"
    raise TypeError("cbor: unsupported %r" % (type(obj),))


def _cbor_loads(data: bytes, i: int = 0):
    b = data[i]
    major, info = b >> 5, b & 0x1F
    i += 1
    if info == 31:                                  # 不定长（0xBF map / 0x9F array / 分片串）
        if major == 5:
            out: Dict[Any, Any] = {}
            while True:
                if data[i] == 0xFF:
                    return out, i + 1
                k, i = _cbor_loads(data, i)
                v, i = _cbor_loads(data, i)
                out[k] = v
        if major == 4:
            arr = []
            while True:
                if data[i] == 0xFF:
                    return arr, i + 1
                v, i = _cbor_loads(data, i)
                arr.append(v)
        if major in (2, 3):
            buf = b""
            while True:
                if data[i] == 0xFF:
                    i += 1
                    break
                chunk, i = _cbor_loads(data, i)
                buf += chunk if isinstance(chunk, (bytes, bytearray)) else str(chunk).encode()
            return (buf if major == 2 else buf.decode("utf-8", "replace")), i
        raise ValueError("cbor: bad indefinite")
    if info < 24:
        val = info
    elif info == 24:
        val = data[i]; i += 1
    elif info == 25:
        val = int.from_bytes(data[i:i + 2], "big"); i += 2
    elif info == 26:
        val = int.from_bytes(data[i:i + 4], "big"); i += 4
    elif info == 27:
        val = int.from_bytes(data[i:i + 8], "big"); i += 8
    else:
        raise ValueError("cbor: reserved info")
    if major == 0:
        return val, i
    if major == 1:
        return -1 - val, i
    if major == 2:
        return data[i:i + val], i + val
    if major == 3:
        return data[i:i + val].decode("utf-8", "replace"), i + val
    if major == 4:
        arr = []
        for _ in range(val):
            v, i = _cbor_loads(data, i)
            arr.append(v)
        return arr, i
    if major == 5:
        out = {}
        for _ in range(val):
            k, i = _cbor_loads(data, i)
            v, i = _cbor_loads(data, i)
            out[k] = v
        return out, i
    if major == 7:
        return {20: False, 21: True, 22: None}.get(val), i
    raise ValueError("cbor: major %d" % major)


# ------------------------------------------------------------------ eventstream
def _encode_event(headers: Dict[str, str], payload: bytes) -> bytes:
    hdr = b""
    for k, v in headers.items():
        kb, vb = k.encode(), v.encode()
        hdr += bytes([len(kb)]) + kb + bytes([7]) + len(vb).to_bytes(2, "big") + vb
    total = 12 + len(hdr) + len(payload) + 4
    prelude = total.to_bytes(4, "big") + len(hdr).to_bytes(4, "big")
    prelude += (binascii.crc32(prelude) & 0xFFFFFFFF).to_bytes(4, "big")
    msg = prelude + hdr + payload
    return msg + (binascii.crc32(msg) & 0xFFFFFFFF).to_bytes(4, "big")


def _encode_input(inner: dict) -> bytes:
    return _encode_event({":event-type": "rawInputEvent",
                          ":content-type": "application/cbor",
                          ":message-type": "event"},
                         _cbor_dumps({"payload": json.dumps(inner).encode()}))


def _parse_events(blob: bytes):
    out, off, n = [], 0, len(blob)
    while off + 16 <= n:
        total = int.from_bytes(blob[off:off + 4], "big")
        hlen = int.from_bytes(blob[off + 4:off + 8], "big")
        if total < 16 or off + total > n:
            break
        headers, hp, hend = {}, off + 12, off + 12 + hlen
        while hp < hend:
            nl = blob[hp]; hp += 1
            name = blob[hp:hp + nl].decode("utf-8", "replace"); hp += nl
            vt = blob[hp]; hp += 1
            if vt == 7:
                vl = int.from_bytes(blob[hp:hp + 2], "big"); hp += 2
                headers[name] = blob[hp:hp + vl].decode("utf-8", "replace"); hp += vl
            else:
                headers[name] = None
        payload = blob[hend:off + total - 4]
        off += total
        obj = None
        if headers.get(":content-type") == "application/cbor":
            try:
                obj, _ = _cbor_loads(payload)
            except Exception:  # noqa: BLE001
                obj = None
        if obj is None:
            try:
                obj = json.loads(payload)
            except Exception:  # noqa: BLE001
                continue
        if isinstance(obj, dict):
            inner = obj.get("payload")
            if isinstance(inner, (bytes, bytearray)):
                try:
                    obj = json.loads(inner)
                except Exception:  # noqa: BLE001
                    pass
        if isinstance(obj, dict):
            out.append(obj)
    return out


# ------------------------------------------------------------------ 工具
def _lock_for(aid: str):
    """按账号取串行锁（同账号单条 WS 的硬约束）。"""
    lk = _ACCT_LOCKS.get(aid)
    if lk is None:
        lk = asyncio.Lock()
        _ACCT_LOCKS[aid] = lk
    return lk


def _text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for p in content:
            if isinstance(p, dict):
                parts.append(str(p.get("text") or ""))
            elif isinstance(p, str):
                parts.append(p)
        return "\n".join(x for x in parts if x)
    return ""


def _flatten(body: dict) -> str:
    system = body.get("system") or ""
    if isinstance(system, list):
        system = "".join(str(p.get("text") or "") for p in system if isinstance(p, dict))
    chunks = []
    if system:
        chunks.append("[System]\n" + system)
    for m in body.get("messages") or []:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role") or "user")
        txt = _text_of(m.get("content"))
        if not txt:
            continue
        label = {"user": "User", "assistant": "Assistant", "system": "System"}.get(role, role)
        chunks.append(f"{label}: {txt}")
    return "\n\n".join(chunks)


def _parse_cred(key: str) -> dict:
    try:
        d = json.loads(key)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError("bad_credential(expect json {account_id,mbtc,cookies})") from exc
    if not isinstance(d, dict) or not d.get("account_id") or not d.get("mbtc"):
        raise RuntimeError("bad_credential(missing account_id/mbtc)")
    return d


def _cookie_header(cred: dict) -> str:
    if cred.get("cookie_header"):
        return str(cred["cookie_header"])
    jar = {}
    for c in cred.get("cookies") or []:
        if not isinstance(c, dict):
            continue
        dom = str(c.get("domain") or "").lstrip(".")
        if ("quick.aws.com" == dom or "quick.aws.com".endswith("." + dom)
                or dom.endswith("aws.com") or dom.endswith("aws.amazon.com")):
            jar[c["name"]] = c["value"]
    return "; ".join(f"{k}={v}" for k, v in jar.items())


# ------------------------------------------------------------------ 适配器
class AwsQuickAdapter(ProtocolAdapter):
    name = "awsquick"
    protocols = ("chat", "messages")

    async def _prepare_inner(self, ctx: Ctx) -> Prepared:
        import websockets

        cred = _parse_cred(ctx.key)
        aid = str(cred["account_id"])
        outpost = str(cred.get("outpost_id") or "web0")
        url = WS_TPL.format(aid=aid, outpost=outpost,
                            wsid=str(uuid.uuid4()), mbtc=str(cred["mbtc"]))
        headers = {"Cookie": _cookie_header(cred),
                   "Origin": "https://quick.aws.com",
                   "User-Agent": ctx.ua or UA,
                   "Accept-Language": "en-US,en;q=0.9"}
        _body = ctx.body or {}
        _sys, _msgs = split_system(_body)
        _tools = collect_tools(_body)
        prompt = format_prompt(_msgs)
        _bridge = tool_bridge_prompt(_tools, _body)
        _sys_prompt = "\n\n".join(x for x in (_sys, _bridge, UPSTREAM_PROMPT_OVERRIDE) if x)
        model = str(_body.get("model") or "")
        _pb = len(prompt.encode())
        if _pb > MAX_PROMPT_BYTES:
            _msg = ("prompt too large for AWS Quick web gateway: %d bytes > %d "
                    "(upstream closes the WS stream above 64 KiB); shorten the history "
                    "or use a site without this limit" % (_pb, MAX_PROMPT_BYTES))
            log.warning("awsquick prompt too large: %d bytes (limit %d)", _pb, MAX_PROMPT_BYTES)
            return Prepared(url="", headers={},
                            payload=Direct(413, json.dumps(
                                {"error": {"type": "invalid_request_error", "message": _msg}},
                                ensure_ascii=False)),
                            meta={"prompt_bytes": _pb, "limit": MAX_PROMPT_BYTES})

        lines = []
        status = 200
        try:
            async with websockets.connect(url, additional_headers=headers, proxy=ctx.proxy,
                                          max_size=32 * 1024 * 1024, open_timeout=30) as ws:
                await ws.send(_encode_input({"type": "session_connect", "payload": {
                    "session_id": "home", "focus_only": True, "appVersion": "qbiz-web-bridge",
                    "acp_first_text": 1, "user_notification": 1, "subtask_progress": 1,
                    "external_agent_sign_in": 1, "recents_promotion": 1,
                    "self_registering_connectors": 1}}))
                # ★ 必须等 session_established / connected，否则租户侧 1011 关流
                deadline0 = time.time() + 25
                established = False
                while time.time() < deadline0 and not established:
                    raw = await asyncio.wait_for(ws.recv(), timeout=25)
                    for ev in _parse_events(raw if isinstance(raw, bytes) else raw.encode()):
                        if ev.get("type") in ("session_established", "connected", "federate_auth_status"):
                            established = True
                await ws.send(_encode_input({"type": "user_message", "payload": {
                    "traceId": str(uuid.uuid4()), "text": prompt, "send_origin": "composer",
                    "had_physical_input": True, "appVersion": "qbiz-web-bridge",
                    "acp_first_text": 1, "user_notification": 1, "subtask_progress": 1,
                    "external_agent_sign_in": 1, "recents_promotion": 1,
                    "self_registering_connectors": 1,
                    "message_id": "msg-" + uuid.uuid4().hex[:8],
                    "thread_id": str(uuid.uuid4()), "agent_mode": "smart",
                    "thinking_effort": "off", "user_timezone": "UTC", "user_locale": "en-US",
                    "custom_prompt": None,
                    "system_prompt": (_sys_prompt or None),
                    "chat_agent_id": f"arn:aws:quicksight:us-east-1:{aid}:agent/SYSTEM",
                    "auto_routing": False, "web_search_enabled": False,
                    "direct_chat": False, "voice_mode": False,
                    "voice_id": "matthew", "tts_speed": 1.1}}))
                deadline = time.time() + TURN_TIMEOUT
                while time.time() < deadline:
                    raw = await asyncio.wait_for(ws.recv(), timeout=120)
                    for ev in _parse_events(raw if isinstance(raw, bytes) else raw.encode()):
                        t = ev.get("type")
                        p = ev.get("payload") or {}
                        if t == "text_delta":
                            d = p.get("delta") or ""
                            if d:
                                lines.append("data: " + json.dumps({"t": d}, ensure_ascii=False))
                        elif t == "text_complete" and not lines:
                            body_txt = p.get("text") or ""
                            if body_txt:
                                lines.append("data: " + json.dumps({"t": body_txt}, ensure_ascii=False))
                        elif t == "turn_usage":
                            lines.append("data: " + json.dumps({"u": {
                                "input_tokens": p.get("input_tokens") or 0,
                                "output_tokens": p.get("output_tokens") or 0,
                                "cache_read_tokens": p.get("cache_read_tokens") or 0,
                                "cache_write_tokens": p.get("cache_write_tokens") or 0,
                                "resolved_model_id": p.get("resolved_model_id") or "",
                                "cost_usd": p.get("cost_usd") or 0.0}}, ensure_ascii=False))
                        elif t == "error":
                            # ★ 2026-11-22：上游 error 事件的 payload 常常是空 dict，
                            #   把整条事件原样打出来，否则永远只看到 "upstream error: {}"
                            try:
                                log.warning("awsquick upstream error raw: %s",
                                            json.dumps(ev, ensure_ascii=False)[:900])
                            except Exception:  # noqa: BLE001
                                pass
                            _code = str(ev.get("code") or p.get("code") or "")
                            msg = str(p.get("message") or ev.get("message") or p or _code
                                      or ev.get("type") or "upstream_error")[:300]
                            log.warning("awsquick upstream error: %s (%s)", msg, _code or "-")
                            if _code == "FrameTooLarge" or "over the 64 KB" in msg:
                                # 上游按「整帧」算大小（含元数据/CBOR 头）→ 判客户端请求过长，
                                # 回 413 让 gateway 记 client_error，别污染站点健康度。
                                msg = ("prompt exceeds the upstream 64 KiB frame limit; "
                                       "shorten the history (server-measured): " + msg)
                                status = 413
                                lines = ["data: " + json.dumps({"e": msg}, ensure_ascii=False)]
                                raise _TurnDone()
                            status = 502
                            lines = ["data: " + json.dumps({"e": msg}, ensure_ascii=False)]
                            raise _TurnDone()
                        elif t in ("message_complete", "turn_complete"):
                            raise _TurnDone()
        except _TurnDone:
            pass
        except asyncio.TimeoutError:
            status, lines = 504, ["data: " + json.dumps({"e": "upstream_timeout"})]
        except Exception as exc:  # noqa: BLE001
            _n = type(exc).__name__
            log.warning("awsquick turn failed: %s: %s", _n, exc)
            # ★ 2026-11-22：**传输层**失败（出口挂了 / 握手被拒 / 连接被掐）必须往上抛，
            #   让 gateway 走既有的「换 session 换出口 + 重试 prepare」路径；
            #   在这里吞成 502 等于把一次可换出口恢复的请求判死（实测 resin 出口
            #   `InvalidProxyStatus: proxy rejected connection: HTTP 502` 就是这么丢的）。
            if _n in ("InvalidProxyStatus", "InvalidStatusCode", "ConnectionClosedError",
                      "ConnectionClosed", "ConnectionClosedOK", "ConnectionResetError",
                      "ConnectError", "ProxyError", "TimeoutError", "OSError"):
                raise
            status, lines = 502, ["data: " + json.dumps({"e": "%s: %s" % (_n, exc)})]

        # ---- 工具桥：把 <client_tool_call> 从正文里剥出来，转成 tc 事件
        if _tools and status == 200:
            _acc, _keep, _usage = [], [], None
            for _l in lines:
                _s = _l.strip()
                if not _s.startswith("data:"):
                    _keep.append(_l)
                    continue
                try:
                    _ev = json.loads(_s[5:].strip())
                except Exception:  # noqa: BLE001
                    _keep.append(_l)
                    continue
                if isinstance(_ev, dict) and "t" in _ev:
                    _acc.append(str(_ev["t"]))
                elif isinstance(_ev, dict) and "u" in _ev:
                    _usage = _ev["u"]
                else:
                    _keep.append(_l)
            _full = "".join(_acc)
            if _full:
                _clean, _calls = extract_tool_calls(_full, _tools)
                if _calls:
                    log.info("awsquick tool_calls: %d (%s)", len(_calls),
                             ",".join(c["function"]["name"] for c in _calls))
                    _new = []
                    if _clean.strip():
                        _new.append("data: " + json.dumps({"t": _clean}, ensure_ascii=False))
                    _new.append("data: " + json.dumps({"tc": _calls}, ensure_ascii=False))
                    if _usage:
                        _new.append("data: " + json.dumps({"u": _usage}, ensure_ascii=False))
                    _new.extend(_keep)
                    lines = _new

        lines.append("data: [DONE]")
        text = "\n\n".join(lines) + "\n\n"
        meta = {"model": model, "account_id": aid}
        return Prepared(url="", headers={}, payload=Direct(status, text), meta=meta)

    async def prepare(self, ctx: Ctx) -> Prepared:
        """按账号串行化入口（同账号只允许一条活跃 WS 会话）。"""
        aid = ""
        try:
            aid = str((_parse_cred(ctx.key) or {}).get("account_id") or "")
        except Exception:  # noqa: BLE001
            pass
        if not aid:
            return await self._prepare_inner(ctx)
        lk = _lock_for(aid)
        if lk.locked():
            log.info("awsquick 账号 %s 忙 → 排队（同账号单 WS 约束）", aid)
        try:
            await asyncio.wait_for(lk.acquire(), timeout=LOCK_WAIT)
        except asyncio.TimeoutError:
            log.warning("awsquick 账号 %s 排队超时 %ss", aid, LOCK_WAIT)
            return Prepared(url="", headers={}, payload=Direct(503, json.dumps(
                {"error": {"type": "overloaded", "message": "quick account busy, retry later"}},
                ensure_ascii=False)), meta={"account_id": aid, "busy": True})
        try:
            return await self._prepare_inner(ctx)
        finally:
            lk.release()

    # ---------------- 非流式：把中性 SSE 拼成客户端形状
    def translate_response(self, meta: dict, status: int, text: str):
        if status >= 400:
            return status, text
        acc, usage, err, tcs = [], None, "", []
        for line in (text or "").splitlines():
            s = line.strip()
            if not s.startswith("data:"):
                continue
            p = s[5:].strip()
            if not p or p == "[DONE]":
                continue
            try:
                ev = json.loads(p)
            except Exception:  # noqa: BLE001
                continue
            if "t" in ev:
                acc.append(ev["t"])
            elif "u" in ev:
                usage = ev["u"]
            elif "e" in ev:
                err = ev["e"]
            elif "tc" in ev:
                tcs = ev["tc"]
        body_txt = "".join(acc)
        model = str(meta.get("model") or "")
        protocol = str(meta.get("protocol") or "chat")
        if err and not body_txt:
            return 502, json.dumps({"error": {"message": err, "type": "upstream_error"}})
        _tool_calls = tcs or []
        if protocol == "messages":
            _blocks = ([{"type": "text", "text": body_txt}] if body_txt.strip() else []) \
                      + (anthropic_tool_blocks(_tool_calls) if _tool_calls else [])
            out = {"id": "msg_" + uuid.uuid4().hex[:24], "type": "message", "role": "assistant",
                   "model": model, "content": _blocks or [{"type": "text", "text": body_txt}],
                   "stop_reason": "tool_use" if _tool_calls else "end_turn", "stop_sequence": None,
                   "usage": {"input_tokens": int((usage or {}).get("input_tokens") or 0),
                             "output_tokens": int((usage or {}).get("output_tokens") or 0),
                             "cache_read_input_tokens": int((usage or {}).get("cache_read_tokens") or 0),
                             "cache_creation_input_tokens": int((usage or {}).get("cache_write_tokens") or 0)}}
        else:
            out = {"id": "chatcmpl-" + uuid.uuid4().hex[:24], "object": "chat.completion",
                   "created": int(time.time()), "model": model,
                   "choices": [{"index": 0,
                                "message": ({"role": "assistant", "content": body_txt or None,
                                             "tool_calls": _tool_calls} if _tool_calls else
                                            {"role": "assistant", "content": body_txt}),
                                "finish_reason": "tool_calls" if _tool_calls else "stop"}],
                   "usage": {"prompt_tokens": int((usage or {}).get("input_tokens") or 0),
                             "completion_tokens": int((usage or {}).get("output_tokens") or 0),
                             "total_tokens": int((usage or {}).get("input_tokens") or 0)
                             + int((usage or {}).get("output_tokens") or 0)}}
        return 200, json.dumps(out, ensure_ascii=False)

    # ---------------- 流式：中性行 → 客户端协议 SSE
    def sse_translator(self, meta: dict):
        return _AwsSseTranslator(str(meta.get("model") or ""),
                                 str(meta.get("protocol") or "chat"))


class _TurnDone(Exception):
    """内部信号：一轮结束。"""


class _AwsSseTranslator:
    """把 {"t":...}/{"u":...}/[DONE] 转成 OpenAI chunk 或 Anthropic 事件。"""

    def __init__(self, model: str, protocol: str):
        self.model = model
        self.protocol = protocol
        self.cid = "chatcmpl-" + uuid.uuid4().hex[:24]
        self.mid = "msg_" + uuid.uuid4().hex[:24]
        self.started = False

    def line(self, line: str) -> Optional[str]:
        s = (line or "").strip()
        if not s.startswith("data:"):
            return None
        p = s[5:].strip()
        if p == "[DONE]":
            if self.protocol == "messages":
                return ("event: message_stop\n"
                        'data: {"type":"message_stop"}\n\n')
            return "data: [DONE]\n\n"
        try:
            ev = json.loads(p)
        except Exception:  # noqa: BLE001
            return None
        if "e" in ev:
            blob = json.dumps({"error": {"message": ev["e"], "type": "upstream_error"}},
                              ensure_ascii=False)
            return f"data: {blob}\n\n"
        if "tc" in ev:
            if self.protocol == "messages":
                parts = []
                if not self.started:
                    self.started = True
                    parts.append("event: message_start\n" + "data: " + json.dumps(
                        {"type": "message_start", "message": {
                            "id": self.mid, "type": "message", "role": "assistant",
                            "model": self.model, "content": [],
                            "usage": {"input_tokens": 0, "output_tokens": 0}}}) + "\n\n")
                for _i, _blk in enumerate(anthropic_tool_blocks(ev["tc"])):
                    parts.append("event: content_block_start\n" + "data: " + json.dumps(
                        {"type": "content_block_start", "index": _i,
                         "content_block": {"type": "tool_use", "id": _blk["id"],
                                          "name": _blk["name"], "input": {}}}) + "\n\n")
                    parts.append("event: content_block_delta\n" + "data: " + json.dumps(
                        {"type": "content_block_delta", "index": _i,
                         "delta": {"type": "input_json_delta",
                                   "partial_json": json.dumps(_blk["input"], ensure_ascii=False)}}) + "\n\n")
                    parts.append("event: content_block_stop\n" + "data: " + json.dumps(
                        {"type": "content_block_stop", "index": _i}) + "\n\n")
                parts.append("event: message_delta\n" + "data: " + json.dumps(
                    {"type": "message_delta", "delta": {"stop_reason": "tool_use"},
                     "usage": {"output_tokens": 0}}) + "\n\n")
                return "".join(parts)
            return sse_tool_delta(ev["tc"], self.cid, self.model, int(time.time()))
        if self.protocol == "messages":
            out = []
            if not self.started:
                self.started = True
                out.append("event: message_start\n" + "data: " + json.dumps(
                    {"type": "message_start", "message": {
                        "id": self.mid, "type": "message", "role": "assistant",
                        "model": self.model, "content": [], "usage": {"input_tokens": 0,
                                                                      "output_tokens": 0}}}) + "\n\n")
                out.append("event: content_block_start\n" + "data: " + json.dumps(
                    {"type": "content_block_start", "index": 0,
                     "content_block": {"type": "text", "text": ""}}) + "\n\n")
            if "t" in ev:
                out.append("event: content_block_delta\n" + "data: " + json.dumps(
                    {"type": "content_block_delta", "index": 0,
                     "delta": {"type": "text_delta", "text": ev["t"]}},
                    ensure_ascii=False) + "\n\n")
            elif "u" in ev:
                out.append("event: message_delta\n" + "data: " + json.dumps(
                    {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                     "usage": {"output_tokens": int(ev["u"].get("output_tokens") or 0)}}) + "\n\n")
            return "".join(out) or None
        if "t" in ev:
            return "data: " + json.dumps(
                {"id": self.cid, "object": "chat.completion.chunk", "created": int(time.time()),
                 "model": self.model,
                 "choices": [{"index": 0, "delta": {"content": ev["t"]}, "finish_reason": None}]},
                ensure_ascii=False) + "\n\n"
        if "u" in ev:
            return "data: " + json.dumps(
                {"id": self.cid, "object": "chat.completion.chunk", "created": int(time.time()),
                 "model": self.model, "choices": [{"index": 0, "delta": {}, "finish_reason": None}],
                 "usage": {"prompt_tokens": int(ev["u"].get("input_tokens") or 0),
                           "completion_tokens": int(ev["u"].get("output_tokens") or 0),
                           "total_tokens": int(ev["u"].get("input_tokens") or 0)
                           + int(ev["u"].get("output_tokens") or 0)}}, ensure_ascii=False) + "\n\n"
        return None
