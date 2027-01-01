"""uhelp.ai 适配器：OpenAI chat ↔ www.uhelp.ai 自有协议（better-auth 会话 + SSE）。

上游链路（全部经 ctx.post → 该账号 resin 代理）：
  POST {base}/api/auth/sign-in/email  {email,password} -> {token}
  POST {base}/api/chat                {model,messages,chatId=null} -> text/event-stream
      事件形状：data: {"chatId":"..."} / data: {"choices":[{"delta":{"content"|"reasoning":...}}]}
                / data: {"usage":{prompt_tokens,completion_tokens}}

凭据形态：框架 key = JSON {"email":...,"password":...}（也接受 "email|password"）。
会话 token 按凭据指纹缓存在进程内存，TTL 1800s；签名失败即重登一次。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
import uuid
from typing import Any, Dict, List, Optional

from .base import Ctx, Prepared, ProtocolAdapter

log = logging.getLogger("tap.proto.uhelp")

SESSION_TTL = 1800.0
_sessions: Dict[str, tuple] = {}      # cred-fp -> (token, expire_ts)
_lock = asyncio.Lock()


def parse_cred(key: str) -> tuple:
    k = (key or "").strip()
    if k.startswith("{"):
        try:
            j = json.loads(k)
        except Exception:
            return "", ""
        return str(j.get("email") or ""), str(j.get("password") or "")
    if "|" in k:
        e, p = k.split("|", 1)
        return e.strip(), p
    return "", ""


def text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for p in content:
            if isinstance(p, dict) and isinstance(p.get("text"), str):
                out.append(p["text"])
        return "\n".join(out)
    return "" if content is None else str(content)


def _fp(email: str, password: str) -> str:
    return hashlib.sha256((email + "\x00" + password).encode()).hexdigest()[:24]


async def _login(ctx: Ctx, email: str, password: str) -> str:
    """返回可直接回发的 Cookie 串（name=value）。

    ★ better-auth 的 session cookie 是**签名值**：响应体里的 `token` 只有 32 字符，
      直接拼 `Cookie: __Secure-better-auth.session_token=<token>` 会被判 401
      （2026-10-28 实测：modelprobe 两次 /api/chat 401）。必须取 Set-Cookie 原文。
    """
    base = ctx.site["base_url"].rstrip("/")
    r = await ctx.post(base + "/api/auth/sign-in/email",
                       json={"email": email, "password": password},
                       headers={"Content-Type": "application/json", "Origin": base,
                                "Referer": base + "/login"})
    if r.status_code != 200:
        raise RuntimeError("signin_%s" % r.status_code)
    ck = ""
    for raw in r.headers.get_list("set-cookie"):
        if raw.startswith("__Secure-better-auth.session_token="):
            ck = raw.split(";", 1)[0].strip()
            break
    if not ck:
        raise RuntimeError("signin_no_session_cookie")
    return ck


class SseTranslator:
    """uhelp SSE → OpenAI chat.completion.chunk。"""

    def __init__(self, model: str):
        self.model = model
        self.cid = "chatcmpl-" + uuid.uuid4().hex[:24]
        self.created = int(time.time())
        self.done = False
        self.usage = None
        self.error = None

    def _chunk(self, delta: dict, fin=None, usage=None) -> bytes:
        obj = {"id": self.cid, "object": "chat.completion.chunk", "created": self.created,
               "model": self.model, "choices": [{"index": 0, "delta": delta, "finish_reason": fin}]}
        if usage:
            obj["usage"] = usage
        return ("data: " + json.dumps(obj, ensure_ascii=False) + "\n\n").encode()

    def line(self, raw: str) -> bytes:
        if self.done or not raw:
            return b""
        s = raw.strip()
        if not s.startswith("data:"):
            return b""
        p = s[5:].strip()
        if not p:
            return b""
        if p == "[DONE]":
            self.done = True
            return self._chunk({}, "stop", self.usage) + b"data: [DONE]\n\n"
        try:
            ev = json.loads(p)
        except Exception:
            return b""
        if isinstance(ev, dict) and ev.get("error"):
            msg = str(ev.get("error"))[:300]
            self.error, self.done = msg, True
            out = (b"data: " + json.dumps({"error": {"message": msg, "type": "upstream_error"}},
                                          ensure_ascii=False).encode() + b"\n\ndata: [DONE]\n\n")
            return out
        u = ev.get("usage")
        if isinstance(u, dict):
            self.usage = {"prompt_tokens": u.get("prompt_tokens") or 0,
                          "completion_tokens": u.get("completion_tokens") or 0,
                          "total_tokens": u.get("total_tokens")
                          or (u.get("prompt_tokens") or 0) + (u.get("completion_tokens") or 0)}
        ch = (ev.get("choices") or [{}])[0] or {}
        d = ch.get("delta") or {}
        out = b""
        if d.get("reasoning"):
            out += self._chunk({"reasoning_content": d["reasoning"]})
        if d.get("content"):
            out += self._chunk({"content": d["content"]})
        return out

    def finish(self) -> bytes:
        if self.done:
            return b""
        self.done = True
        return self._chunk({}, "stop", self.usage) + b"data: [DONE]\n\n"


class UhelpAdapter(ProtocolAdapter):
    name = "uhelp"
    protocols = ("chat",)

    async def prepare(self, ctx: Ctx) -> Prepared:
        base = ctx.site["base_url"].rstrip("/")
        email, password = parse_cred(ctx.key)
        if not email or not password:
            raise RuntimeError("bad_credential(expect {email,password})")
        fp = _fp(email, password)
        tok, exp = _sessions.get(fp, ("", 0.0))
        if not tok or time.time() > exp:
            async with _lock:
                tok, exp = _sessions.get(fp, ("", 0.0))
                if not tok or time.time() > exp:
                    tok = await _login(ctx, email, password)
                    _sessions[fp] = (tok, time.time() + SESSION_TTL)
                    log.info("uhelp signin ok fp=%s", fp[:6])

        body = ctx.body or {}
        msgs: List[dict] = []
        for m in body.get("messages") or []:
            if not isinstance(m, dict):
                continue
            role = m.get("role")
            if role not in ("user", "assistant", "system"):
                continue
            txt = text_of(m.get("content"))
            if txt:
                msgs.append({"role": role, "content": txt})
        model = str(body.get("model") or "")
        payload = {"model": model, "messages": msgs, "chatId": None}
        hdr = {"Content-Type": "application/json",
               "Cookie": tok,
               "Origin": base, "Referer": base + "/chat",
               "Accept": "text/event-stream"}
        if ctx.ua:
            hdr["User-Agent"] = ctx.ua
        return Prepared(url=base + "/api/chat", headers=hdr, payload=payload,
                        meta={"model": model, "key": ctx.key, "fp": fp})

    def translate_response(self, meta: dict, status: int, text: str):
        """上游恒 SSE；非流式请求由这里把整段 SSE 拼成一条 chat.completion。"""
        if status >= 400:
            return status, text
        acc, reason, usage = "", "", None
        for line in (text or "").splitlines():
            s = line.strip()
            if not s.startswith("data:"):
                continue
            p = s[5:].strip()
            if not p or p == "[DONE]":
                continue
            try:
                ev = json.loads(p)
            except Exception:
                continue
            u = ev.get("usage")
            if isinstance(u, dict):
                usage = {"prompt_tokens": u.get("prompt_tokens") or 0,
                         "completion_tokens": u.get("completion_tokens") or 0,
                         "total_tokens": u.get("total_tokens")
                         or (u.get("prompt_tokens") or 0) + (u.get("completion_tokens") or 0)}
            ch = (ev.get("choices") or [{}])[0] or {}
            d = ch.get("delta") or {}
            acc += d.get("content") or ""
            reason += d.get("reasoning") or ""
        msg = {"role": "assistant", "content": acc}
        if reason:
            msg["reasoning_content"] = reason
        out = {"id": "chatcmpl-" + uuid.uuid4().hex[:24], "object": "chat.completion",
               "created": int(time.time()), "model": meta.get("model") or "",
               "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}]}
        if usage:
            out["usage"] = usage
        return 200, json.dumps(out, ensure_ascii=False)

    def sse_translator(self, meta: dict):
        return SseTranslator(meta.get("model") or "")
