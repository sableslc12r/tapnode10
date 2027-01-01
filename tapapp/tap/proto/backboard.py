"""Backboard 适配器：OpenAI chat ↔ app.backboard.io 自有协议。

上游链路（全部经 ctx.post → 该账号 resin 代理）：
  POST {base}/assistants               {name, system_prompt, tools}   （按 site+key+system+tools 缓存）
  POST {base}/assistants/{aid}/threads {}
  POST {base}/threads/messages         multipart: thread_id/content/llm_provider/model_name/stream
  POST {base}/threads/tool-outputs     json: {thread_id, tool_outputs, stream}
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from typing import Any, Dict, List, Optional

from .base import Ctx, Multipart, Prepared, ProtocolAdapter

log = logging.getLogger("tap.proto.backboard")

CREDIT_MARKERS = (
    "free credit is reserved for memory & rag",
    "add credits or start a subscription",
    # ★ 2026-10-26 r424：额度耗尽的第二种文案（付费额度用尽时上游原样下发）
    "your balance is used up",
    "paused llm chat",
)
_assistants: Dict[str, str] = {}
_pending: Dict[str, Dict[str, Any]] = {}
PENDING_TTL = 3600.0


def _fp(system: str, tools: Any) -> str:
    raw = (system or "")[:200] + "|" + (json.dumps(tools, sort_keys=True, ensure_ascii=False) if tools else "")
    return hashlib.sha256(raw.encode()).hexdigest()[:32]

def _str_enums(node, changed) -> None:
    """递归把 JSON-Schema 里 enum 的非字符串成员转成字符串。

    ★ 2026-10-26 r426：上游 POST /assistants 用 pydantic `string_type` 校验
    `tools[].function.parameters.properties.*.enum[]`；agent 客户端（Codex 类 harness）
    会写入 boolean（实测 `allowAsync.enum[0] = true`）→ 整批 422 → 网关 502 adapter_error。
    实测：bool enum → 422；同一 schema 的 "true"/"false" → 200。故就地归一化（语义保留）。
    """
    if isinstance(node, dict):
        for k in list(node.keys()):
            v = node[k]
            if k == "enum" and isinstance(v, list):
                out = []
                for item in v:
                    if isinstance(item, str):
                        out.append(item)
                    elif isinstance(item, bool):
                        out.append("true" if item else "false")
                    elif item is None:
                        continue
                    elif isinstance(item, (int, float)):
                        out.append(str(item))
                    else:
                        out.append(json.dumps(item, ensure_ascii=False))
                if out != v:
                    changed.append(1)
                    if out:
                        node[k] = out
                    else:
                        node.pop(k, None)
            else:
                _str_enums(v, changed)
    elif isinstance(node, list):
        for item in node:
            _str_enums(item, changed)


def _union_types(node, changed) -> None:
    """递归把 JSON-Schema 里 `type` 的**数组（联合类型）**形态压成单个字符串。

    ★ 2026-10-27 r453：上游 POST /assistants 用 pydantic `string_type` 校验
    `tools[].function.parameters.properties.<name>.type`；agent 客户端（Codex 类 harness）
    会写 JSON-Schema 联合类型 `"type": ["boolean","string"]`（实测 isRevision / initScript /
    session_id / duration / nextThoughtNeeded）→ 整批 422 → 网关 502 adapter_error。
    实测 2026-10-27 全天 293 次 assistant_422（01/04/07/09/10 时各 60/70/7/84/72 次）。
    归一化规则：取**首个非 "null" 成员**（`["boolean","string"]` → `"boolean"`；
    `["string","null"]` → `"string"`），全 null 才用 `"null"`。语义保留，只满足上游 schema 形状。
    """
    if isinstance(node, dict):
        for k in list(node.keys()):
            v = node[k]
            if k == "type" and isinstance(v, list):
                pick = next((x for x in v if isinstance(x, str) and x != "null"), None)
                if pick is None and any(x == "null" for x in v):
                    pick = "null"
                if pick:
                    changed.append(1)
                    node[k] = pick
            else:
                _union_types(v, changed)
    elif isinstance(node, list):
        for item in node:
            _union_types(item, changed)


def is_credit_refusal(text: str) -> bool:
    t = (text or "").lower()
    return any(m in t for m in CREDIT_MARKERS)


def text_of(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = [p.get("text") for p in content if isinstance(p, dict) and isinstance(p.get("text"), str)]
        return "\n".join(out)
    return "" if content is None else str(content)


def split_messages(messages: List[dict]):
    system = "\n".join(text_of(m.get("content")) for m in messages if m.get("role") == "system").strip()
    tool_msgs = [m for m in messages if m.get("role") == "tool"]
    convo = [m for m in messages if m.get("role") not in ("system", "tool")]
    if not convo:
        content = ""
    elif len(convo) == 1:
        content = text_of(convo[0].get("content"))
    else:
        lines = []
        for m in convo:
            role = m.get("role") or "user"
            lines.append(("Assistant: " if role == "assistant" else "User: ") + text_of(m.get("content")))
        content = "\n\n".join(lines)
    return system, content, tool_msgs


def openai_tool_calls(raw: Any) -> List[dict]:
    out = []
    for c in raw or []:
        if not isinstance(c, dict):
            continue
        fn = c.get("function") or {}
        args = fn.get("arguments")
        if not isinstance(args, str):
            args = json.dumps(args or {}, ensure_ascii=False)
        out.append({"id": c.get("id") or ("call_" + uuid.uuid4().hex[:20]), "type": "function",
                    "function": {"name": fn.get("name") or "", "arguments": args}})
    return out


def usage_of(j: dict) -> Optional[dict]:
    it, ot, tt = j.get("input_tokens"), j.get("output_tokens"), j.get("total_tokens")
    if isinstance(it, int) or isinstance(ot, int):
        return {"prompt_tokens": it or 0, "completion_tokens": ot or 0,
                "total_tokens": tt if isinstance(tt, int) else (it or 0) + (ot or 0)}
    return None


def _remember(key: str, tid: str, run: str, calls: List[dict]) -> None:
    now = time.time()
    ids = [c.get("id") for c in calls if c.get("id")]
    for cid in ids:
        _pending[cid] = {"thread": tid, "run": run, "key": key, "ts": now}
    for cid in [k for k, v in _pending.items() if now - float(v.get("ts") or 0) > PENDING_TTL]:
        _pending.pop(cid, None)


def _resolve_outputs(key: str, tool_msgs: List[dict]):
    groups: Dict[str, List[dict]] = {}
    for m in tool_msgs:
        tid = (m.get("tool_call_id") or "").strip()
        p = _pending.get(tid)
        if not p:
            continue
        # 注意：不按 key 过滤 —— 同一会话的后续请求可能路由到另一个账号（轮转），
        # 而 tool_call_id 全局唯一，按 id 续接才不会断。
        groups.setdefault(p["thread"], []).append({"tool_call_id": tid, "output": text_of(m.get("content"))})
    if not groups:
        return None, None
    tid = max(groups, key=lambda t: len(groups[t]))
    return tid, groups[tid]


class SseTranslator:
    def __init__(self, model: str):
        self.model = model
        self.cid = "chatcmpl-" + uuid.uuid4().hex[:24]
        self.created = int(time.time())
        self.done = False
        self.usage = None
        self.final_status = None
        self.error = None

    def _chunk(self, delta: dict, fin=None, usage=None) -> bytes:
        obj = {"id": self.cid, "object": "chat.completion.chunk", "created": self.created,
               "model": self.model, "choices": [{"index": 0, "delta": delta, "finish_reason": fin}]}
        if usage:
            obj["usage"] = usage
        return ("data: " + json.dumps(obj, ensure_ascii=False) + "\n\n").encode()

    def line(self, raw: str) -> bytes:
        if self.done or not raw or not raw.startswith("data: "):
            return b""
        try:
            ev = json.loads(raw[6:])
        except Exception:
            return b""
        et = ev.get("type")
        if et == "content_streaming":
            piece = ev.get("content") or ""
            return self._chunk({"content": piece}) if piece else b""
        if et == "tool_submit_required":
            calls = openai_tool_calls(ev.get("tool_calls"))
            if not calls:
                return b""
            d = [{"index": i, "id": c["id"], "type": "function", "function": c["function"]} for i, c in enumerate(calls)]
            self.usage = usage_of(ev)
            self.done = True
            return self._chunk({"tool_calls": d}) + self._chunk({}, "tool_calls", self.usage) + b"data: [DONE]\n\n"
        if et == "run_ended":
            fc = ev.get("final_content")
            if isinstance(fc, str) and is_credit_refusal(fc):
                self.error, self.done = fc[:300], True
                return (b"data: " + json.dumps({"error": {"message": fc[:300], "type": "insufficient_quota",
                                                          "code": "backboard_no_paid_credit"}}).encode() + b"\n\ndata: [DONE]\n\n")
            self.usage = usage_of(ev)
            st = str(ev.get("status") or "").lower()
            if st and st not in ("success", "completed", "ok"):
                self.final_status = st
            self.done = True
            return self._chunk({}, "stop", self.usage) + b"data: [DONE]\n\n"
        if et == "error":
            self.error, self.done = str(ev.get("message") or ev.get("error"))[:200], True
            return (b"data: " + json.dumps({"error": {"message": self.error}}).encode() + b"\n\ndata: [DONE]\n\n")
        return b""

    def finish(self) -> bytes:
        if self.done:
            return b""
        self.done = True
        return self._chunk({}, "stop", self.usage) + b"data: [DONE]\n\n"


class BackboardAdapter(ProtocolAdapter):
    name = "backboard"
    protocols = ("chat",)

    async def prepare(self, ctx: Ctx) -> Prepared:
        base = ctx.site["base_url"].rstrip("/")
        hdr = {"X-API-Key": ctx.key, "Accept-Encoding": "identity"}
        if ctx.ua:
            hdr["User-Agent"] = ctx.ua
        body = ctx.body or {}
        system, content, tool_msgs = split_messages(body.get("messages") or [])
        model = str(body.get("model") or "")
        provider, model_name = (model.split("/", 1) if "/" in model else (None, model))
        _raw_tools = body.get("tools")
        tools = None
        if isinstance(_raw_tools, list) and _raw_tools:
            # 上游 POST /assistants 的 tools 只接受 OpenAI function 形状；任何非 function 项
            # （如 Codex 客户端带的 type:"custom" / local_shell）会让整批 422
            # {"loc":["body","tools",N,"function"],"msg":"Field required"} → 网关 502 adapter_error。
            _keep = [
                t for t in _raw_tools
                if isinstance(t, dict)
                and t.get("type", "function") == "function"
                and isinstance(t.get("function"), dict)
            ]
            if len(_keep) != len(_raw_tools):
                log.warning("backboard adapter: 丢弃 %d/%d 个非 function 工具（上游 /assistants 只收 OpenAI function 形状）",
                            len(_raw_tools) - len(_keep), len(_raw_tools))
            tools = _keep or None
            # ★ 2026-10-26 r426：enum 成员非字符串 → 上游 422 整批失败（见 _str_enums 注释）
            _chg: list = []
            for _t in tools or []:
                _str_enums((_t.get("function") or {}).get("parameters"), _chg)
            if _chg:
                log.warning("backboard adapter: 归一化 %d 处非字符串 enum 成员（上游 string_type 校验要求）",
                            len(_chg))
            # ★ 2026-10-27 r453：type 数组（联合类型）→ 单个字符串，否则上游 422（见 _union_types 注释）
            _chg2: list = []
            for _t in tools or []:
                _union_types((_t.get("function") or {}).get("parameters"), _chg2)
            if _chg2:
                log.warning("backboard adapter: 归一化 %d 处联合类型 type 数组（上游 string_type 校验要求）",
                            len(_chg2))

        # 工具结果续接：**无状态**。上游 thread 属于某个账号，网关每次请求可能换号 →
        # 回同一个 thread 会 404「Thread not found」。故把工具结果并入上下文，新开一轮。
        if tool_msgs:
            _lines = []
            for m in tool_msgs:
                _lines.append("[tool result %s] %s" % (m.get("tool_call_id") or "", text_of(m.get("content"))))
            content = (content + "\n\nThe following tool calls have already been executed; "
                       "do NOT call them again — answer the user using these results:\n"
                       + "\n".join(_lines)).strip()

        ck = "|".join([ctx.site["host"], ctx.key[:12], _fp(system, tools)])
        aid = _assistants.get(ck)
        if not aid:
            payload = {"name": "hermes-gw"}
            if system:
                payload["system_prompt"] = system
            if tools:
                payload["tools"] = tools
            r = await ctx.post(base + "/assistants", json=payload, headers=hdr)
            if r.status_code >= 300:
                _detail = (r.text or "").replace("\n", " ")[:240]
                log.warning("backboard /assistants %s tools=%d sys=%d detail=%s",
                            r.status_code, len(payload.get("tools") or []),
                            len(payload.get("system_prompt") or ""), _detail)
                raise RuntimeError("assistant_%s" % r.status_code)
            j = r.json() or {}
            aid = j.get("assistant_id") or j.get("id")
            if not aid:
                raise RuntimeError("no_assistant_id")
            _assistants[ck] = aid

        r = await ctx.post("%s/assistants/%s/threads" % (base, aid), json={}, headers=hdr)
        if r.status_code >= 300:
            raise RuntimeError("thread_%s" % r.status_code)
        j = r.json() or {}
        tid = j.get("thread_id") or j.get("id")
        if not tid:
            raise RuntimeError("no_thread_id")

        form = {"thread_id": str(tid), "content": content,
                "stream": "true" if ctx.stream else "false", "model_name": model_name}
        if provider:
            form["llm_provider"] = provider
        if body.get("temperature") is not None:
            form["temperature"] = str(body["temperature"])
        # Anthropic 系模型要求必须带 max_tokens（缺省会 500）；统一给保守默认值
        form["max_tokens"] = str(body.get("max_tokens") or 1024)
        return Prepared(url=base + "/threads/messages", headers=hdr,
                        payload=Multipart(form), meta={"model": model, "thread": tid,
                                                       "kind": "messages", "key": ctx.key})

    def translate_response(self, meta: dict, status: int, text: str):
        try:
            j = json.loads(text) if isinstance(text, str) else json.loads(text.decode("utf-8", "replace"))
        except Exception:
            return status, text
        model = meta.get("model") or ""
        t = j.get("content")
        if t is None and isinstance(j.get("message"), dict):
            t = j["message"].get("content")
        if is_credit_refusal(t or ""):
            return 402, json.dumps({"error": {"message": (t or "")[:300], "type": "insufficient_quota",
                                              "code": "backboard_no_paid_credit"}}, ensure_ascii=False)
        st = str(j.get("status") or "").lower()
        raw_calls = j.get("tool_calls")
        # 只认 status=requires_action：tool-outputs 的回包会回显历史 tool_calls，不能据此判调用
        calls = openai_tool_calls(raw_calls) if (raw_calls and st in ("requires_action", "requires action")) else []
        tid = j.get("thread_id") or meta.get("thread") or ""
        if calls:
            _remember(meta.get("key") or "", tid, str(j.get("run_id") or ""), calls)
            msg = {"role": "assistant", "content": t or None, "tool_calls": calls}
            fin = "tool_calls"
        else:
            msg = {"role": "assistant", "content": t or ""}
            fin = "stop"
        out = {"id": "chatcmpl-" + uuid.uuid4().hex[:24], "object": "chat.completion",
               "created": int(time.time()), "model": model,
               "choices": [{"index": 0, "message": msg, "finish_reason": fin}]}
        u = usage_of(j)
        if u:
            out["usage"] = u
        return 200, json.dumps(out, ensure_ascii=False)

    def sse_translator(self, meta: dict):
        return SseTranslator(meta.get("model") or "")
