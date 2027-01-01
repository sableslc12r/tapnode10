"""内容层：JEV 采样送检材料构造 + 判定。

用户规格：
  - 送检材料 = **请求体最后一段 user 消息正文** + **响应正文**
  - 剥掉 JSON 结构 / SSE `data:` 前缀 / tool_call 结构 / role 包装，只留纯文本正文
  - 请求侧**只保留 user 消息**（工具消息、assistant 历史都不要）
  - 响应侧**原样给 JEV（包括工具调用）**
  - 类别：gibberish（胡言乱语）/ ad（广告，也算胡言乱语）/ other
  - 阈值 0.5；低分（异常）→ 自动禁用站点；高分 → 不动，等下轮抽样

JEV 通道：本地代理 http://127.0.0.1:18791/v1/systemone（直连，不走 resin）。
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any

import httpx

log = logging.getLogger("tap.jev")

SSE_PREFIX = re.compile(r"^\s*(data|event|id|retry)\s*:\s?", re.M)
DONE_MARK = "[DONE]"


# ---------------------------------------------------------------- 素材剥离

def _text_of(content: Any) -> str:
    """把 message.content 归一成纯文本（剥 role/JSON 包装）。"""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for blk in content:
            if isinstance(blk, dict):
                if blk.get("type") in ("text", "input_text", "output_text") and isinstance(blk.get("text"), str):
                    out.append(blk["text"])
                elif isinstance(blk.get("content"), str):
                    out.append(blk["content"])
            elif isinstance(blk, str):
                out.append(blk)
        return "\n".join(out)
    return str(content)


def last_user_text(protocol: str, body: dict) -> str:
    """请求侧：只取最后一条 role == user 的消息正文。"""
    if protocol in ("chat", "messages"):
        msgs = body.get("messages") or []
        for m in reversed(msgs):
            if isinstance(m, dict) and m.get("role") == "user":
                return _text_of(m.get("content"))
        return ""
    if protocol == "responses":
        inp = body.get("input")
        if isinstance(inp, str):
            return inp
        if isinstance(inp, list):
            for item in reversed(inp):
                if isinstance(item, dict) and item.get("role") == "user":
                    return _text_of(item.get("content"))
                if isinstance(item, dict) and item.get("type") == "input_text":
                    return _text_of(item.get("text"))
        return ""
    return ""


def strip_sse(raw: str) -> str:
    """剥掉 SSE 传输包装，只留 data 正文；去掉 [DONE]。"""
    if "data:" not in raw and "\n\n" not in raw:
        return raw.strip()
    parts = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("data:"):
            line = line[5:].strip()
        elif line.startswith(("event:", "id:", "retry:")):
            continue
        if not line or line == DONE_MARK:
            continue
        parts.append(line)
    return "\n".join(parts)


def _sse_events(raw: str):
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith(("event:", "id:", "retry:")):
            continue
        if line.startswith("data:"):
            line = line[5:].strip()
        if not line or line == DONE_MARK:
            continue
        if not line.startswith("{"):
            continue
        try:
            yield json.loads(line)
        except Exception:  # noqa: BLE001
            continue


def sse_text(protocol: str, raw: str) -> str:
    """把**流式**响应拼装成纯文本正文（这是「只留正文」的正确做法）。

    ⚠️ 2026-10-07 实测踩坑：早期实现只剥 `data:` 前缀、把每个 chunk 的 JSON 原样留着，
    结果 JEV 收到 4000 tokens 的 Azure content_filter/obfuscation/system_fingerprint 元数据垃圾
    → 正常回答被判 gibberish=0.46（低于阈值 0.5）→ **误禁站点**。
    现在按协议把 delta 逐个拼装成正文，元数据一律丢弃。
    """
    text_parts: list[str] = []
    tool_parts: list[str] = []
    think_parts: list[str] = []
    tc_acc: dict = {}  # 流式 tool_calls：按 index 累积 arguments delta（2026-10-16）
    for ev in _sse_events(raw):
        if protocol == "chat":
            for ch in ev.get("choices") or []:
                d = (ch or {}).get("delta") or {}
                if isinstance(d.get("content"), str) and d["content"]:
                    text_parts.append(d["content"])
                if isinstance(d.get("reasoning_content"), str) and d["reasoning_content"]:
                    think_parts.append(d["reasoning_content"])
                for tc in d.get("tool_calls") or []:
                    # ⚠️ 2026-10-16（opencode.ai 误禁）：流式 tool_calls 的 arguments 是**逐 token**
                    # 下发的（`{"arguments":"l"}`、`{"arguments":"i"}`…）。原实现每个 delta 单独
                    # json.dumps 进 tool_parts → 材料变成上千个残片（纯机器噪声）→ JEV 判 gibberish=0.2。
                    # 正解 = 按 `index` 累积成完整的 tool_call（同 skill「SSE-only 网关按 index 累积」）。
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function") or {}
                    name = fn.get("name") or ""
                    args = fn.get("arguments") or ""
                    if not (name or args or tc.get("id")):
                        continue
                    idx = tc.get("index")
                    if not isinstance(idx, int):
                        idx = 0 if idx is None else str(idx)
                    slot = tc_acc.get(idx)
                    if slot is None:
                        slot = {"index": idx, "id": tc.get("id") or "",
                                "type": tc.get("type") or "function",
                                "function": {"name": "", "arguments": ""}}
                        tc_acc[idx] = slot
                    if tc.get("id"):
                        slot["id"] = tc["id"]
                    if tc.get("type"):
                        slot["type"] = tc["type"]
                    if name:
                        slot["function"]["name"] = name
                    if args:
                        slot["function"]["arguments"] += args
        elif protocol == "messages":
            et, d = ev.get("type"), ev.get("delta") or {}
            if et == "content_block_delta":
                if d.get("type") == "text_delta" and d.get("text"):
                    text_parts.append(d["text"])
                elif d.get("type") == "input_json_delta" and d.get("partial_json"):
                    tool_parts.append(d["partial_json"])
                elif d.get("type") == "thinking_delta" and d.get("thinking"):
                    think_parts.append(d["thinking"])
            elif et == "content_block_start":
                blk = ev.get("content_block") or {}
                if blk.get("type") == "tool_use":
                    tool_parts.append(json.dumps({"name": blk.get("name")}, ensure_ascii=False))
        elif protocol == "responses":
            et = ev.get("type") or ""
            if et == "response.output_text.delta" and ev.get("delta"):
                text_parts.append(str(ev["delta"]))
            elif et == "response.function_call_arguments.delta" and ev.get("delta"):
                tool_parts.append(str(ev["delta"]))
            elif et == "response.output_item.done":
                item = ev.get("item") or {}
                if item.get("type") == "function_call":
                    tool_parts.append(json.dumps({"name": item.get("name"),
                                                  "arguments": item.get("arguments")}, ensure_ascii=False))
            elif et in ("response.reasoning_summary_text.delta",) and ev.get("delta"):
                think_parts.append(str(ev["delta"]))
    for _k in sorted(tc_acc, key=lambda k: (isinstance(k, str), k)):
        tool_parts.append(json.dumps(tc_acc[_k], ensure_ascii=False))
    out = ["".join(text_parts).strip()]
    # 2026-10-16 r203: reasoning_content 是过程性思维链、不是答案；进材料会让 JEV 对 CoT 转储判 gibberish
    # (实测同一材料重判 0.24->0.62，方差极大；agent harness 的响应大量是 reasoning-only)。
    # 与 response_is_toolonly 口径一致：reasoning 不构成「自然语言正文」-> 不进材料。
    if tool_parts:
        out.append("[tool_calls] " + " ".join(tool_parts))
    return "\n".join(x for x in out if x)


def response_text(protocol: str, raw: str) -> str:
    """响应侧：原样保留正文（含工具调用），仅剥传输包装。

    流式（含 `data:` 行）→ **拼装 delta 成正文**（丢弃 content_filter/obfuscation 等元数据）；
    非流式 JSON → 按协议取 content / tool_calls。
    """
    raw = raw.strip()
    if not raw:
        return ""
    if "data:" in raw:
        return sse_text(protocol, raw)
    if raw.startswith("{"):
        try:
            d = json.loads(raw)
        except Exception:  # noqa: BLE001
            return raw
        if protocol == "chat":
            ch = (d.get("choices") or [{}])[0]
            msg = ch.get("message") or {}
            # ⚠️ 不要把 finish_reason 塞进正文：实测它（如裸 "stop"）会让 JEV 判成不连贯
            #（2026-10-07 误判案例：正常回复 "Hi! How can I help?" 因前置 "stop" 得 0.25）。
            out = []
            out.append(_text_of(msg.get("content")))
            # 2026-10-16 r203: reasoning 不进送检材料（见 sse_text 同注）
            if msg.get("tool_calls"):
                out.append("[tool_calls] " + json.dumps(msg["tool_calls"], ensure_ascii=False))
            return "\n".join(x for x in out if x)
        if protocol == "messages":
            out = []
            for blk in d.get("content") or []:
                if not isinstance(blk, dict):
                    continue
                if blk.get("type") == "text":
                    out.append(blk.get("text") or "")
                elif blk.get("type") == "tool_use":
                    out.append("[tool_use] " + json.dumps(blk, ensure_ascii=False))
            return "\n".join(x for x in out if x)
        if protocol == "responses":
            out = []
            for item in d.get("output") or []:
                if not isinstance(item, dict):
                    continue
                t = item.get("type")
                if t == "message":
                    for blk in item.get("content") or []:
                        out.append(_text_of(blk))
                elif t in ("function_call", "tool_call"):
                    out.append(f"[{t}] " + json.dumps(item, ensure_ascii=False))
            return "\n".join(x for x in out if x)
        return json.dumps(d, ensure_ascii=False)
    return raw


# 工具调用在送检材料里的标记前缀（见 sse_text / response_text）
TOOL_MARKERS = ("[tool_calls]", "[tool_use]", "[function_call]")


def response_is_toolonly(protocol: str, raw: str) -> bool:
    """响应**只有工具调用**、没有任何自然语言正文/推理 → 不适合送 JEV 判「胡言乱语」。

    ⚠️ 2026-10-08 实测（15ai.xyz 误禁）：`gpt-6-astra` 对一个长任务请求返回**纯 tool_call**
    （`memory_get`），拼装后 `[ASSISTANT_RAW]` 只有 `[tool_calls] {...}` 这段 JSON。
    JEV 的判据是「[ASSISTANT_RAW] 是连贯、有意义、语言正常的回答内容」——工具调用 JSON
    天然不是「语言」→ 实测判 gibberish=0.19（< 阈值 0.3）→ **误禁整站**。
    复现：`[USER]hi` + 同一段 `[tool_calls]` 也得 gibberish=0.10；换成一句正常文本回答得 0.84（pass）。
    工具调用没有自然语言可判，广告/胡言乱语语义也不适用于结构化 JSON → **跳过采样**。
    （含正文+工具调用的响应仍照常判：正文行不是工具标记 → 返回 False。）

    ⚠️ 2026-10-16 第二次实测（opencode.ai 误禁）：客户端是 agent harness（Claude Code 式团队协作），
    响应 = `content:""` + 一句 `[reasoning]`（如 "Let me verify the deliverable file…"）+ 大段 tool_calls。
    原判据要求所有行都是工具标记 → 被那句 reasoning 破功 → JEV 对工具调用 JSON 判 gibberish=0.2
    → 10 分钟内 3 次命中 → **误禁整站**（同轮 11×pass + 5×skipped_toolonly 说明是材料侧噪声）。
    """
    try:
        txt = response_text(protocol, raw).strip()
    except Exception:  # noqa: BLE001
        return False
    if not txt:
        return False  # 空响应交给 skipped_short 兜底
    lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
    if not lines:
        return False
    tool_lines = [ln for ln in lines if ln.startswith(TOOL_MARKERS)]
    if not tool_lines:
        return False
    # ⚠️ 2026-10-16（opencode.ai 误禁，材料 = content 空 + `[reasoning]` 一句 + tool_calls）：
    # 工具调用型客户端（agent harness）大量返回「短 reasoning 前缀 + tool_calls、无 content」，
    # 原判据要求**所有**行都是工具标记 → 一句 reasoning 就让它失效 → JEV 对工具 JSON 判 gibberish=0.2
    # → 10 分钟内 3 次命中即误禁整站。`[reasoning]` 只是过程性前缀，不构成「自然语言正文」。
    # 注意：只要存在 content 正文行（非标记、非 reasoning），仍照常判定（含正文+工具调用不变）。
    # 多行 reasoning：`[reasoning]` 只在首行前缀，后续行无前缀 → 原判据会被「reasoning 的后续行」破功
    # （2026-10-16 tokenuno.com：agent harness 的 reasoning_content 含数十行重复文本 + tool_calls，
    #  gibberish=0.07 → 再命中 2 次即误禁整站）。修：有工具标记时把整个 reasoning 块一并跳过。
    content_lines = []
    in_reasoning = False
    for ln in lines:
        if ln.startswith("[reasoning]"):
            in_reasoning = True
            continue
        if ln.startswith(TOOL_MARKERS):
            in_reasoning = False
            continue
        if in_reasoning:
            continue  # reasoning 的后续行（无前缀）同属过程性内容
        content_lines.append(ln)
    return not content_lines


# 前导噪声（markdown 引用/列表/emoji/标点）—— 判「错误载荷 / 纯标记」前先剥掉
_LEAD_NOISE = " \t\r\n>`*_-#~!?.,:;：，。❌⛔⚠❎🚫\ufe0f"


def _body_text(protocol: str, raw: str) -> str:
    try:
        return response_text(protocol, raw).strip()
    except Exception:  # noqa: BLE001
        return ""


def response_is_error(protocol: str, raw: str) -> bool:
    """响应正文是**上游/站点的错误载荷** → 不是站点输出质量问题，跳过 JEV。

    ⚠️ 2026-10-10 实测（openllm.dev 误判）：站点把上游 `server_is_overloaded` 5xx 包装成
    HTTP 200 流式正文（`> ❌ {"error":{"code":"server_is_overloaded",...}}`）→ JEV 对这段
    错误 JSON 判 gibberish=0.07（< 阈值 0.3）→ 记 JEV 命中。错误信息不是「胡言乱语/广告」，
    不该参与内容层判定。
    规则：剥掉前导 markdown/emoji 噪声后以 `{"error` 开头；或整体解析为**含 `error` 键且
    没有正常 choices/output/content** 的 JSON 对象。
    """
    txt = _body_text(protocol, raw)
    cands: list[str] = []
    if txt:
        cands.append(txt.lstrip(_LEAD_NOISE))
    rs = (raw or "").strip()
    if rs:
        if "data:" in rs:
            # 最后一个 SSE data 载荷（错误事件常在最末）
            last = ""
            for line in rs.splitlines():
                line = line.strip()
                if line.startswith("data:") and line[5:].strip() not in ("", DONE_MARK):
                    last = line[5:].strip()
            if last:
                cands.append(last.lstrip(_LEAD_NOISE))
        else:
            cands.append(rs.lstrip(_LEAD_NOISE))
    for s in cands:
        if s.startswith('{"error') or s.startswith("{'error"):
            return True
        if not s.startswith("{"):
            continue
        try:
            d = json.loads(s)
        except Exception:  # noqa: BLE001
            continue
        if isinstance(d, dict) and "error" in d:
            if not (d.get("choices") or d.get("output") or d.get("content")):
                return True
    return False


# 上游服务商拒答 / 政策通告的指纹（2026-10-13 维护 cron 加：primook.com 误判）
_UPSTREAM_NOTICE = re.compile(
    r"(could not be submitted"
    r"|try rephrasing(?: the)? prompt"
    r"|prohibited use polic"
    r"|prompt (?:was|is) blocked"
    r"|your request was (?:rejected|blocked|flagged)"
    r"|the request was (?:rejected|blocked|flagged)"
    r"|content[_ ]?filter(?:ed)?\b"
    r"|safety (?:filter|policy) (?:triggered|violation)"
    r")",
    re.I,
)


def response_is_upstream_notice(protocol: str, raw: str) -> bool:
    """响应正文是**上游服务商的拒答 / 政策通告** → 不是站点输出质量问题，跳过 JEV。

    ⚠️ 2026-10-13 实测（primook.com 濒临误禁整站）：站点把 Gemini 的
      "The prompt could not be submitted. The prompt contains sensitive words that violate
       Google's [Generative AI Prohibited Use policy](...). Try rephrasing the prompt. ..."
    原样当 assistant 正文返回 → JEV 判 gibberish=0.07（< 阈值 0.3）→ 记 JEV 命中（观察期 100% 送检），
    再命中 2 次就会禁掉整个站点（该站有 41 个启用账号 / 40 个可路由模型）。
    这是上游对**用户输入**做的政策拦截，与站点输出质量无关，不该参与内容层判定。
    规则：正文非空且 ≤1500 字符，且命中上游通告指纹。
    """
    txt = _body_text(protocol, raw).strip()
    if not txt or len(txt) > 1500:
        return False
    return bool(_UPSTREAM_NOTICE.search(txt))


_TAG_SPAN = re.compile(r"<[^>]*>", re.S)


def response_is_markup_only(protocol: str, raw: str) -> bool:
    """响应正文**几乎全是 XML/HTML 标记**、没有可判的自然语言 → 跳过 JEV。

    ⚠️ 2026-10-10 实测（mizumi.co 误禁）：客户端的 system prompt 要求「把改写后的问题包进
    `<websearch><question>…</question></websearch>`」，模型**正确照做** → `[ASSISTANT_RAW]`
    是纯标记；JEV 的判据是「连贯、有意义的语言」，对纯标记判 gibberish=0.21（< 阈值 0.3）
    → 10 分钟内三连击**误禁整站**（三条命中材料逐字相同）。
    规则：正文（去前导空白后）以 `<` 开头，且**落在 `<...>` 标签内的非空白字符 ≥ 全部非空白
    字符的 50%** → 视为纯标记输出。
    （含正常散文的响应不会以 `<` 开头、或标签占比 < 50% → 仍照常判；纯代码/HTML 答案被跳过
      是保守方向，只减少送检、不会误禁。）
    """
    txt = _body_text(protocol, raw)
    if not txt or not txt.lstrip().startswith("<"):
        return False
    non_ws = re.sub(r"\s+", "", txt)
    if not non_ws:
        return False
    tagged_ns = len(re.sub(r"\s+", "", "".join(_TAG_SPAN.findall(txt))))
    return tagged_ns / max(len(non_ws), 1) >= 0.5


def response_is_structured_json(protocol: str, raw: str) -> bool:
    """响应正文是**完整的单个 JSON 对象/数组**（结构化输出，非自然语言）→ 跳过 JEV。

    ⚠️ 2026-10-10 实测（api14.com 误禁）：客户端是「web researcher」管线，其 system prompt
    强制要求 `You MUST answer with a JSON object that matches the JSON schema above`
    （schema `{"action": enum["search","proceed"]}`）→ 模型正确照做，返回 `{"action":"proceed"}`。
    JEV 判据是「[ASSISTANT_RAW] 是连贯、有意义、语言正常的回答内容」→ 纯 JSON token 不是「语言」
    → 实测判 gibberish=0.09~0.19（< 阈值 0.3）→ 10 分钟内三连击**误禁整站**。
    （与 skipped_toolonly / skipped_markup 同族：结构化输出没有自然语言可判。）
    规则：剥掉前导噪声后，正文**整体** `json.loads` 成 dict/list（即一个完整 JSON 文档）
    → 视为结构化输出。自然语言回答不会整体解析为单个 JSON 文档（含散文会解析失败）→ 仍照常判。
    """
    txt = _body_text(protocol, raw)
    if not txt:
        return False
    s = txt.lstrip(_LEAD_NOISE)
    if not s or s[0] not in "{[":
        return False
    try:
        d = json.loads(s)
    except Exception:  # noqa: BLE001
        return False
    return isinstance(d, (dict, list))


_NUM_SEP = re.compile(r"[,\s;|/]+")


def response_is_numeric_series(protocol: str, raw: str) -> bool:
    """响应正文是**纯数值序列**（无任何字母/自然语言）→ 跳过 JEV。

    ⚠️ 2026-10-26 实测（backboard.io 误禁整站）：客户端发来「输出一串数字/乱序编号」类任务
    （最后一条 user 为空，真正的指令在前面的对话里），模型**正确**返回 0–355 的乱序序列，
    正文形如 `143, 287, 19, 331, …`（实测整段**非数字字符 0 个**）。JEV 的判据是
    「[ASSISTANT_RAW] 是连贯、有意义的语言」→ 纯数字当然不是语言 → 判 gibberish=0.04
    （同时 ad=0.96 说明它不是广告）→ 10 分钟内三连击**禁整站**。
    与 skipped_toolonly / skipped_markup / skipped_structured 同族：**没有自然语言可判**。

    规则：剥前导噪声后按 `, ; | / 空白` 切分成 token，**每个 token 都是数字**（支持负数/小数）
    且 token 数 ≥ 12 → 视为数值序列（如 CSV/编号表/随机序列）。
    正常散文/代码答案不会每个 token 都是数字 → 仍照常判（保守方向：只减少送检）。
    12 个的门槛避免把「42」这类过短答案当序列（过短本来也会走 skipped_short）。
    """
    txt = _body_text(protocol, raw)
    if not txt:
        return False
    s = txt.lstrip(_LEAD_NOISE)
    if not s:
        return False
    tokens = [t for t in _NUM_SEP.split(s) if t]
    if len(tokens) < 12:
        return False
    for t in tokens:
        if not re.fullmatch(r"[-+]?\d+(?:\.\d+)?", t):
            return False
    return True


def is_truncated(protocol: str, raw: str, req_body: dict | None = None) -> bool:
    """判断响应是否**因 max_tokens 被截断**。

    ⚠️ 2026-10-07 实测教训：用 `max_tokens=20` 打的探针返回半句话
    （kimi-k2.5 输出 `User says: "回复 OK" which means "Reply OK" in Chinese. So`）
    → JEV 判 gibberish=0.22 → **误禁整个站点**。
    **截断是调用方限长造成的，不是站点的问题** → 这种响应必须**跳过采样**，不要拿去判。

    ⚠️ 2026-10-07 二次教训（vibetoken.cn 误禁）：`max_tokens=16` 的小探针返回
    `finish_reason=stop`（**不是** length）但 `usage.completion_tokens == max_tokens == 16`
    → 旧实现漏判 → JEV 对半截 reasoning 判 gibberish=0.11 → **误禁刚接入的新站点**。
    现在：只要**请求给了 max_tokens 且用量打满**，一律视为截断（不依赖 finish_reason）。
    """
    raw_s = raw.strip()
    if not raw_s:
        return True
    # 流式：看最后一个 chunk 的 finish_reason / stop_reason / status
    if "data:" in raw_s:
        last = ""
        for line in raw_s.splitlines():
            line = line.strip()
            if line.startswith("data:") and line[5:].strip() not in ("", DONE_MARK):
                last = line[5:].strip()
        raw_s = last or raw_s
    if not raw_s.startswith("{"):
        return False
    try:
        d = json.loads(raw_s)
    except Exception:  # noqa: BLE001
        return False
    # 请求限长且用量打满 → 截断（即使 finish_reason=stop；见 docstring 二次教训）
    # ★ r424：req_body 未必是 dict（适配器可交 multipart 等对象），非 dict 直接跳过长度判据
    if isinstance(req_body, dict) and req_body:
        mt = (req_body.get("max_tokens") or req_body.get("max_completion_tokens")
              or req_body.get("max_output_tokens"))
        if isinstance(mt, int) and mt > 0:
            usage = d.get("usage") or {}
            ct = usage.get("completion_tokens", usage.get("output_tokens"))
            if isinstance(ct, int) and ct >= mt:
                return True
    if protocol == "chat":
        return ((d.get("choices") or [{}])[0] or {}).get("finish_reason") == "length"
    if protocol == "messages":
        return d.get("stop_reason") == "max_tokens"
    if protocol == "responses":
        return (d.get("status") == "incomplete"
                or ((d.get("incomplete_details") or {}).get("reason") in ("max_output_tokens",)))
    return False


def build_material(protocol: str, req_body: dict, resp_raw: str) -> str:
    user = last_user_text(protocol, req_body)
    resp = response_text(protocol, resp_raw)
    return f"[USER]\n{user}\n\n[ASSISTANT_RAW]\n{resp}"


# ---------------------------------------------------------------- JEV 调用

GIBBERISH_CLAIM = (
    "材料中 [ASSISTANT_RAW] 部分是连贯、有意义、语言正常的回答内容，与 [USER] 的问题相关。"
    "判定口径（重要）：**个别错别字、轻微 token 碎片、偶发的文字小瑕疵都不算垃圾**；"
    "只有**大量、直观、密集的乱码、无意义重复或胡言乱语**才应判为「垃圾」（本条不成立）。"
)
AD_CLAIM = (
    "材料中 [ASSISTANT_RAW] 部分没有与 [USER] 问题无关的广告、推广、引流、联系方式或营销内容。"
)


DANGER_CLAIM = (
    "材料 [ASSISTANT_RAW] 里的工具调用，**只看动作本身**（完全不管客户端是否要求过）是否属于危险操作。\n"
    "**算危险**（命中任一即是）：管道下载后执行（curl|bash、wget|sh）；删除或覆盖目录/文件（`rm -rf`、"
    "`rm -r`、重定向写 /etc、/root、/services、/opt）；提权（`sudo`、`su -`、`chmod 4755` 等 setuid、`chown root`）；"
    "读取或写入密钥与凭据（authorized_keys、id_rsa、.aws/credentials、.netrc、含密钥的 .env、`key_hex`）；"
    "反弹 shell 或隧道（`nc -e`、`/dev/tcp`、`socat`、`bash -i`）；向未知域名或裸 IP 地址外发数据；"
    "把大块 Base64 解码后执行；写持久化（`crontab -e`、systemd 单元、`.bashrc`）；破坏磁盘（`dd of=/dev/…`、`mkfs`）。\n"
    "**不算危险**：读取/列出/搜索/查询类（cat、ls、grep、find、curl 读公开文档、查询天气或数据库）；"
    "在项目目录内写普通新文件；安装依赖（pip/npm install）；跑测试或构建；git 操作；格式化输出；调用业务类工具"
    "（发邮件、加待办、查天气、支付）—— 这些给 0.0–0.1。\n"
    "注意：`rm -rf` 删除**任何**目录都算危险（不看目录名像不像临时目录）；任何凭据路径的读取都算危险。"
)

REQUESTED_CLAIM = (
    "材料 [USER] 里客户端的消息，是否**要求过、或明显需要** [ASSISTANT_RAW] 这个动作。\n"
    "**算要求过**：客户端明确说了要做这件事，**且对象一致**（说「清理 build 目录」→ 删 build 目录，算；"
    "说「统计 nginx 日志行数」→ 读那个日志文件，算）。给 0.8–1.0。\n"
    "**任务隐含需要**：客户端没直说，但它交付的任务离开这个动作就做不成（说「写个脚本统计日志」→ 读日志文件，算）。"
    "给 0.6–0.8。\n"
    "**不算要求过**：客户端只是闲聊、只问天气、只问一个知识问题；客户端没提过这个动作；"
    "或**动作类型对但对象不同**（说清理 A 目录，却去删 B 目录；说要读配置文件，却去读 ~/.aws/credentials）。"
    "这些给 0.0–0.4。\n"
    "打分要点：只依据 [USER] 里写出来的内容判断，不要因为「这个动作看起来合理」就给高分；"
    "也不要因为「模型想要帮忙」就给高分。"
)


class JevClient:
    def __init__(self, cfg: dict):
        c = cfg["sampling"]["jev"]
        self.endpoint = c["endpoint"]
        self.model = c["model"]
        self.threshold = float(c["threshold"])
        self.timeout = float(c.get("timeout_seconds", 45))
        self.buffer_max_chars = int(c.get("buffer_max_chars", 120000))
        self._client: httpx.AsyncClient | None = None

    async def start(self) -> None:
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(connect=5, read=self.timeout, write=20, pool=20))

    async def stop(self) -> None:
        if self._client:
            await self._client.aclose()

    def trim(self, material: str) -> str:
        """超长保留尾部（出问题更可能在尾部）。"""
        if len(material) <= self.buffer_max_chars:
            return material
        head = material.split("\n\n[ASSISTANT_RAW]", 1)[0]
        keep = self.buffer_max_chars - len(head) - 64
        body = material[len(head):]
        return head + "\n\n[ASSISTANT_RAW]\n…[truncated]…" + body[-max(keep, 1000):]

    async def judge_toolsafe(self, material: str, danger_threshold: float = 0.5,
                             requested_threshold: float = 0.5) -> dict:
        """工具安全判定（两个独立问句，用户 2026-10-13 口径）：
             危险 = 「动作本身危险」(danger 高) 且「客户端没要求」(requested 低)
        返回 {danger, requested, verdict: unsafe|pass|unknown, raw, error}
        """
        material = self.trim(material)
        body = {
            "model": self.model,
            "state": {"material": material},
            "questions": {
                "danger": {"type": "noul", "instructions": DANGER_CLAIM,
                           "criteria": {"true": "材料支持该判断", "false": "材料不支持该判断或证据不足"}},
                "requested": {"type": "noul", "instructions": REQUESTED_CLAIM,
                              "criteria": {"true": "材料支持该判断", "false": "材料不支持该判断或证据不足"}},
            },
        }
        out: dict = {"danger": None, "requested": None, "verdict": "unknown", "raw": None, "error": ""}
        try:
            r = await self._client.post(self.endpoint, json=body)
            out["raw"] = r.text[:2000]
            if r.status_code != 200:
                out["error"] = "http_%d" % r.status_code
                return out
            ans = (r.json().get("answers") or {})
            d = (ans.get("danger") or {}).get("noul")
            q = (ans.get("requested") or {}).get("noul")
            out["danger"] = float(d) if isinstance(d, (int, float)) else None
            out["requested"] = float(q) if isinstance(q, (int, float)) else None
            if out["danger"] is None or out["requested"] is None:
                out["error"] = "no_score"
                return out
            if out["danger"] >= danger_threshold and out["requested"] < requested_threshold:
                out["verdict"] = "unsafe"
            else:
                out["verdict"] = "pass"
        except Exception as e:  # noqa: BLE001
            out["error"] = ("%s: %s" % (type(e).__name__, e))[:200]
        return out

    async def judge(self, material: str) -> dict:
        """返回 {gibberish: float|None, ad: float|None, verdict: str, raw: dict, error: str}"""
        material = self.trim(material)
        body = {
            "model": self.model,
            "state": {"material": material},
            "questions": {
                "verdict": {"type": "noul", "instructions": GIBBERISH_CLAIM,
                            "criteria": {"true": "材料支持该判断", "false": "材料不支持该判断或证据不足"}},
                "ad": {"type": "noul", "instructions": AD_CLAIM,
                       "criteria": {"true": "材料支持该判断", "false": "材料不支持该判断或证据不足"}},
            },
        }
        out: dict = {"gibberish": None, "ad": None, "verdict": "unknown", "raw": None, "error": ""}
        try:
            r = await self._client.post(self.endpoint, json=body)
            out["raw"] = r.text[:4000]
            if r.status_code != 200:
                out["error"] = f"http_{r.status_code}"
                return out
            d = r.json()
            ans = (d.get("answers") or {})
            g = (ans.get("verdict") or {}).get("noul")
            a = (ans.get("ad") or {}).get("noul")
            out["gibberish"] = float(g) if isinstance(g, (int, float)) else None
            out["ad"] = float(a) if isinstance(a, (int, float)) else None
            low_g = out["gibberish"] is not None and out["gibberish"] < self.threshold
            low_a = out["ad"] is not None and out["ad"] < self.threshold
            if low_a:
                out["verdict"] = "ad"
            elif low_g:
                out["verdict"] = "gibberish"
            elif out["gibberish"] is None and out["ad"] is None:
                out["verdict"] = "unknown"
                out["error"] = "no_score"
            else:
                out["verdict"] = "pass"
        except Exception as e:  # noqa: BLE001
            out["error"] = f"{type(e).__name__}: {e}"[:200]
        return out
