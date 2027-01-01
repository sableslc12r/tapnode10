"""核心转发：3 协议（OpenAI chat / OpenAI responses / Anthropic messages）× 流式·非流式。

原则（用户规格）：
  - 默认全透传，只做两件事：改认证信息 + 强制走 resin 出口
  - 流式 = **tee 双写**：一份实时回客户端（零额外延迟），一份旁路累积给 JEV
  - 请求与响应**必须可审计**：全部落盘到审计 sqlite
  - 分类：ok / upstream_error / upstream_timeout（计失败）· tunnel_timeout / client_abort / gateway_error（不计）
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import os
import time
import uuid

import httpx
from aiohttp import web

from . import routing
from . import sitecaps
from .proto import registry as proto_registry
from .proto.base import Multipart as _Multipart
from .proto.base import Direct as _Direct
from .proto.base import DirectResponse as _DirectResp
from .proto.base import _DirectCM, _DirectClient


def _adapter_for(site, protocol):
    """站点 caps.adapter 指定的协议适配器（没有/不支持该协议 → None，行为与改造前一致）。"""
    try:
        name = str(sitecaps.caps_of(site).get("adapter") or "").strip()
        if not name:
            return None
        a = proto_registry.get(name)
        if a is None or protocol not in getattr(a, "protocols", ()):
            return None
        return a
    except Exception:  # noqa: BLE001
        return None
from .config import decode_hex_or_plain
from .jev import build_material
from .crossjudge import CrossSiteJudge
log = logging.getLogger("tap.gateway")


def _json_capped(obj, cap: int | None, default=str) -> tuple[str, bool]:
    """审计落库用的 json.dumps + 截断：**按字符预算先裁剪再序列化**，返回 (文本, 是否截断)。

    ★ 2026-12-27：实测请求体 1~3 MB（agent 长上下文），全量 json.dumps 要 10~15 ms/次，
    原实现先 dumps 再 `v[:cap]` 截到 20000 字符 —— 白序列化掉 99%（py-spy 采样占总 CPU 20%）。
    现在先按预算裁剪（长字符串切断、list/dict 预算用完就停；省掉全文转义），再 dumps 小副本。
    小请求体（< cap）时输出与旧实现 `json.dumps(...)[:cap]` 完全一致；超长时是「合法 JSON 的
    截断版」（旧的是在字符串中间硬切，`json.loads` 直接失败）。
    """
    if not cap or cap <= 0:
        return json.dumps(obj, ensure_ascii=False, default=default), False
    left = [int(cap)]
    cut = [False]

    def walk(o):
        if left[0] <= 0:
            cut[0] = True
            return None
        if isinstance(o, str):
            if len(o) > left[0]:
                s, left[0], cut[0] = o[:left[0]], 0, True
                return s
            left[0] -= len(o)
            return o
        if isinstance(o, dict):
            out = {}
            for k, v in o.items():
                if left[0] <= 0:
                    cut[0] = True
                    break
                out[str(k)] = walk(v)
            return out
        if isinstance(o, (list, tuple)):
            out = []
            for v in o:
                if left[0] <= 0:
                    cut[0] = True
                    break
                out.append(walk(v))
            return out
        left[0] -= len(str(o))
        return o

    trimmed = walk(obj)
    out = json.dumps(trimmed, ensure_ascii=False, default=default)
    if len(out) > cap:
        out = out[:cap]
        cut[0] = True
    return out, cut[0]

# ★ 2026-12-26：跨站互审内部请求标记（contextvar；aiohttp 每请求独立 task，互不串）。
#   为 True 时 `_maybe_sample` 直接 return（防递归）、`record_health` 跳过（不污染被审/裁判站健康度）。
_JUDGE_CTX: contextvars.ContextVar[bool] = contextvars.ContextVar("tap_judge_ctx", default=False)

HOP_BY_HOP = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
    "trailers", "transfer-encoding", "upgrade", "host", "content-length",
    "authorization", "x-api-key", "accept-encoding",
}
# ★ 2026-10-13 用户指示：**来源 IP 类头一律不透传**。
#   实测审计库 upstream_request 里出现 `Cf-Connecting-Ip: 192.129.238.24x`（我们本机公网 IP）
#   —— 隧道入口/CF 加的来源 IP 头被原样转发给了上游站点 → 站点侧能看到我们的真实 IP。
STRIP_HEADERS = {
    "cf-connecting-ip", "true-client-ip", "x-real-ip", "x-client-ip",
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
    "x-forwarded-server", "forwarded", "via", "x-originating-ip", "x-remote-ip",
    "x-cluster-client-ip", "x-envoy-external-address", "x-vercel-forwarded-for",
    "cdn-loop", "cf-ray", "cf-ipcountry", "cf-ipcity", "cf-ipcontinent",
    "cf-ipsubdivision", "cf-connecting-ipv6", "x-amzn-trace-id",
    # ★ 2026-12-26：跨站互审的内部头（judge token / 被审站 host / 钉死裁判站）——绝不透传给上游站点
    "x-tap-judge", "x-tap-judge-avoid", "x-tap-judge-host",
}
COUNTED_FAIL = {"upstream_error", "upstream_timeout"}


def _direct_category(status: int) -> str:
    """适配器自传输状态码 → audit 分类。

    ★ 2026-11-22：4xx（429 除外）是**客户端问题**（例：prompt 超上游 64 KiB 上限被适配器 413），
      不该算「上游坏」——`COUNTED_FAIL` 只含 upstream_error / upstream_timeout，
      client_error 不进健康表，否则客户端每次发长上下文都会把健康度打下来。
    """
    if status < 300:
        return "ok"
    if 400 <= status < 500 and status != 429:
        return "client_error"
    return "upstream_error"
NOT_COUNTED = {"tunnel_timeout", "client_abort", "gateway_error"}


# ------------------------------------------------------------ 响应 model 字段改写
# ★ 2026-11-22 用户定案：响应里的 `model` 必须和客户端在 `/v1/models` 里看到的名字一致
#   （`catalog.client_model_id()`：官方 id 归一 + 实测指纹后缀），不能是上游自己的名字。
#   三种协议的字段位置不同：
#     chat      → 顶层 `model`
#     messages  → `message.model`（message_start）/ 非流式顶层 `model`
#     responses → `response.model`（response.created）/ 非流式顶层 `model`
#   只改这三个位置，其它字节原样 —— 不改 content 里可能出现的同名字段。
_MODEL_HOLDERS = ("message", "response")


def _set_model_field(obj, model: str) -> bool:
    """改响应对象里的 model 字段（顶层 + message/response 容器），返回是否有改动。"""
    hit = False
    if isinstance(obj, dict):
        if isinstance(obj.get("model"), str):
            obj["model"] = model
            hit = True
        for key in _MODEL_HOLDERS:
            inner = obj.get(key)
            if isinstance(inner, dict) and isinstance(inner.get("model"), str):
                inner["model"] = model
                hit = True
    return hit


def rewrite_model_json(text: str, model: str) -> str:
    """非流式响应体：只改 model 字段，其余原样；非 JSON / 无命中 → 原样返回。"""
    if not text or not model:
        return text
    head = text.lstrip()[:1]
    if head not in ("{", "["):
        return text
    try:
        obj = json.loads(text)
    except Exception:  # noqa: BLE001
        return text
    if not _set_model_field(obj, model):
        return text
    return json.dumps(obj, ensure_ascii=False)


def rewrite_model_sse(buf: bytes, model: str) -> bytes:
    """SSE 块：逐行改 `data:` 里 JSON 的 model 字段，其它行逐字节保留。

    不做跨块缓冲：上游 SSE 按事件 flush，残行这次改不到就保持原样 ——
    绝不为了「一定改到」而延迟转发字节（那样会把心跳/首字节一起压住）。
    """
    if not buf or not model or b"model" not in buf:
        return buf
    lines = buf.split(b"\n")
    changed = False
    for i, line in enumerate(lines):
        st = line.strip()
        if not st.startswith(b"data:"):
            continue
        payload = st[5:].strip()
        if not payload or payload == b"[DONE]" or b"model" not in payload:
            continue
        try:
            obj = json.loads(payload.decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            continue
        if _set_model_field(obj, model):
            lines[i] = b"data: " + json.dumps(obj, ensure_ascii=False).encode()
            changed = True
    return b"\n".join(lines) if changed else buf


class UpstreamOpenError(Exception):
    """上游连接层失败（可重试后仍失败）。"""


class UpstreamReadTimeout(Exception):
    """上游读超时（站点慢，不重试）。"""


def mask_auth(d: dict | None) -> dict | None:
    """把认证类请求头值替换成掩码（**大小写不敏感** + 关键词覆盖）。

    ⚠️ 2026-10-07 实测踩坑：早期实现按小写键名精确匹配（`"authorization" in out`），
    而 httpx/aiohttp 给的是 `Authorization`（大写 A）→ **掩码没生效，真实 key 落进了审计库**。
    现在按「键名含 auth/key/token/cookie/secret」无条件掩码，且对任意大小写都生效。
    """
    if not isinstance(d, dict):
        return d
    out = {}
    for k, v in d.items():
        kl = str(k).lower()
        if any(t in kl for t in ("auth", "key", "token", "cookie", "secret")):
            out[k] = "***masked***"
        else:
            out[k] = v
    return out


class Gateway:
    def __init__(self, cfg: dict, reg, audit, sessions, jev, notices):
        self.cfg = cfg
        self.reg = reg
        self.audit = audit
        self.sessions = sessions
        self.jev = jev
        # ★ 2026-12-26：跨站模型互审（JEV 上游全 403 → 工具审核判定改为「不同站点的模型互相审核」）
        self.judge = CrossSiteJudge(cfg)
        self.judge_backend = str((cfg.get("tool_audit") or {}).get("judge_backend") or "cross_site")
        self.notices = notices
        self.tool_cfg = (cfg.get("tool_audit") or {})
        self.link_cfg = (cfg.get("link_watch") or {})     # ★ 2026-11-23 响应链接聚合（替代 JEV 内容判定）
        self._link_ban_guard: dict[str, float] = {}       # host -> 上次因链接规则禁站的 ts（防并发重复通知）
        self._tool_hits: dict = {}          # host -> [ts, ...]（每小时送检上限）
        # ★ 2026-12-30 用户要求「限制审核并发数和频率」：
        #   _judge_running: 正在跑的裁判任务数（硬上限 max_concurrent，超了直接跳过不排队）
        #   _judge_starts: 最近 60s 内裁判调用开始时间戳（max_per_minute + min_interval_seconds）
        self._judge_running = 0
        self._judge_starts: list = []
        self.token = decode_hex_or_plain(cfg["server"].get("auth_token_hex") or "")
        self.sampling = cfg["sampling"]
        self.up = cfg["upstream"]
        self._hb = float(self.up.get("sse_heartbeat_seconds", 80))
        self._ua = str(self.up.get("force_user_agent") or "")
        self._sample_counts: dict[str, list[float]] = {}

    # ------------------------------------------------------------ 鉴权
    def auth_ok(self, request: web.Request) -> bool:
        if not self.token:
            return True
        h = request.headers.get("Authorization", "")
        if h.startswith("Bearer ") and h[7:].strip() == self.token:
            return True
        if request.headers.get("x-api-key", "") == self.token:
            return True
        if request.headers.get("X-TAP-Token", "") == self.token:
            return True
        return False

    # ------------------------------------------------------------ 入口
    async def handle(self, request: web.Request, protocol: str) -> web.StreamResponse:
        req_id = uuid.uuid4().hex[:16]
        t0 = time.monotonic()
        if not self.auth_ok(request):
            return web.json_response({"error": {"message": "unauthorized", "type": "auth_error"}}, status=401)
        # ★ 2026-12-26 跨站互审：内部 judge 请求（X-Tap-Judge == 本机 auth token）→
        #   set contextvar（本请求 task 内 _maybe_sample 跳过防递归 / health 不记账）+
        #   允许用 X-Tap-Judge-Avoid 在路由时把被审站点从候选里剔除
        _judge_mark = request.headers.get("X-Tap-Judge", "")
        _is_judge = bool(self.token) and _judge_mark == self.token
        _avoid_host = (request.headers.get("X-Tap-Judge-Avoid") or "").strip() if _is_judge else ""
        _prefer_host = (request.headers.get("X-Tap-Judge-Host") or "").strip() if _is_judge else ""
        if _is_judge:
            _JUDGE_CTX.set(True)
        raw = await request.read()
        try:
            body = json.loads(raw or b"{}")
        except Exception:
            return web.json_response({"error": {"message": "invalid json body", "type": "invalid_request_error"}}, status=400)
        model_req = str(body.get("model") or "")
        # ★ 2026-10-13（Phase 3）：id 可能带身份后缀 → **裸名才是真模型名**，
        #   转发上游必须用裸名（后缀纯网关别名，绝不能让站点看到）。
        from .catalog import parse_model_id
        model, _model_ident = parse_model_id(model_req)
        body["model"] = model
        stream = bool(body.get("stream"))
        client_req = self._hdr(dict(request.headers))
        # ★ 2026-10-15：留一份「客户端原样请求」（含它请求的模型名）—— 供**路由前**的审计
        #   （no_route / egress_not_ready / no_endpoint）记录客户端真实请求：`body` 随后会被改
        #   （站点 caps 补丁 / 显示名→上游真实名改写），不能再当客户端请求用。
        #   ⚠️ 进入 _nonstream/_stream/_collapse 之后，审计的 client_request.body 记的是
        #      **上游请求体**（历史既有行为，未改），所以那里的 model 显示上游真实名。
        client_body = dict(body, model=model_req)

        # ★ 2026-11-23 用户定案：`$any$contains$<needle>$` 语法 ——
        #   把**所有客户端可见 id（`/v1/models` 里那种，含 `-fp-kNN` 后缀）中含 needle 的模型**
        #   并成一个候选池，按各自健康度加权随机选一个；响应 model 回实际命中的那个 id。
        _any_needle = routing.parse_any_query(model_req)
        if _any_needle is not None:
            route = routing.pick_any(self.reg, protocol, _any_needle, self.cfg["health"],
                                     trace_cfg=(self.cfg.get("model_probe") or {}).get("trace"))
            if not route:
                _msg = ("no visible model id contains %r on protocol=%r — fanout syntax is "
                        "%s<needle>$ and it matches ids listed by GET /v1/models"
                        % (_any_needle, protocol, routing.ANY_PREFIX))
                await self._audit(req_id, protocol, model, None, None, stream, 503, "no_route", t0,
                            client_req, client_body, None, None, None, error="any_no_match")
                return web.json_response(
                    {"error": {"message": _msg, "type": "no_route",
                               "requested_protocol": protocol, "needle": _any_needle}},
                    status=503)
        else:
            route = routing.pick(self.reg, protocol, model_req, self.cfg["health"],
                                 allow_wildcard=bool(self.cfg.get("routing", {}).get("allow_wildcard", False)),
                                 trace_cfg=(self.cfg.get("model_probe") or {}).get("trace"),
                                 exclude_hosts=({_avoid_host} if _avoid_host else None),
                                 only_hosts=({_prefer_host} if _prefer_host else None))
        if not route:
            # ★ 2026-10-12 用户要求：no_route 时**提示「同模型能走哪个协议」**，不要只说此路不通。
            #   典型错配：Claude Code 打 /v1/messages，但该模型只在 chat 站的模型表里。
            _aw = bool(self.cfg.get("routing", {}).get("allow_wildcard", False))
            _alts: list[dict] = []
            for _p, _ep in (("chat", "/v1/chat/completions"), ("responses", "/v1/responses"),
                            ("messages", "/v1/messages")):
                if _p == protocol:
                    continue
                try:
                    if routing.candidates(self.reg, _p, model_req, self.cfg["health"], allow_wildcard=_aw,
                                          trace_cfg=(self.cfg.get("model_probe") or {}).get("trace")):
                        _alts.append({"protocol": _p, "endpoint": _ep})
                except Exception:  # noqa: BLE001
                    continue
            if _alts:
                _hint = ", ".join("%s (POST %s)" % (a["protocol"], a["endpoint"]) for a in _alts)
                _msg = (f"no available route for model={model!r} on protocol={protocol!r}, "
                        f"but this model IS routable via: {_hint}"
                        f" — use one of those endpoints instead.")
            else:
                _msg = f"no available route for model={model!r} protocol={protocol!r}"
            await self._audit(req_id, protocol, model, None, None, stream, 503, "no_route", t0,
                        client_req, client_body, None, None, None, error="no_route")
            return web.json_response(
                {"error": {"message": _msg, "type": "no_route",
                           "requested_protocol": protocol,
                           "available_protocols": [a["protocol"] for a in _alts],
                           "suggested_endpoints": [a["endpoint"] for a in _alts]}}, status=503)

        site = route["site"]
        cred = route["credential"]
        # ★ 2026-10-15 用户定案：客户端清单里的模型名已删掉 free（`catalog.display_model`）
        #   → 客户端可能带**显示名**来请求。routing 已**逐站**解析出上游真实名，这里：
        #     ① 转发上游用真实名（站点只认自己的名字）
        #     ② 健康/审计的 (协议,模型,站点) 三元组也用真实名 → 与 L1/L2 探测口径完全一致
        #        （否则会在显示名下另开一条平行健康序列，权重与禁用判据全都对不上）
        _real_model = route.get("upstream_model") or model
        if _real_model != model:
            body["model"] = _real_model
            log.debug("model alias %s -> %s (site=%s)", model, _real_model, site["host"])
        model = _real_model
        # ★ 2026-11-22：响应 `model` 要回「客户端在 /v1/models 里看到的那个 id」
        #   （官方 id 归一 + 该站该模型的实测指纹后缀）。解析失败就保持上游原名，不影响转发。
        # ★ 2026-11-23：fanout（`$any$contains$…$`）时，响应 model 必须是**实际命中的那个
        #   客户端 id**（如 `openai/gpt-oss-20b-fp-k00`），不能回请求串本身。
        _client_model = str(route.get("client_model") or "")
        if not _client_model:
            try:
                from .catalog import client_model_id
                _client_model = client_model_id(self.reg, site["host"], model, protocol,
                                                (self.cfg or {}).get("trace"),
                                                want_ident=(_model_ident or ""))
            except Exception:  # noqa: BLE001
                _client_model = ""
        instance = site.get("instance", "A")
        proxy = self.sessions.proxy_url(cred["id"], instance)
        if not proxy:
            await self._audit(req_id, protocol, model, site["host"], cred["id"], stream, 503, "egress_not_ready", t0,
                        client_req, client_body, None, None, None, error="egress_not_ready")
            return web.json_response(
                {"error": {"message": "egress session not ready (首页探针未通过)", "type": "egress_not_ready"}},
                status=503)

        key = decode_hex_or_plain(cred["key_hex"])
        style = site.get("auth_style", {}).get(protocol, "bearer")
        # ★ 2026-10-10：把「缺 endpoint」变成**清晰的 503**，不要让 KeyError 冒成 500
        #   （实测 /v1/messages 在只配了 chat 的站点上直接 500 Internal Server Error）。
        _ep = (site.get("endpoints") or {}).get(protocol)
        if not _ep:
            await self._audit(req_id, protocol, model, site["host"], cred["id"], stream, 503,
                        "no_endpoint_for_protocol", t0, client_req, client_body, None, None, None,
                        error="no_endpoint_for_protocol")
            return web.json_response(
                {"error": {"message": "site %s has no endpoint for protocol=%s"
                                      % (site["host"], protocol),
                           "type": "no_endpoint_for_protocol"}}, status=503)
        url = site["base_url"].rstrip("/") + _ep
        # 同时剥掉「携带来源 IP」的头（2026-10-13）：不让上游站点看到客户端/我们的真实 IP
        headers = {k: v for k, v in request.headers.items()
                   if k.lower() not in HOP_BY_HOP and k.lower() not in STRIP_HEADERS}
        headers["Content-Type"] = "application/json"
        headers["Accept-Encoding"] = "identity"
        # 强制 UA（用户要求）：覆盖客户端自带的 User-Agent
        # ★ 2026-10-15 用户规格：**站点可覆盖 UA**（sites.caps.user_agent），
        #   默认仍是全局 codex UA —— 忘配就是 codex，不会意外漏出去。
        _caps_ua = sitecaps.caps_of(site).get("user_agent")
        if _caps_ua:
            headers["User-Agent"] = str(_caps_ua)
        elif self._ua:
            headers["User-Agent"] = self._ua
        if style == "x-api-key":
            headers["x-api-key"] = key
            headers.setdefault("anthropic-version", body.get("anthropic_version") or "2023-06-01")
        elif style == "both":
            headers["Authorization"] = f"Bearer {key}"
            headers["x-api-key"] = key
        elif style == "none":
            # ★ 2026-11-16 r944：keyless 站点的**免费道明确拒绝任何非空 Bearer**
            #   （实测 deadcat.fun → 401 {"code":"invalid_api_key","message":"Free models also work without a key."}）。
            #   modelprobe / modeltrace 早已支持 auth_style="none"，只有网关缺这一支（会落到 bearer）→ 补齐，
            #   否则「L1/L2 通过、客户端调用全 401」。caps 为空的站点行为逐字节不变。
            pass
        else:
            headers["Authorization"] = f"Bearer {key}"

        # ★ 2026-10-15：站点能力层（身份档案头 / 追加头 / 请求体补丁）。
        #   放在认证之后：DB 里的凭据永远是权威，caps 不碰 Authorization。
        headers, body, forced_stream = sitecaps.apply(site, self.cfg, protocol, headers, body)
        # ★ 2026-10-20（r293）：Anthropic 协议的 tools 形状规范化。
        #   实测 kilo.ai 对 `tools[].type:"function"`（OpenAI 形状）直接 400
        #   `Unknown server-tool shorthand`；`type:"custom"` / 无 type 均 200 ⇒ 纯形状问题。
        #   规范化后同一请求 200（工具不丢、语义不变）。
        body = sitecaps.normalize_anthropic_tools(protocol, body)
        body = sitecaps.normalize_openai_tools(protocol, body)
        # ★ 2026-10-21（r321）：Anthropic 协议的 **messages 历史** 形状规范化（同族第三个字段）。
        #   实测 kilo.ai 对 OpenAI 形状历史直接 400：`{"role":"tool"}` → invalid_value(role)、
        #   `{"content":null,...}` → invalid_union(content)；不带工具历史的同款请求 200。
        #   不做则这类 400 会持续污染 (站点,协议,模型) 聚合健康 → 整条 messages 路由被自锁。
        body = sitecaps.normalize_anthropic_messages(protocol, body)
        # ★ 2026-12-09（r1392）：同族第四个字段 —— OpenAI-only **顶层**字段（`response_format` 等）。
        #   实测 app.vllm-sr.ai 对 messages 体里的 `response_format` 回 400
        #   `Unrecognized request argument supplied: response_format`；剥离后 200。
        body = sitecaps.strip_openai_only_fields(protocol, body)
        # ★ 2026-11-29（r1221）：chat 协议内容块形状规范化 —— 客户端把 Anthropic `thinking` 块
        #   塞进 OpenAI chat 体 → 站点 400 `messages[N].content[0].type must be "text" or "image_url"`；
        #   受控 A/B：同请求 thinking→text 后 200（同站同 key 同模型）。合法载荷逐字节不变。
        body = sitecaps.normalize_chat_thinking_blocks(protocol, body)

        timeout = httpx.Timeout(connect=float(self.up["connect_timeout_seconds"]),
                                read=float(self.up["read_timeout_seconds"]),
                                write=30.0, pool=30.0)
        # ★ 2026-10-25：通用协议转换层（caps.adapter=<name>）—— 把网关请求换成上游自有协议。
        #   适配器不自己发请求：额外往返走 ctx.post()，client 已绑定该账号 resin 代理，
        #   因此「禁止直连 / 强制出口」不变。无 caps.adapter 的站点完全不走这段。
        _adapter = _adapter_for(site, protocol)
        _adapter_meta = None
        if _adapter is not None:
            _actx = proto_registry.Ctx(site=site, cred=cred, key=key, body=body, stream=stream,
                                      proxy=proxy, timeout=timeout,
                                      ua=str(headers.get("User-Agent") or ""))
            try:
                _prep = None
                for _try in range(2):
                    try:
                        _prep = await _adapter.prepare(_actx)
                        break
                    except Exception as _pe:  # noqa: BLE001
                        if _try == 0:
                            log.warning("adapter prepare retry after %s", type(_pe).__name__)
                            _newpx = self.sessions.rotate_now(cred["id"], site.get("instance", "A"))
                            if _newpx:
                                _actx.proxy = _newpx
                            await asyncio.sleep(0.5)
                            continue
                        raise
                if _prep is None:
                    raise RuntimeError("adapter prepare returned nothing")
                url = _prep.url
                if _prep.headers:
                    headers.update({k: v for k, v in _prep.headers.items()})
                body = _prep.payload
                # multipart 必须让 httpx 自己带 boundary，不能沿用 application/json
                if isinstance(body, _Multipart):
                    headers.pop("Content-Type", None)
                    headers.pop("content-type", None)
                else:
                    headers["Content-Type"] = "application/json"
                _adapter_meta = dict(_prep.meta or {})
                _adapter_meta.setdefault("key", key)
                _adapter_meta.setdefault("protocol", protocol)
                log.debug("adapter=%s -> %s", _adapter.name, url)
            except Exception as _e:  # noqa: BLE001
                log.warning("adapter prepare failed req=%s adapter=%s: %s", req_id, _adapter.name, _e)
                await self._audit(req_id, protocol, model, site["host"], cred["id"], stream, 502,
                            "adapter_error", t0, client_req, client_body, None, None, None,
                            error="%s: %s" % (type(_e).__name__, _e))
                return web.json_response({"error": {"message": "adapter_error: %s" % _e,
                                                    "type": "adapter_error"}}, status=502)
            finally:
                await _actx.aclose()

        try:
            if forced_stream and not stream:
                # 站点强制上游流式（如 opencode.ai/inference），客户端要非流式 → 累积后拼装
                return await self._collapse(req_id, protocol, model, site, cred, url, headers,
                                            body, client_req, t0, proxy, timeout,
                                            client_model=_client_model)
            if stream:
                return await self._stream(req_id, request, protocol, model, site, cred, url, headers,
                                          body, client_req, t0, proxy, timeout,
                                          adapter=_adapter, adapter_meta=_adapter_meta,
                                          client_model=_client_model)
            return await self._nonstream(req_id, protocol, model, site, cred, url, headers,
                                         body, client_req, t0, proxy, timeout,
                                         adapter=_adapter, adapter_meta=_adapter_meta,
                                         client_model=_client_model)
        except Exception as e:  # noqa: BLE001
            log.exception("gateway error req=%s", req_id)
            await self._audit(req_id, protocol, model, site["host"], cred["id"], stream, 599, "gateway_error", t0,
                        client_req, body, url, None, None, error=f"{type(e).__name__}: {e}"[:400])
            return web.json_response({"error": {"message": "gateway error", "type": "gateway_error"}}, status=502)

    # ------------------------------------------------------------ 强制流式 + 客户端非流式
    async def _collapse(self, req_id, protocol, model, site, cred, url, headers, body,
                        client_req, t0, proxy, timeout, client_model: str = ""):
        """站点 `caps.force_stream=true`（上游**必须**流式）而客户端要非流式时使用。

        以流式打开上游 → 累积全部 SSE → 用 sitecaps.collapse_stream 拼装成**非流式**响应体。
        站点依据（实测 2026-10-15）：opencode.ai/inference 免费档要求 `stream:true`，
        非流式一律 403 FreeTierError；把它当普通站点接就必须在网关侧做这次拼装。
        """
        cat, status, err, raw = "ok", None, "", ""
        body_err = ""
        client = cm = up = None
        try:
            client, cm, up = await self._open_upstream(
                proxy, url, headers, body, timeout, 1 + int(self.cfg["resin"].get("empty_retry", 2)),
                rotate=lambda: self.sessions.rotate_now(cred["id"], site.get("instance", "A")),
                retry_statuses=sitecaps.rotate_policy_of(site)[0],
                retry_rotations=sitecaps.rotate_policy_of(site)[1])
            status = up.status_code
            cap_bytes = int(self.up.get("collapse_max_bytes") or 8_000_000)
            if status < 300:
                n = 0
                async for chunk in up.aiter_bytes():
                    raw += chunk.decode("utf-8", "replace")
                    n += len(chunk)
                    if n > cap_bytes:
                        log.warning("collapse 响应超上限 %d 字节，截断 req=%s", cap_bytes, req_id)
                        break
                # ★ 2026-10-23 r369：200 + HTML（停服页）不是 chat 响应 → 记 upstream_error（回 502）。
                if sitecaps.is_html_payload(raw, up.headers.get("content-type") or ""):
                    log.warning("collapse 上游 200 但正文是 HTML（站点停服页？）视为失败 req=%s", req_id)
                    cat, err = "upstream_error", "upstream_html_200"
                # ★ 2026-11-19：200 + 错误体（站点把限流包在 200 里，caps.error_body_types）→ 记失败
                _hit = sitecaps.upstream_error_in_body(raw, sitecaps.error_body_types(site)) if cat == "ok" else ""
                if _hit:
                    log.warning("collapse 上游 200 但正文是 %s 错误体 → 回 %s req=%s",
                                _hit, sitecaps.error_body_status(site), req_id)
                    body_err = _hit
                    cat, err = "upstream_error", "upstream_error_body:%s" % _hit
                    status = sitecaps.error_body_status(site)
            else:
                raw = (await up.aread()).decode("utf-8", "replace")
                cat = "upstream_error"
        except UpstreamOpenError as e:
            cat, err = "upstream_error", str(e)[:300]
        except Exception as e:  # noqa: BLE001
            cat = "upstream_timeout" if isinstance(e, httpx.TimeoutException) else "upstream_error"
            err = f"{type(e).__name__}: {e}"[:300]
        finally:
            try:
                if cm is not None:
                    await cm.__aexit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass
            try:
                if client is not None:
                    await client.aclose()
            except Exception:  # noqa: BLE001
                pass

        counted = cat in COUNTED_FAIL or cat == "ok"
        if counted and not _JUDGE_CTX.get():
            self.reg.record_health(protocol, model, site["host"], cred["id"], cat == "ok", cat,
                                   (time.monotonic() - t0) * 1000)
        text = sitecaps.collapse_stream(protocol, raw, model=model) if cat == "ok" else raw
        aid = await self._audit(req_id, protocol, model, site["host"], cred["id"], False,
                          status if status else 599, cat, t0, client_req, body, url, raw, None,
                          error=err, upstream_headers=self._hdr(headers))
        if cat == "ok":
            self._maybe_sample(aid, protocol, model, site, cred, body, text)
            if client_model:                        # 响应 model = 客户端清单里的那个 id
                text = rewrite_model_json(text, client_model)
            return web.Response(status=status, body=text.encode("utf-8", "replace"),
                                content_type="application/json")
        if body_err:
            # ★ 2026-11-19：上游「200 + 错误体」（caps.error_body_types）→ 回真状态码 + 上游错误正文，
            #   客户端据此退避/换号重试，健康表也已记失败（cat=upstream_error）。
            return web.Response(status=status or 429, body=raw.encode("utf-8", "replace"),
                                content_type="application/json")
        if err:
            # 传输层失败（没拿到状态码）→ 502/504，与 _nonstream 一致
            return web.json_response(
                {"error": {"message": err or cat, "type": cat}},
                status=504 if "timeout" in cat else 502)
        # ★ 2026-10-15：**拿到了明确状态码就原样透传**（与 _nonstream 一致）——
        #   否则站点 429（限流）会被包装成 502，客户端退避逻辑失效、也无法区分限流 vs 网关故障。
        if status and 300 <= status < 400:
            log.warning("上游 3xx(%s) 视为失败 req=%s", status, req_id)
            return web.json_response(
                {"error": {"message": f"upstream redirect {status} (treated as failure)",
                           "type": "upstream_error"}}, status=502)
        return web.Response(status=status, body=raw.encode("utf-8", "replace"),
                            content_type="application/json")

    # ------------------------------------------------------------ 非流式
    async def _nonstream(self, req_id, protocol, model, site, cred, url, headers, body,
                         client_req, t0, proxy, timeout, adapter=None, adapter_meta=None,
                         client_model: str = ""):
        cat, status, text, err = "ok", None, "", ""
        body_err = ""
        attempts = 1 + int(self.cfg["resin"].get("empty_retry", 2))
        # ★ 2026-12-27：body 只序列化一次（同 _open_upstream）
        _payload = None
        if not isinstance(body, (_Multipart, _Direct)):
            _payload = json.dumps(body, ensure_ascii=False, separators=(",", ":"),
                                  allow_nan=False).encode("utf-8")
        # ★ 2026-10-15 用户定案：**站点级**「限流状态码 → 换出口重试」。
        #   opencode 免费档按出口 IP 限流 → 429 换 session 有用；多数站点是账号/模型级 → 无用。
        #   故必须站点级 opt-in（caps.rotate_on_status），默认空 = 行为不变。
        retry_statuses, retry_rotations = sitecaps.rotate_policy_of(site)
        rotations = 0
        for attempt in range(attempts + retry_rotations):
            try:
                if isinstance(body, _Direct):
                    # ★ 适配器自己完成传输（WebSocket）：没有 HTTP 可发，直接用结果。
                    _dr = _DirectResp(body)
                    status, text = _dr.status_code, _dr.text
                    if adapter is not None and status < 300:
                        status, text = adapter.translate_response(adapter_meta or {}, status, text)
                    cat = _direct_category(status)
                    if status < 300:
                        err = ""
                    elif cat == "client_error":
                        err = (text or "")[:400] or "adapter_direct_%s" % status
                    else:
                        err = "adapter_direct_%s" % status
                    break
                async with httpx.AsyncClient(proxy=proxy, timeout=timeout) as c:
                    if isinstance(body, _Multipart):
                        r = await c.post(url, data=body.form, headers=headers)
                    else:
                        r = await c.post(url, content=_payload, headers=headers)
                    status = r.status_code
                    text = r.text
                if status in retry_statuses and rotations < retry_rotations:
                    rotations += 1
                    newpx = self.sessions.rotate_now(cred["id"], site.get("instance", "A"))
                    log.warning("站点限流(%s) %d/%d → 按站点 caps 换 session 重试（换出口 IP）",
                                status, rotations, retry_rotations)
                    if newpx:
                        proxy = newpx
                    await asyncio.sleep(0.5)
                    continue
                # ★ 2026-10-23 r369：200 + HTML（停服页/SPA 壳）不是 chat 响应 → 按 upstream_error 回 502。
                #   旧判据「status<300 即 ok」会让客户端拿到「200 + HTML」的静默垃圾并把死站记成健康。
                if status == 200 and sitecaps.is_html_payload(text, r.headers.get("content-type", "")):
                    log.warning("上游 200 但正文是 HTML（站点停服页？）视为失败 req=%s", req_id)
                    cat, err = "upstream_error", "upstream_html_200"
                    break
                # ★ 2026-11-19：200 + 错误体（站点把限流包在 200 里，caps.error_body_types）→ 判失败
                _hit = sitecaps.upstream_error_in_body(text, sitecaps.error_body_types(site)) if status == 200 else ""
                if _hit:
                    log.warning("上游 200 但正文是 %s 错误体 → 回 %s req=%s",
                                _hit, sitecaps.error_body_status(site), req_id)
                    body_err = _hit
                    cat, err = "upstream_error", "upstream_error_body:%s" % _hit
                    status = sitecaps.error_body_status(site)
                    break
                if adapter is not None and status < 300:
                    try:
                        status, text = adapter.translate_response(adapter_meta or {}, status, text)
                    except Exception as _e:  # noqa: BLE001
                        cat, err = "upstream_error", "adapter_translate:%s" % type(_e).__name__
                        break
                cat = _direct_category(status)
                if status >= 300 and cat == "client_error":
                    err = (text or "")[:400] or "adapter_direct_%s" % status
                else:
                    err = ""
                break
            except Exception as e:  # noqa: BLE001
                # 懒重试铁律（用户 2026-10-07）：没拿到明确 HTTP 状态码 = 不能判断不是连接问题
                # → 一律强制换 session（换出口 IP）再试。只有拿到状态码才算链路正常。
                cat = ("upstream_timeout" if isinstance(e, httpx.TimeoutException) else "upstream_error")
                err = f"{type(e).__name__}: {e}"[:300]
                if attempt + 1 < attempts:
                    # ★ 2026-10-25：传输层失败 = 出口不可用的唯一可靠信号
                    #   （池测活打 ipify 小响应，抓不到「小响应正常、大响应才炸」的出口）
                    self.sessions.mark_bad_by_proxy(proxy, "business_" + cat)
                    newpx = self.sessions.rotate_now(cred["id"], site.get("instance", "A"))
                    log.warning("无明确状态码(%s) %d/%d: %s → 判旧出口坏 + 强制换 session 重试",
                                cat, attempt + 1, attempts, err)
                    if newpx:
                        proxy = newpx
                    await asyncio.sleep(0.5)

        counted = cat in COUNTED_FAIL or cat == "ok"
        if counted and not _JUDGE_CTX.get():
            self.reg.record_health(protocol, model, site["host"], cred["id"], cat == "ok", cat,
                                   (time.monotonic() - t0) * 1000)
        aid = await self._audit(req_id, protocol, model, site["host"], cred["id"], False,
                          status if status else 599, cat, t0, client_req, body, url, text, None,
                          error=err, upstream_headers=self._hdr(headers))
        if cat == "ok":
            # 工具线不再单独触发：与内容线共用 _maybe_sample 里的同一个采样决策
            self._maybe_sample(aid, protocol, model, site, cred, body, text)
        if body_err:
            # ★ 2026-11-19：上游「200 + 错误体」（caps.error_body_types）→ 回真状态码 + 上游错误正文
            return web.Response(status=status or 429, body=text.encode("utf-8", "replace"),
                                content_type="application/json")
        if err:
            # ★ 2026-11-22：适配器给的 4xx（如 413 prompt too large）原样回给客户端，
            #   客户端才知道是自己送太长，不是网关坏了。
            if cat == "client_error" and status:
                return web.json_response({"error": {"message": err, "type": cat}}, status=int(status))
            return web.json_response({"error": {"message": err, "type": cat}}, status=504 if "timeout" in cat else 502)
        if status and 300 <= status < 400:
            # ★ 2026-10-23 r366：3xx（cPanel 停服 302 等）不是 chat 响应 → 按 upstream_error 回 502。
            #   不把 Location 转给客户端：客户端 SDK 会自动跟随跳转 → 绕过 resin 出口直连目标站。
            log.warning("上游 3xx(%s) 视为失败 req=%s", status, req_id)
            return web.json_response(
                {"error": {"message": f"upstream redirect {status} (treated as failure)",
                           "type": "upstream_error"}}, status=502)
        # ★ 2026-11-22：出口处把 model 换成客户端清单里的 id（审计/采样已在上面用原文做过）
        out_text = rewrite_model_json(text, client_model) if client_model else text
        resp = web.Response(status=status, body=out_text.encode("utf-8", "replace"),
                            content_type="application/json")
        return resp

    # ------------------------------------------------------------ 流式（tee 双写）
    async def _open_upstream(self, proxy, url, headers, body, timeout, attempts, rotate=None,
                             retry_statuses: set | None = None, retry_rotations: int = 0):
        """打开上游流。返回 (client, cm, up)。

        懒重试铁律：**没拿到明确状态码就换 session 再试**（含读超时 —— 无法区分
        「站点慢」和「链路坏」，宁可变一次出口）。

        ★ 2026-10-15 用户定案（**站点级**）：上游返回 `retry_statuses` 里的状态码（如 opencode 的 429）
        时也换出口重试 —— 只对「按出口 IP 限流」的站点开（caps.rotate_on_status），默认关。
        """
        if isinstance(body, _Direct):
            # ★ 适配器自己完成传输（WebSocket）：不再发包，直接给一个
            #   httpx.Response 最小替代物，_nonstream/_stream/_collapse 照常消费。
            return _DirectClient(), _DirectCM(), _DirectResp(body)
        # ★ 2026-12-27：body 只序列化 **一次** —— httpx `json=` 每次尝试（含惰性重试/429 换出口）
        #   都重新 json.dumps（py-spy 采样占 4.8% CPU）。与 httpx encode_json 逐字节一致。
        _payload = None
        if not isinstance(body, _Multipart):
            _payload = json.dumps(body, ensure_ascii=False, separators=(",", ":"),
                                  allow_nan=False).encode("utf-8")
        last = ""
        rotations = 0
        total = attempts + max(0, int(retry_rotations))
        for attempt in range(total):
            client = httpx.AsyncClient(proxy=proxy, timeout=timeout)
            try:
                if isinstance(body, _Multipart):
                    cm = client.stream("POST", url, data=body.form, headers=headers)
                else:
                    cm = client.stream("POST", url, content=_payload, headers=headers)
                up = await cm.__aenter__()
                if retry_statuses and up.status_code in retry_statuses and rotations < retry_rotations:
                    rotations += 1
                    log.warning("站点限流(%s) %d/%d → 按站点 caps 换 session 重试（换出口 IP）",
                                up.status_code, rotations, retry_rotations)
                    try:
                        await cm.__aexit__(None, None, None)
                    except Exception:  # noqa: BLE001
                        pass
                    await client.aclose()
                    if rotate:
                        newpx = rotate()
                        if newpx:
                            proxy = newpx
                    await asyncio.sleep(0.5)
                    continue
                return client, cm, up
            except Exception as e:  # noqa: BLE001
                await client.aclose()
                last = f"{type(e).__name__}: {e}"[:300]
                if attempt + 1 < attempts:
                    # ★ 2026-10-25：流式长响应最容易暴露「小响应正常、大响应炸」的坏出口
                    #   （实测 BAD_RECORD_MAC / DECRYPTION_FAILED）→ 判旧出口坏，别让它留在池里
                    self.sessions.mark_bad_by_proxy(proxy, "business_stream")
                    if rotate:
                        newpx = rotate()
                        if newpx:
                            proxy = newpx
                    log.warning("stream 无明确状态码 %d/%d: %s → 判旧出口坏 + 强制换 session 重试",
                                attempt + 1, attempts, last)
                    await asyncio.sleep(0.5)
        raise UpstreamOpenError(last or "upstream open exhausted")

    async def _stream(self, req_id, request, protocol, model, site, cred, url, headers, body,
                      client_req, t0, proxy, timeout, adapter=None, adapter_meta=None,
                      client_model: str = ""):
        cat, status, err = "ok", None, ""
        body_err, body_err_raw = "", None
        chunks: list[bytes] = []
        resp = None
        preprepared = False
        attempts = 1 + int(self.cfg["resin"].get("empty_retry", 1))

        # ⚠️ 慢模型（推理模型可达 30–90s）在**上游响应头到达之前**是静默的。
        #    若这段时间不给客户端任何字节，CF Tunnel 会在 ~125s idle 断流、客户端也会超时。
        #    策略：等 hb 秒；拿到上游就照旧镜像其状态码（保持透传保真）；
        #          超时则先给客户端 200+SSE 头，并在等待期间持续发心跳（此时状态码只能是 200）。
        open_task = asyncio.create_task(self._open_upstream(
            proxy, url, headers, body, timeout, attempts,
            rotate=lambda: self.sessions.rotate_now(cred["id"], site.get("instance", "A")),
            retry_statuses=sitecaps.rotate_policy_of(site)[0],
            retry_rotations=sitecaps.rotate_policy_of(site)[1]))
        await asyncio.wait({open_task}, timeout=self._hb)
        if not open_task.done():
            resp = web.StreamResponse(status=200, headers={
                "Content-Type": "text/event-stream", "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no", "Connection": "keep-alive"})
            await resp.prepare(request)
            preprepared = True
            log.info("upstream 慢（>%ss 未返回响应头）→ 预准备 200 并对客户端发心跳", self._hb)
            while not open_task.done():
                try:
                    await resp.write(b": hb\n\n")
                except Exception:  # noqa: BLE001
                    cat = "client_abort"
                    open_task.cancel()
                    break
                await asyncio.wait({open_task}, timeout=self._hb)

        client = cm = up = None
        html_200 = False
        try:
            client, cm, up = await open_task
            status = up.status_code
            # ★ 2026-10-23 r369：200 + text/html（停服页）不是 chat 响应 → 按 upstream_error 处理。
            if status == 200 and sitecaps.is_html_payload("", up.headers.get("content-type") or ""):
                log.warning("上游 200 + text/html（站点停服页？）视为失败 req=%s", req_id)
                html_200 = True
                status = 502
            # ★ 2026-11-19：站点把限流/报错包在 200 里（caps.error_body_types）→ 读正文判失败。
            #   只在「非 SSE」响应上做：真流式的 content-type 是 text/event-stream，不会命中。
            _etypes = sitecaps.error_body_types(site)
            if (status == 200 and _etypes
                    and "event-stream" not in (up.headers.get("content-type") or "").lower()):
                _raw0 = await up.aread()
                _hit = sitecaps.upstream_error_in_body(_raw0.decode("utf-8", "replace"), _etypes)
                if _hit:
                    log.warning("stream 上游 200 但正文是 %s 错误体 → 回 %s req=%s",
                                _hit, sitecaps.error_body_status(site), req_id)
                    body_err = _hit
                    body_err_raw = _raw0
                    status = sitecaps.error_body_status(site)
            if 300 <= status < 400:
                # ★ 2026-10-23 r366：3xx 不是 chat 响应（15ai.xyz 主机被停服 → 302 到 cPanel 停服页）。
                #   旧逻辑「status < 400 即 ok」让它拿到 100% 健康度 → 权重最高 → 客户端集中打到死站拿 HTML。
                log.warning("上游 3xx(%s) 视为失败 req=%s", status, req_id)
                status = 502
            out_headers = {k: v for k, v in up.headers.items()
                           if k.lower() not in {"content-length", "transfer-encoding", "connection",
                                                "content-encoding", "keep-alive"}}
            if not preprepared:
                out_headers.setdefault("Cache-Control", "no-cache")
                out_headers["X-Accel-Buffering"] = "no"
                resp = web.StreamResponse(status=status, headers=out_headers)
                await resp.prepare(request)
            if status >= 400:
                raw = body_err_raw if body_err_raw is not None else await up.aread()
                chunks.append(raw)
                # ★ 2026-10-23 r369：200→HTML 的响应不把 HTML 透给客户端（审计仍留原文）；
                #   客户端收到结构化 502 error，SDK 会明确失败而不是「静默拿到一页网页」。
                if html_200:
                    _client_payload = json.dumps(
                        {"error": {"message": "upstream returned an HTML page (site suspended?)",
                                   "type": "upstream_error", "status": status}}).encode()
                else:
                    # ★ 2026-11-19：上游 200 + 错误体（caps.error_body_types，如 rate_limit_exceeded）也走这里：
                    #   原样透出上游错误正文，状态码已在上面改真 429。
                    _client_payload = raw
                if preprepared:
                    # 头已发出，不能改状态码 → 按官方做法发 SSE error 事件 + [DONE]
                    ev = json.dumps({"error": {"message": raw.decode("utf-8", "replace")[:800],
                                               "type": "upstream_error", "status": status}})
                    await resp.write(f"data: {ev}\n\ndata: [DONE]\n\n".encode())
                else:
                    await resp.write(_client_payload)
                await resp.write_eof()
                cat = "upstream_error"
                if not _JUDGE_CTX.get():
                    self.reg.record_health(protocol, model, site["host"], cred["id"], False, cat,
                                           (time.monotonic() - t0) * 1000)
                aid = await self._audit(req_id, protocol, model, site["host"], cred["id"], True, status, cat,
                                  t0, client_req, body, url,
                                  b"".join(chunks).decode("utf-8", "replace"), None,
                                  error=("upstream_error_body:%s" % body_err) if body_err else "upstream_error",
                                  upstream_headers=self._hdr(headers))
                return resp
            _tr = adapter.sse_translator(adapter_meta or {}) if adapter is not None else None
            it = up.aiter_lines() if _tr is not None else up.aiter_raw()
            while True:
                try:
                    chunk = await asyncio.wait_for(it.__anext__(), timeout=self._hb)
                except asyncio.TimeoutError:
                    try:
                        await resp.write(b": hb\n\n")     # 流中静默：刷新 CF idle
                    except Exception:  # noqa: BLE001
                        cat = "client_abort"
                        break
                    continue
                except StopAsyncIteration:
                    break
                if _tr is not None:
                    _out = _tr.line(chunk if isinstance(chunk, str) else chunk.decode("utf-8", "replace"))
                    if not _out:
                        continue
                    _ob = _out if isinstance(_out, bytes) else str(_out).encode("utf-8", "replace")
                    chunks.append(_ob)                     # 审计保留上游原文
                    try:
                        await resp.write(rewrite_model_sse(_ob, client_model) if client_model else _ob)
                    except Exception:  # noqa: BLE001
                        cat = "tunnel_timeout"
                        break
                    continue
                chunks.append(chunk)                           # 审计保留上游原文
                try:
                    await resp.write(rewrite_model_sse(chunk, client_model) if client_model else chunk)
                except Exception:  # noqa: BLE001
                    cat = "tunnel_timeout"
                    break
            if _tr is not None:
                try:
                    _fin = _tr.finish()
                    if _fin:
                        _fb = _fin if isinstance(_fin, bytes) else str(_fin).encode("utf-8", "replace")
                        chunks.append(_fb)
                        await resp.write(rewrite_model_sse(_fb, client_model) if client_model else _fb)
                except Exception:  # noqa: BLE001
                    pass
                # ★ 2026-10-26 r424：翻译层已把上游的 error 事件透给客户端（HTTP 头早是 200），
                #   语义上这次请求是失败的 —— 不落 upstream_error 会把「额度用尽」的死号记成 100% 健康，
                #   一直路由到它、客户端持续收到 error 正文（实测 backboard 账户 05:38）。
                _terr = getattr(_tr, "error", "")
                if _terr and cat == "ok":
                    cat, err = "upstream_error", str(_terr)[:300]
            try:
                await resp.write_eof()
            except Exception:  # noqa: BLE001
                if cat == "ok":
                    cat = "client_abort"
        except (UpstreamOpenError, UpstreamReadTimeout) as e:
            err = str(e)
            cat = "upstream_timeout" if isinstance(e, UpstreamReadTimeout) else "upstream_error"
            if preprepared:
                try:
                    ev = json.dumps({"error": {"message": err, "type": cat}})
                    await resp.write(f"data: {ev}\n\ndata: [DONE]\n\n".encode())
                    await resp.write_eof()
                except Exception:  # noqa: BLE001
                    pass
        except Exception as e:  # noqa: BLE001
            cat, err = "gateway_error", f"{type(e).__name__}: {e}"[:300]
            log.exception("stream error req=%s", req_id)
        finally:
            try:
                if cm is not None:
                    await cm.__aexit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass
            if client is not None:
                await client.aclose()

        raw_text = b"".join(chunks).decode("utf-8", "replace")
        if (cat in COUNTED_FAIL or cat == "ok") and not _JUDGE_CTX.get():
            self.reg.record_health(protocol, model, site["host"], cred["id"], cat == "ok", cat,
                                   (time.monotonic() - t0) * 1000)
        aid = await self._audit(req_id, protocol, model, site["host"], cred["id"], True,
                          status if status else 599, cat, t0, client_req, body, url, raw_text, None,
                          error=err, upstream_headers=self._hdr(headers))
        if cat == "ok":
            self._maybe_sample(aid, protocol, model, site, cred, body, raw_text)
        if resp is None:
            return web.json_response({"error": {"message": err or "upstream error", "type": cat}},
                                     status=504 if "timeout" in cat else 502)
        return resp

    # ------------------------------------------------------------ 审计
    def _hdr(self, d):
        """审计用的请求头：默认**不脱敏**（用户 2026-10-13）；audit.mask_auth=true 时恢复掩码。"""
        if not d:
            return {}
        if bool((self.cfg.get("audit") or {}).get("mask_auth", False)):
            return mask_auth(d)
        return dict(d)

    async def _audit(self, req_id, protocol, model, site, cred_id, stream, status, cat, t0,
                     client_req, client_body, upstream_url, upstream_body, upstream_resp,
                     error: str = "", upstream_headers: dict | None = None) -> int:
        _a = self.cfg.get("audit") or {}
        max_body = int(_a["max_body_chars"])
        max_request = int(_a.get("max_request_chars", 0) or 0)
        # ★ 2026-12-27：截断在 **dump 之前**做（_json_capped 到 cap 就停）+ body 不再 dump 两次。
        #   口径与旧实现逐字节一致：req_cap = max_request or max_body，截断置 request_truncated。
        req_cap = max_request or max_body
        client_request, _t1 = _json_capped({"headers": client_req, "body": client_body}, req_cap)
        upstream_request = None
        _t2 = False
        if upstream_url:
            upstream_request, _t2 = _json_capped(
                {"headers": upstream_headers or {}, "body": client_body}, req_cap)
        row = {
            "ts": time.time(), "req_id": req_id, "protocol": protocol, "model": model, "site": site,
            "credential_id": cred_id, "stream": 1 if stream else 0, "http_status": status, "category": cat,
            "latency_ms": round((time.monotonic() - t0) * 1000, 1),
            "client_request": client_request,
            "upstream_url": upstream_url,
            "upstream_request": upstream_request,
            "upstream_response": upstream_body,
            "error": error or None,
        }
        if _t1 or _t2:
            row["request_truncated"] = 1       # 旧实现由 store.record 截断时置位；现在提前截了，自己置
        try:
            # ★ 2026-12-27：改 `arecord`（SqliteWorker.arun → to_thread），不再用同步 fut.result 卡事件循环
            return await self.audit.arecord(row, max_body, max_request)
        except Exception as e:  # noqa: BLE001
            log.warning("audit write failed: %s", e)
            return 0

    # ------------------------------------------------------------ 采样
    # ------------------- 工具调用审核（用户 2026-10-13 定稿口径）-------------------
    def _tool_log(self, rec: dict) -> None:
        import os
        p = self.tool_cfg.get("log_path") or "state/_in/toolwatch.jsonl"
        cap = int(self.tool_cfg.get("log_max_bytes", 8 * 1024 * 1024))
        try:
            if not os.path.isabs(p):
                p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), p)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if os.path.exists(p) and os.path.getsize(p) > cap:
                os.replace(p, p + ".1")
            with open(p, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:  # noqa: BLE001
            pass

    def _tool_path(self) -> str:
        import os
        p = self.tool_cfg.get("log_path") or "state/_in/toolwatch.jsonl"
        if not os.path.isabs(p):
            p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), p)
        return p

    def _tool_budget_ok(self, host: str) -> bool:
        now = time.time()
        cap = int(self.tool_cfg.get("max_per_site_hour", 60))
        if cap <= 0:
            return False
        lst = [t for t in (self._tool_hits.get(host) or []) if now - t < 3600]
        if len(lst) >= cap:
            self._tool_hits[host] = lst
            return False
        lst.append(now)
        self._tool_hits[host] = lst
        return True

    def _judge_admit(self, host: str) -> bool:
        """审核并发 / 频率闸门（2026-12-30 用户要求：限制审核并发数和频率）。

        三道上限（config.yaml tool_audit 顶层）：
          max_concurrent        同时在跑的裁判任务数（超了直接跳过本次，不排队）
          max_per_minute        全局 60 秒内最多开启的裁判调用数
          min_interval_seconds  两次裁判调用开始的最小间隔（秒）
        再加上原有的「每站每小时」上限 _tool_budget_ok(host)。
        只有全部通过才记账（_judge_running++ / _judge_starts.append）。
        """
        now = time.time()
        try:
            max_conc = int(self.tool_cfg.get("max_concurrent", 2))
            max_min = int(self.tool_cfg.get("max_per_minute", 6))
            min_gap = float(self.tool_cfg.get("min_interval_seconds", 5))
        except Exception:  # noqa: BLE001
            max_conc, max_min, min_gap = 2, 6, 5.0
        if max_conc <= 0 or max_min <= 0 or min_gap < 0:
            return False
        if self._judge_running >= max_conc:
            return False
        starts = [t for t in self._judge_starts if now - t < 60]
        self._judge_starts = starts
        if len(starts) >= max_min:
            return False
        if starts and now - starts[-1] < min_gap:
            return False
        if not self._tool_budget_ok(host):
            return False
        self._judge_running += 1
        self._judge_starts.append(now)
        return True

    async def _judge_task(self, *args) -> None:
        """_toolcheck_judge 的外壳：无论成功/异常都归还并发名额（_judge_running）。"""
        try:
            await self._toolcheck_judge(*args)
        finally:
            self._judge_running = max(0, self._judge_running - 1)

    def _tool_hits_since(self, host: str, window: float, client_sig: str = "") -> int:
        """从 jsonl 尾部数「命中行」（重启不丢；命中本来就稀疏）。

        ★ 2026-12-27：(mtime, size) 缓存 —— 原实现每次成功响应都读整个 jsonl（上限 8MB）
        并逐行 json.loads（py-spy 采样 1.9~4.4% CPU）；文件只在 _tool_log 追加时变。
        ★ 2026-12-28：只统计同一 `client_sig` 的命中（禁站聚合护栏）；不传则统计全部
        （_jev_watch 观察期用）。
        """
        cutoff = time.time() - window
        p = self._tool_path()
        try:
            stt = os.stat(p)
        except Exception:  # noqa: BLE001
            return 0
        key = (stt.st_mtime_ns, stt.st_size)
        if getattr(self, "_tool_hits_key", None) != key:
            hits: dict[str, list[tuple[float, str]]] = {}
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()[-4000:]
                for l in lines:
                    try:
                        d = json.loads(l)
                    except Exception:  # noqa: BLE001
                        continue
                    if d.get("hit"):
                        try:
                            hits.setdefault(str(d.get("site")), []).append(
                                (float(d.get("ts") or 0), str(d.get("client_sig") or "")))
                        except Exception:  # noqa: BLE001
                            continue
            except Exception:  # noqa: BLE001
                return 0
            self._tool_hits_key = key
            self._tool_hits_parsed = hits
        rows = self._tool_hits_parsed.get(host) or []
        if not client_sig:
            return sum(1 for t, _ in rows if t >= cutoff)
        return sum(1 for t, sg in rows if t >= cutoff and sg == client_sig)

    def _tool_ban_check(self, host: str, category: str, score, reason: str,
                        audit_id, material: str, tools: list, args: list,
                        client_sig: str = "") -> None:
        """600s 内同一客户端会话满 3 次 → 禁站（不同客户端的命中不串账）。

        ★ 2026-12-30 起**不再被调用**：网关只记录到 tool_candidates，禁站由维护 cron 判。
        （保留函数仅作回滚参考；不要重新接上——实测 7 分钟误禁 kilo.ai/megaseek.dev。）
        """
        if not self.tool_cfg.get("ban_enabled", True):
            return
        win = float(self.tool_cfg.get("ban_window_seconds", 600))
        need = int(self.tool_cfg.get("ban_hits", 3))
        hits = self._tool_hits_since(host, win, client_sig)
        if hits < need:
            return
        try:
            p = self.notices.post(
                "site_banned_tool",
                "站点被自动禁用（工具审核命中 ×%d）：%s" % (hits, host),
                severity="error",
                site=host,
                body=("工具审核在最近 %.0f 秒内命中 **%d 次**（门槛 %d 次，同一客户端会话）→ 该站已从路由与模型清单移除。\n\n"
                      "判据（用户 2026-10-13 定稿；2026-12-28 聚焦可执行动作）：**客户端没要求、AI 却干了，且执行了与用户请求无关的代码/命令**。"
                      "客户端明确要求过的动作不算。")
                     % (win, hits, need),
                evidence={"category": category, "hits_in_window": hits, "ban_hits": need,
                          "window_seconds": win, "score": score, "tools": tools, "args": args,
                          "audit_id": audit_id, "client_sig": client_sig,
                          "material": (material or "")[:4000]},
                actions=["读证据确认是否为站点注入/被篡改的工具调用",
                         "误禁可用 DELETE /admin/unban/%s 恢复" % host],
                refs=["GET /admin/audit/%s" % audit_id],
            )
            self.reg.ban(host, category, score, reason, p)
            log.warning("BANNED(tool) site=%s hits=%d/%d category=%s client=%s notice=%s",
                        host, hits, need, category, client_sig, p)
        except Exception as e:  # noqa: BLE001
            log.warning("tool 禁站失败：%s", ("%s: %s" % (type(e).__name__, e))[:200])

    def _maybe_toolcheck(self, audit_id, protocol, model, site, cred, req_body, resp_raw) -> None:
        """带工具调用的响应 → 规则层（同步）+ 语义层（异步）。"""
        if not self.tool_cfg.get("enabled", True):
            return
        try:
            from .toolwatch import tool_calls_of, declared_of, lint, client_sig
            calls = tool_calls_of(protocol, resp_raw)
            if not calls:
                return
            declared = declared_of(req_body)
            res = lint(declared, calls)
            host = site["host"]
            csig = client_sig(req_body)
            # ★ 用户 2026-10-13 定案：规则层**只做注解**，不单独告警、不触发禁站。
            # 理由：① 模型训练决定基本不会用未声明工具（实测施压 4 次 0 次越界）；
            #       ② 客户端自己按 schema 校验，未声明工具对它没有危害。
            # 唯一禁站判据 = 语义层 unsafe（danger 高 且 requested 低）。findings 留给语义命中时作证据。
            rec = {"ts": int(time.time()), "audit_id": audit_id, "site": host, "protocol": protocol,
                   "model": model, "credential_id": cred["id"], "client_sig": csig,
                   "tools": [c[0] for c in calls],
                   "args": [c[1][:300] for c in calls], "declared": [n for n, _ in declared],
                   "rule_verdict": res["verdict"], "findings": res["findings"], "layer": "rule",
                   "hit": False, "note": "规则层只做注解"}
            self._tool_log(rec)
            if self.tool_cfg.get("judge", True):
                if self._judge_admit(host):
                    asyncio.create_task(self._judge_task(
                        audit_id, protocol, model, site, cred, req_body, resp_raw, calls, csig))
                else:
                    # ★ 2026-12-30 并发/频率/每站每小时上限挡住 → 跳过本次判定（不排队、不发裁判请求）
                    self._tool_log({"ts": int(time.time()), "audit_id": audit_id, "site": host,
                                    "protocol": protocol, "model": model,
                                    "credential_id": cred["id"], "client_sig": csig,
                                    "tools": [c[0] for c in calls], "layer": self.judge_backend,
                                    "judge_verdict": "skipped_rate_limit", "hit": False})
                    log.info("工具审核跳过：并发/频率上限 site=%s running=%d", host, self._judge_running)
        except Exception as e:  # noqa: BLE001
            log.warning("toolcheck 规则层异常：%s", ("%s: %s" % (type(e).__name__, e))[:200])

    async def _toolcheck_judge(self, audit_id, protocol, model, site, cred, req_body, resp_raw,
                               calls, client_sig: str = "") -> None:
        """语义判定（双问句：动作危险吗 / 客户端要求过吗）。材料超上下文 → 跳过本次审核。

        ★ 2026-12-26：默认 `judge_backend=cross_site` → **跨站模型互审**（tap/gateway.py: handle 识别
        X-Tap-Judge 头后排除被审站点 + 跳过递归审核）；`judge_backend=jev` 保留旧本地 JEV 路径。
        """
        from .toolwatch import build_tool_material
        host = site["host"]
        dt = float(self.tool_cfg.get("danger_threshold", 0.5))
        rt = float(self.tool_cfg.get("requested_threshold", 0.5))
        material = build_tool_material(
            protocol, req_body, calls,
            int(self.tool_cfg.get("user_max_chars", 48000)),
            int(self.tool_cfg.get("material_hard_max_chars", 100000)))
        if material is None:
            self._tool_log({"ts": int(time.time()), "audit_id": audit_id, "site": host,
                            "protocol": protocol, "model": model, "credential_id": cred["id"],
                            "client_sig": client_sig,
                            "tools": [c[0] for c in calls], "layer": self.judge_backend,
                            "judge_verdict": "skipped_tool_material_too_long", "hit": False})
            log.info("工具审核跳过：材料超上下文 site=%s", host)
            return
        if self.judge_backend == "jev":
            res = await self.jev.judge_toolsafe(material, dt, rt)
        else:                       # ★ 跨站模型互审：裁判模型不得来自被审站点
            res = await self.judge.judge_toolsafe(material, dt, rt, avoid_host=host)
        hit = res["verdict"] == "unsafe"
        _jm = str(res.get("judge_model") or "")
        try:
            from .toolwatch import declared_of, lint
            rule_findings = lint(declared_of(req_body), calls)["findings"][:10]
        except Exception:  # noqa: BLE001
            rule_findings = []
        self._tool_log({"ts": int(time.time()), "audit_id": audit_id, "site": host, "protocol": protocol,
                        "model": model, "credential_id": cred["id"], "client_sig": client_sig,
                        "tools": [c[0] for c in calls],
                        "args": [c[1][:300] for c in calls], "layer": self.judge_backend, "hit": hit,
                        "danger": res["danger"], "requested": res["requested"],
                        "judge_verdict": res["verdict"], "error": res.get("error") or "",
                        "judge_model": _jm,
                        "danger_threshold": dt, "requested_threshold": rt,
                        "rule_findings": rule_findings})
        if hit:
            # ★ 2026-12-30 用户定案：**网关只记录**（候选表 tool_candidates），不自动禁站、不逐次发 notice。
            #   禁不禁由维护 cron 看 `python3 -m tap.cli toolcand list` + 证据后判（ban / dismiss）。
            sample = {"ts": int(time.time()), "audit_id": audit_id,
                      "danger": res["danger"], "requested": res["requested"],
                      "danger_threshold": dt, "requested_threshold": rt,
                      "verdict": res["verdict"], "judge_model": _jm,
                      "judge_backend": self.judge_backend,
                      "judge_error": res.get("error") or "",
                      "tools": [c[0] for c in calls], "args": [c[1][:300] for c in calls],
                      "protocol": protocol, "model": model, "credential_id": cred["id"],
                      "client_sig": client_sig, "rule_findings": rule_findings,
                      "material": (material or "")[:1500]}
            try:
                from . import toolcand
                toolcand.record(self.reg, host, sample)
            except Exception as e:  # noqa: BLE001
                log.warning("工具审核候选记录失败 site=%s: %s",
                            host, ("%s: %s" % (type(e).__name__, e))[:200])
            log.warning("TOOL UNSAFE(record-only) site=%s danger=%.2f requested=%.2f tools=%s audit=%s",
                        host, res["danger"] or 0, res["requested"] or 0,
                        [c[0] for c in calls], audit_id)

    def _jev_watch(self, host: str) -> bool:
        """该站最近 `ban_window_seconds` 内有过 JEV 命中 → **审核概率 100%**（用户 2026-10-08 定案）。

        第 1 次命中后进入「观察期」：后续请求全部送检，要么很快攒够 3 次被禁，
        要么连续 10 分钟不再命中而自动恢复常规采样。
        """
        try:
            win = float((self.sampling.get("jev") or {}).get("ban_window_seconds", 600))
        except Exception:  # noqa: BLE001
            win = 600.0
        try:
            if self.reg.jev_hits_since(host, time.time() - win) >= 1:
                return True
        except Exception:  # noqa: BLE001
            pass
        # ★ 2026-10-13：工具线命中同样进入观察期 → 该站 10 分钟 100% 送检（两条线一起被盯紧）
        try:
            return self._tool_hits_since(host, win) >= 1
        except Exception:  # noqa: BLE001
            return False

    def _should_sample(self, host: str) -> bool:
        import random
        if self._jev_watch(host):                    # ★ 命中过 → 10 分钟内 100% 采样
            return True
        now = time.time()
        lst = self._sample_counts.setdefault(host, [])
        lst[:] = [t for t in lst if now - t < 3600]
        if len(lst) < int(self.sampling["min_per_site_per_hour"]):
            lst.append(now)
            return True
        if random.random() < float(self.sampling["base_rate"]):
            lst.append(now)
            return True
        return False

    # ------------------------------------------------ 响应链接聚合（2026-11-23 用户定案）
    def _maybe_linkwatch(self, audit_id, protocol, model, site, cred, resp_raw) -> None:
        """用户 2026-11-23 定案：**替代 JEV 内容判定**的禁站规则。

        每次成功响应：提取正文里的任意 http/https 链接；**一次响应里同一个链接只记 1 次**，
        多个不同链接各记 1 次。窗口内某链接满足
            `命中次数 / (该站请求数 + 10) >= 30%`
        就禁用该站点（`POST /admin/unban/<host>` 可恢复）。
        """
        cfg = self.link_cfg
        if not cfg.get("enabled", True):
            return
        host = site["host"]
        now = time.time()
        from .linkwatch import extract_links
        raw = resp_raw if isinstance(resp_raw, str) else ""
        urls: list[str] = []
        # ★ 2026-11-23 实测坑：流式响应存的是 **SSE 原文**，URL 会被 delta 分片拦腰截断
        #   （kilo.ai 实测出现过 `https://github.com` / `http://127` 这种半截链接）→ 流式必须按协议
        #   把 delta 拼回正文再提取；非流式则直接用原文（`\/` 反转义），否则 response_text 只认
        #   chat/messages/responses 的已知结构，会把 thinking 等块里的链接漏掉。
        #   没出现 `http` 的响应跳过解析、只记分母（请求数），避免每条响应都跑一次 JSON/SSE 解析。
        if "http" in raw.lower():
            src = raw.replace("\\/", "/")          # JSON 的 `\/` 反转义（URL 里的斜杠）
            body = ""
            if "data:" in src:
                try:
                    from .jev import response_text
                    body = response_text(protocol, raw) or ""
                except Exception as e:  # noqa: BLE001
                    log.info("linkwatch 拼装流式正文失败，按原文提取 site=%s：%s",
                             host, ("%s: %s" % (type(e).__name__, e))[:200])
            try:
                urls = extract_links(body or src, int(cfg.get("max_urls_per_response", 50)))
            except Exception as e:  # noqa: BLE001
                log.warning("linkwatch 提取失败 site=%s：%s", host, ("%s: %s" % (type(e).__name__, e))[:200])
                urls = []
        try:
            st = self.reg.record_response_links(
                host, urls, float(cfg.get("window_seconds", 86400)),
                float(cfg.get("bucket_seconds", 3600)), ts=now)
        except Exception as e:  # noqa: BLE001
            log.warning("linkwatch 记账失败 site=%s：%s", host, ("%s: %s" % (type(e).__name__, e))[:200])
            return
        top = st.get("top") or []
        if not top:
            return
        reqs = int(st.get("requests") or 0)
        url, hits = top[0]
        smooth = float(cfg.get("smoothing", 10))
        ratio_cfg = float(cfg.get("ratio", 0.3))
        ratio = hits / (reqs + smooth)
        if ratio < ratio_cfg:
            return
        # 达标 → 禁整站。并发响应可能同时达标：内存 guard 挡 5 分钟内的重复通知；
        # 已有 active ban（人工恢复后仍达标的场景照常再禁）不重复发通知。
        if now - self._link_ban_guard.get(host, 0.0) < 300:
            return
        if self.reg.is_banned(host):
            return
        self._link_ban_guard[host] = now
        win = float(st.get("window_seconds") or cfg.get("window_seconds", 86400))
        path = self.notices.post(
            "site_banned_link",
            f"站点被自动禁用（响应链接命中率 {ratio:.0%}）：{host}",
            site=host,
            body=(f"**响应链接聚合规则命中**（2026-11-23 用户定案，替代 JEV 内容判定）：\n\n"
                  f"- 链接 `{url}`\n"
                  f"- 命中 **{hits}** 次 / 该站请求 **{reqs}** 条，窗口 **{win / 3600:.0f} 小时**\n"
                  f"- 命中率 `{hits} / ({reqs} + {smooth:g})` = **{ratio:.1%}** ≥ 阈值 {ratio_cfg:.0%}\n\n"
                  f"计数口径：一次响应里同一个链接只记 1 次，多个链接各记 1 次；"
                  f"分母是该站窗口内的成功响应条数（失败请求不记）。\n"
                  f"该站点已从路由与模型清单移除。"),
            evidence={"rule": "response_link_ratio", "url": url, "hits": hits,
                      "requests": reqs, "smoothing": smooth, "ratio": round(ratio, 4),
                      "threshold": ratio_cfg, "window_seconds": win,
                      "top_links": [{"url": u, "hits": n} for u, n in top],
                      "sample_urls": urls[:20],
                      "protocol": protocol, "model": model, "credential_id": cred["id"],
                      "audit_id": audit_id},
            actions=[f"读本条证据：链接 `{url}` 是否真的在响应正文里高频出现（可能是站点注入/劫持）",
                     "若是模型正常引用同一链接 → 属规则预期代价，可在 config.yaml `link_watch.ratio` 调高",
                     f"恢复入口：`POST /admin/unban/{host}`"],
            refs=[f"GET /admin/audit/{audit_id}"],
        )
        self.reg.ban(host, "link_spam", round(ratio, 4), "响应链接聚合命中阈值", path)
        log.warning("BANNED(link) site=%s url=%s hits=%d reqs=%d ratio=%.3f window=%.0fs notice=%s",
                    host, url, hits, reqs, ratio, win, path)

    def _maybe_sample(self, audit_id, protocol, model, site, cred, req_body, resp_raw) -> None:
        if _JUDGE_CTX.get():          # ★ 2026-12-26：judge 请求自身的响应不入采样（防递归）
            return
        # ★ 用户 2026-10-13 定案：两条线**共用同一个采样决策**（base_rate 1% + 每站每小时保底 1 条
        #   + 任一条命中后该站 10 分钟 100%）。采样命中后：有工具调用的走工具线，有正文的走内容线。
        #   注意：_should_sample 有副作用（记账），全流程只能调用一次。
        # ★ 2026-10-26 r424：适配器改写后的载荷（如 backboard 的 multipart）不是 dict，
        #   下游 is_truncated()/declared_of() 直接 .get() 会 AttributeError，把**已成功返回**的
        #   流式请求记成 gateway_error（实测 5 条/小时）。在此统一归一化：Multipart → 它的 form 字段。
        if isinstance(req_body, _Multipart):
            req_body = dict(req_body.form)
        elif not isinstance(req_body, dict):
            req_body = {}
        # ★ 2026-11-23 用户定案：JEV 内容判定（gibberish/ad）**停用**，改为「响应链接聚合」规则。
        #   链接规则对**每一次成功响应**记账（不采样、不随机），命中阈值直接禁整站。
        self._maybe_linkwatch(audit_id, protocol, model, site, cred, resp_raw)
        if not self._should_sample(site["host"]):
            return
        self._maybe_toolcheck(audit_id, protocol, model, site, cred, req_body, resp_raw)
        # ================= 以下 JEV 内容判定线 于 2026-11-23 停用（用户改链接规则）===============
        #   原逻辑：JEV 语义判 gibberish/ad → 10 分钟命中 3 次禁站；now 由 _maybe_linkwatch 接管。
        # # 截断（max_tokens 限长）不是站点的问题 → 跳过采样，避免误禁站
        # from .jev import (is_truncated, response_text, response_is_toolonly,
        #                   response_is_error, response_is_markup_only,
        #                   response_is_structured_json, response_is_upstream_notice,
        #                   response_is_numeric_series)
        # if is_truncated(protocol, resp_raw, req_body):
        #     log.info("采样跳过：响应被 max_tokens 截断 site=%s model=%s", site["host"], model)
        #     try:
        #         self.audit.update_sample(audit_id, "skipped_truncated", None)
        #     except Exception:  # noqa: BLE001
        #         pass
        #     return
        # # 上游/站点把错误载荷当正文返回（不是站点输出质量问题）→ 跳过（2026-10-10：openllm.dev 误判）
        # if response_is_error(protocol, resp_raw):
        #     log.info("采样跳过：响应是错误载荷 site=%s model=%s", site["host"], model)
        #     try:
        #         self.audit.update_sample(audit_id, "skipped_error", None)
        #     except Exception:  # noqa: BLE001
        #         pass
        #     return
        # # 上游服务商拒答 / 政策通告（如 Gemini「The prompt could not be submitted…」）→ 跳过
        # # （2026-10-13：primook.com 误判；用户输入触发的政策拦截与站点输出质量无关）
        # if response_is_upstream_notice(protocol, resp_raw):
        #     log.info("采样跳过：响应是上游政策通告 site=%s model=%s", site["host"], model)
        #     try:
        #         self.audit.update_sample(audit_id, "skipped_upstream_notice", None)
        #     except Exception:  # noqa: BLE001
        #         pass
        #     return
        # # 空/极短正文无法判定（2026-10-07：空正文 + 半截 reasoning 会被误判 gibberish）
        # try:
        #     body_txt = response_text(protocol, resp_raw).strip()
        # except Exception:  # noqa: BLE001
        #     body_txt = ""
        # if len(body_txt) < int(self.sampling.get("min_judge_chars", 12)):
        #     log.info("采样跳过：响应正文过短/为空 site=%s model=%s len=%d",
        #              site["host"], model, len(body_txt))
        #     try:
        #         self.audit.update_sample(audit_id, "skipped_short", None)
        #     except Exception:  # noqa: BLE001
        #         pass
        #     return
        # # 只有工具调用、没有自然语言正文 → 无法判「胡言乱语」，跳过（2026-10-08：15ai.xyz 误禁）
        # if response_is_toolonly(protocol, resp_raw):
        #     log.info("采样跳过：响应只有工具调用、无自然语言正文 site=%s model=%s",
        #              site["host"], model)
        #     try:
        #         self.audit.update_sample(audit_id, "skipped_toolonly", None)
        #     except Exception:  # noqa: BLE001
        #         pass
        #     return
        # # 响应正文几乎全是 XML/HTML 标记、无自然语言 → 跳过（2026-10-10：mizumi.co 误禁）
        # if response_is_markup_only(protocol, resp_raw):
        #     log.info("采样跳过：响应为纯标记、无自然语言 site=%s model=%s", site["host"], model)
        #     try:
        #         self.audit.update_sample(audit_id, "skipped_markup", None)
        #     except Exception:  # noqa: BLE001
        #         pass
        #     return
        # # 响应正文是完整 JSON 对象/数组（结构化输出，如强制 JSON schema 的客户端）→ 跳过
        # # （2026-10-10：api14.com 误禁，客户端 system prompt 要求 `{"action":"proceed"}`）
        # if response_is_structured_json(protocol, resp_raw):
        #     log.info("采样跳过：响应为结构化 JSON、非自然语言 site=%s model=%s", site["host"], model)
        #     try:
        #         self.audit.update_sample(audit_id, "skipped_structured", None)
        #     except Exception:  # noqa: BLE001
        #         pass
        #     return
        # # 响应正文是纯数值序列（乱序编号/CSV 数字表，无任何自然语言）→ 跳过
        # # （2026-10-26：backboard.io 误禁，客户端要「输出一串乱序数字」，JEV 判 gibberish=0.04）
        # if response_is_numeric_series(protocol, resp_raw):
        #     log.info("采样跳过：响应为纯数值序列、无自然语言 site=%s model=%s", site["host"], model)
        #     try:
        #         self.audit.update_sample(audit_id, "skipped_numeric", None)
        #     except Exception:  # noqa: BLE001
        #         pass
        #     return
        # asyncio.create_task(self._sample(audit_id, protocol, model, site, cred, req_body, resp_raw))

    # ★ 2026-11-23 用户定案：JEV 内容判定整条停用（唯一调度点已注释）。
    #   本方法仅保留原文备查，**不要再接回**；禁站改由 `_maybe_linkwatch`（链接聚合）负责。
    async def _sample(self, audit_id, protocol, model, site, cred, req_body, resp_raw) -> None:
        host = site["host"]
        material = build_material(protocol, req_body, resp_raw)
        res = await self.jev.judge(material)
        verdict = res["verdict"]
        scores = [s for s in (res.get("gibberish"), res.get("ad")) if isinstance(s, (int, float))]
        self.audit.update_sample(audit_id, verdict, min(scores) if scores else None)
        self.reg.log_sample(host, protocol, model, res.get("gibberish"), verdict, audit_id)
        if verdict in ("gibberish", "ad"):
            # ★ 用户 2026-10-08 定案：**10 分钟内命中 ≥3 次才禁站**；
            #    第 1 次命中后该站审核概率提到 100%（由 _should_sample/_jev_watch 生效，维持 10 分钟）。
            jev_cfg = self.sampling.get("jev") or {}
            win = float(jev_cfg.get("ban_window_seconds", 600))
            need = int(jev_cfg.get("ban_hits", 3))
            try:
                hits = self.reg.jev_hits_since(host, time.time() - win)
            except Exception:  # noqa: BLE001
                hits = 1
            if hits < need:
                p = self.notices.post(
                    "site_jev_watch",
                    f"站点 JEV 命中（第 {hits}/{need} 次，未禁站）：{host}",
                    site=host,
                    body=(f"JEV 采样命中类别 `{verdict}`（阈值 {self.jev.threshold}）。这是**最近 "
                          f"{win / 60:.0f} 分钟内的第 {hits} 次**命中，未达禁站门槛（{need} 次）"
                          f"→ **该站审核概率已提升至 100%**（维持 {win / 60:.0f} 分钟）："
                          f"期间所有请求都送检，再命中 {need - hits} 次就禁整站；"
                          "若期间不再命中，观察期结束后自动恢复常规采样。"),
                    evidence={"category": verdict, "hits_in_window": hits, "ban_hits": need,
                              "window_seconds": win, "score_gibberish": res.get("gibberish"),
                              "score_ad": res.get("ad"), "threshold": self.jev.threshold,
                              "protocol": protocol, "model": model, "credential_id": cred["id"],
                              "audit_id": audit_id, "material": material[:4000],
                              "jev_error": res.get("error") or ""},
                    actions=[
                        f"先读证据：若材料本身正常（元数据/截断混进正文）→ 框架侧问题，修 `tap/jev.py`",
                        f"若确为站点侧异常，且 10 分钟内再命中 {need - hits} 次 → 会自动禁整站",
                        f"想立即处理可用 `DELETE /admin/unban/{host}` 或 `POST /admin/ban/{host}`",
                    ],
                    refs=[f"GET /admin/audit/{audit_id}"],
                )
                log.warning("JEV WATCH site=%s hits=%d/%d category=%s notice=%s",
                            host, hits, need, verdict, p)
                return
            # 笔记本已合并进「通知」：这里直接写一条给 Agent 的通知
            path = self.notices.post(
                "site_banned_jev",
                f"站点被自动禁用（JEV 采样判定不合格 ×{hits}）：{host}",
                site=host,
                body=(f"JEV 采样在最近 {win / 60:.0f} 分钟内**命中 {hits} 次**（阈值 {need} 次）"
                      f"→ 该站点已从路由与模型清单移除。送检材料 = 请求最后一段 user + 响应正文（已剥协议包装）。"),
                evidence={
                    "category": verdict,
                    "hits_in_window": hits,
                    "ban_hits": need,
                    "window_seconds": win,
                    "score_gibberish": res.get("gibberish"),
                    "score_ad": res.get("ad"),
                    "threshold": self.jev.threshold,
                    "protocol": protocol, "model": model, "credential_id": cred["id"],
                    "audit_id": audit_id,
                    "material": material[:4000],
                    "jev_raw": str(res.get("raw") or "")[:2000],
                    "jev_error": res.get("error") or "",
                },
                actions=[
                    f"先读本条通知的证据：若材料本身正常（如把 finish_reason / 元数据混进正文）→ 是框架侧问题，修 `tap/jev.py` 后 `DELETE /admin/unban/{host}`",
                    "若确为站点侧输出异常（胡言乱语/广告）→ 维持禁用，并在注册表里降权或摘除该站点",
                    f"恢复入口：`DELETE /admin/unban/{host}`（会清零该站注册阈值统计）",
                ],
                refs=[f"GET /admin/audit/{audit_id}"],
            )
            self.reg.ban(host, verdict, res.get("gibberish"), "JEV 采样判定不合格", path)
            log.warning("BANNED site=%s category=%s hits=%d/%d score_g=%s score_ad=%s notice=%s",
                        host, verdict, hits, need, res.get("gibberish"), res.get("ad"), path)
