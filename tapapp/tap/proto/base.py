"""协议转换层（通用插槽）。

设计目标
--------
1. **零侵入**：站点没配 `caps.adapter` 时，网关行为与改造前逐字节一致。
2. **可插拔**：任何「自有协议站点」（Backboard / 未来的类似站点）只要实现本模块的
   `ProtocolAdapter` 接口并注册名字，就能以 `caps={"adapter": "<name>"}` 接入。
3. **出口不变**：适配器**不自己发请求**；需要额外往返（建 assistant / thread）时，
   一律通过 `ctx.post()` —— 那个 client 已绑定该账号的 resin 代理，保证禁止直连不变。

接口
----
    class ProtocolAdapter:
        name: str
        protocols: tuple[str, ...]          # 该适配器支持的网关协议（如 ("chat",)）
        async def prepare(ctx) -> Prepared  # 把网关请求换成上游形状
        def translate_response(meta, status, text) -> (status, text)   # 非流式
        def sse_translator(meta) -> object | None                      # 流式逐行翻译

ctx 提供：site / cred / key / body / stream / proxy / timeout / ua / client(post,get)
Prepared：url / headers / payload（dict=JSON，Multipart=form）/ meta
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional

import httpx


class Multipart:
    """标记「这份 payload 要按 multipart/form-data 发」。"""

    __slots__ = ("form",)

    def __init__(self, form: Dict[str, Any]):
        self.form = dict(form)


@dataclass
class Prepared:
    url: str
    headers: Dict[str, str]
    payload: Any = None
    meta: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Ctx:
    site: dict
    cred: dict
    key: str
    body: dict
    stream: bool
    proxy: Optional[str]
    timeout: Any
    ua: str = ""
    _client: Optional[httpx.AsyncClient] = None

    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(proxy=self.proxy, timeout=self.timeout)
        return self._client

    async def post(self, url: str, json: Any = None, data: Any = None, headers: Optional[dict] = None):
        return await self.client().post(url, json=json, data=data, headers=headers or {})

    async def aclose(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            finally:
                self._client = None


class Direct:
    """适配器自己完成了传输（如 WebSocket），这里带最终结果，网关/探测侧不必再发包。

    用法：`prepare()` 返回 `Prepared(url="", headers={}, payload=Direct(200, text))`；
    网关与两个探测点在 `payload` 是该类型时跳过 httpx，直接用 `DirectResponse`。
    """

    __slots__ = ("status", "text", "headers")

    def __init__(self, status: int = 200, text: str = "",
                 headers: Optional[Dict[str, str]] = None):
        self.status = int(status)
        self.text = text
        self.headers = dict(headers or {"content-type": "text/event-stream"})


class DirectResponse:
    """模仿 httpx.Response 的最小面：status_code / headers / text / aread / aiter_*。"""

    def __init__(self, direct: Direct):
        self.status_code = direct.status
        self.headers = dict(direct.headers)
        self._text = direct.text

    @property
    def text(self):
        return self._text

    async def aread(self) -> bytes:
        return self._text.encode("utf-8")

    async def aiter_lines(self):
        for line in self._text.splitlines():
            yield line

    async def aiter_raw(self):
        if self._text:
            yield self._text.encode("utf-8")


class _DirectCM:
    async def __aexit__(self, *a):
        return False


class _DirectClient:
    async def aclose(self):
        return None


class ProtocolAdapter:
    """适配器基类：默认实现 = 什么都不改（no-op）。"""

    name: str = ""
    protocols: tuple = ("chat",)

    async def prepare(self, ctx: Ctx) -> Prepared:
        raise NotImplementedError

    def translate_response(self, meta: dict, status: int, text: str):
        return status, text

    def sse_translator(self, meta: dict):
        return None

    def cleanup(self, meta: dict) -> None:
        return None
