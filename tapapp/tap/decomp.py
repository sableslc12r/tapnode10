# -*- coding: utf-8 -*-
"""响应体「隐式压缩」兜底。

2026-11-12 实测（vexapi.xyz）：站点返回 **gzip 压缩体，却不带 `Content-Encoding` 头**，
httpx 因此不解压 → 上层 json 解析失败 → 指纹 tracer 拿到空文本 → 记为 `no_answer:未答出有效数字`，
模型永远产不出指纹、也就永远不在客户端可见。手动 gzip 解压后同一请求返回 1,422 字符 / 305 个数字。
"""
from __future__ import annotations
import gzip
import zlib


def text_of(resp) -> str:
    """尽力取出响应文本：优先 resp.text，失败或疑似未解压二进制时按 magic 自行解压。"""
    try:
        raw = resp.content or b""
    except Exception:  # noqa: BLE001
        raw = b""
    ce = (resp.headers.get("content-encoding") or "").lower() if getattr(resp, "headers", None) else ""
    if not ce and len(raw) > 2:
        if raw[:2] == b"\x1f\x8b":
            try:
                return gzip.decompress(raw).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                pass
        if raw[:1] == b"\x78" and raw[1:2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
            try:
                return zlib.decompress(raw).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                pass
    try:
        return resp.text
    except Exception:  # noqa: BLE001
        return raw.decode("utf-8", "replace")
