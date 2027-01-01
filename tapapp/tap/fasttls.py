# -*- coding: utf-8 -*-
"""缓存 SSLContext，别再每次都 load 一遍 CA 包。

2026-11-22 py-spy 采样（tap-framework, 25s / 100Hz，1473 样本）实测：
    ssl.create_default_context 占 self time **81.5%**，完整栈：
      SessionManager._probe_session.o → httpx.AsyncClient.__init__
        → _init_{proxy_,}transport → create_ssl_context → create_default_context
单次 `ssl.create_default_context()` 实测 **72.9 ms**（min 45 / max 141）。
出口池测活 + 每个请求都 `httpx.AsyncClient(...)` 新建一次（全仓 13 处构造点）
→ 每秒约 7 次 → 约 0.5 核 CPU 烧在建 SSLContext 上（1 核机器上就是 50%）。

httpx 的 `create_ssl_context()` 是纯函数（verify/cert/trust_env → SSLContext），
结果对同一组参数可复用：证书只在进程启动后读一次，CA 包中途更新属极罕见场景，
重启即生效。这里做参数级缓存，**不改任何调用点**（13 处自动受益）。
"""
from __future__ import annotations

import functools
import logging
import ssl

log = logging.getLogger("fasttls")

_installed = False
_misses = 0


def install() -> None:
    """把 httpx._config.create_ssl_context 换成带缓存的版本（幂等）。"""
    global _installed
    if _installed:
        return
    try:
        from httpx import _config as hc
    except Exception:  # noqa: BLE001
        log.warning("fasttls: httpx 不可用，跳过")
        return
    orig = hc.create_ssl_context

    @functools.lru_cache(maxsize=16)
    def _cached(verify, cert, trust_env):
        global _misses
        _misses += 1
        return orig(verify=verify, cert=cert, trust_env=trust_env)

    def create_ssl_context(verify=True, cert=None, trust_env=True):
        # 不可哈希的入参（罕见：自定义 SSLContext 之外的怪对象）走原路径
        try:
            return _cached(verify, cert, trust_env)
        except TypeError:
            return orig(verify=verify, cert=cert, trust_env=trust_env)

    hc.create_ssl_context = create_ssl_context
    # httpx/_transports/default.py 在 import 期就把函数名绑进了自己的命名空间
    # （第 38 行 `from .._config import ... create_ssl_context`，第 153/297 行调用）
    # → 只改 _config 不够，必须同时改那个模块的属性。
    patched = ["httpx._config"]
    try:
        from httpx._transports import default as _default
        if getattr(_default, "create_ssl_context", None) is orig:
            _default.create_ssl_context = create_ssl_context
            patched.append("httpx._transports.default")
    except Exception:  # noqa: BLE001
        pass
    _installed = True
    log.info("fasttls: SSLContext 缓存已启用，已替换 %s", ",".join(patched))


def stats() -> dict:
    return {"installed": _installed, "contexts_built": _misses}
