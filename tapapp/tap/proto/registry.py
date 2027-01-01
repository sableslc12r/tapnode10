"""协议转换层注册表。新增站点转换只需实现 ProtocolAdapter 并在 ADAPTERS 里登记。"""
from __future__ import annotations

from typing import Dict, Optional

from .backboard import BackboardAdapter
from .uhelp import UhelpAdapter
from .awsquick import AwsQuickAdapter
from .base import Ctx, Multipart, Prepared, ProtocolAdapter, Direct, DirectResponse

ADAPTERS: Dict[str, ProtocolAdapter] = {a.name: a for a in (BackboardAdapter(), UhelpAdapter(), AwsQuickAdapter())}


def get(name: str) -> Optional[ProtocolAdapter]:
    return ADAPTERS.get(str(name or "").strip())


def names() -> list:
    return sorted(ADAPTERS)


__all__ = ["ADAPTERS", "get", "names", "Ctx", "Multipart", "Prepared", "ProtocolAdapter"]
