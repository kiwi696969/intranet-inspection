"""Checker 注册表。

新增检查项只需在 checks/ 下实现类并加 @register，引擎自动发现。
详见 docs/contract.md 第四节。
"""

from __future__ import annotations

from typing import Callable, Iterable, Protocol, TypeVar, runtime_checkable

from .models import Finding


@runtime_checkable
class Checker(Protocol):
    id: str
    requires: list[str]

    def run(self, ctx) -> list[Finding]: ...


T = TypeVar("T", bound=type)

_REGISTRY: dict[str, type] = {}


def register(cls: T) -> T:
    cid = getattr(cls, "id", None)
    if not cid:
        raise ValueError(f"{cls.__name__} 缺少 id 属性")
    if cid in _REGISTRY and _REGISTRY[cid] is not cls:
        raise ValueError(f"checker id 重复：{cid}")
    _REGISTRY[cid] = cls
    return cls


def get(checker_id: str) -> type:
    if checker_id not in _REGISTRY:
        raise KeyError(f"未注册的 checker：{checker_id}")
    return _REGISTRY[checker_id]


def all_checkers() -> list[type]:
    return list(_REGISTRY.values())


def ids() -> list[str]:
    return sorted(_REGISTRY)


def select(enabled: Iterable[str] | None = None, disabled: Iterable[str] | None = None) -> list[type]:
    chosen = all_checkers()
    if enabled:
        wanted = set(enabled)
        chosen = [c for c in chosen if c.id in wanted]
    if disabled:
        blocked = set(disabled)
        chosen = [c for c in chosen if c.id not in blocked]
    return chosen
