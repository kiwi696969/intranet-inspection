"""Checker 注册表。

新增检查项只需在 checks/ 下实现类并加 @register，引擎自动发现。
详见 docs/contract.md 第四节。

**别名**是给"实现名"与"规则里写的 checker 名"不一致时用的。当前有一处：

- ``rules/builtin.yaml`` 的 ``file_integrity`` 写的是 ``checker: hash_check``
  （契约 §三 讨论 read_bytes 时也按 ``hash_check`` 称呼它），
  而实现类早年叫 ``file_integrity``。

不改规则也不改实现，注册时声明 ``aliases = ("hash_check",)`` 即可，
``get()`` / ``select()`` 都按别名解析到同一个类。这与
``sql_injection`` / ``web_injection`` 的解耦原则一致（契约 §5.2 第 6 条）：
**checker 名是装配细节，rule_id 才是对外身份**。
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

#: 别名 → 规范 id。不参与 ``ids()`` / ``all_checkers()``，只影响查找
_ALIASES: dict[str, str] = {}


def register(cls: T) -> T:
    cid = getattr(cls, "id", None)
    if not cid:
        raise ValueError(f"{cls.__name__} 缺少 id 属性")
    if cid in _REGISTRY and _REGISTRY[cid] is not cls:
        raise ValueError(f"checker id 重复：{cid}")
    if cid in _ALIASES:
        raise ValueError(f"checker id 与已注册别名冲突：{cid} → {_ALIASES[cid]}")
    _REGISTRY[cid] = cls

    for alias in getattr(cls, "aliases", ()) or ():
        if alias == cid:
            raise ValueError(f"{cls.__name__}.aliases 里出现与 id 相同的值：{alias}")
        owner = _ALIASES.get(alias)
        if owner is not None and owner != cid:
            raise ValueError(f"checker 别名冲突：{alias} 已指向 {owner}，又声明给 {cid}")
        if alias in _REGISTRY and _REGISTRY[alias] is not cls:
            raise ValueError(f"checker 别名与已注册 id 重名：{alias}")
        _ALIASES[alias] = cid
    return cls


def canonical(checker_id: str) -> str:
    """把别名解析成规范 id；未注册的原样返回（由调用方决定是否报错）。"""
    return _ALIASES.get(checker_id, checker_id)


def get(checker_id: str) -> type:
    if checker_id in _REGISTRY:
        return _REGISTRY[checker_id]
    aliased = _ALIASES.get(checker_id)
    if aliased is not None:
        return _REGISTRY[aliased]
    raise KeyError(f"未注册的 checker：{checker_id}")


def has(checker_id: str) -> bool:
    return checker_id in _REGISTRY or checker_id in _ALIASES


def all_checkers() -> list[type]:
    return list(_REGISTRY.values())


def ids(include_aliases: bool = False) -> list[str]:
    names = set(_REGISTRY)
    if include_aliases:
        names |= set(_ALIASES)
    return sorted(names)


def aliases() -> dict[str, str]:
    return dict(_ALIASES)


def select(enabled: Iterable[str] | None = None, disabled: Iterable[str] | None = None) -> list[type]:
    chosen = all_checkers()
    if enabled:
        wanted = {canonical(name) for name in enabled}
        chosen = [c for c in chosen if c.id in wanted]
    if disabled:
        blocked = {canonical(name) for name in disabled}
        chosen = [c for c in chosen if c.id not in blocked]
    return chosen
