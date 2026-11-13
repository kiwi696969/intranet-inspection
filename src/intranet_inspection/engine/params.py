"""规则参数 → checker 构造参数（契约 §5.2 的落地）。

契约里 checker 的签名是 ``run(ctx)``，参数只能从 ``__init__`` 进。而每个 checker
的参数结构完全不同（阈值 / 基线路径 / 正则 / 目标清单），所以统一放在
``rules[].params`` 里，由引擎在实例化时注入。

三个必须做对的地方：

1. **未知键必须报错。** 规则里写 ``failed_atempts: 5``（少一个 t），若被静默丢掉，
   症状是"阈值怎么调都没用"——这类问题在现场能查一整天。
2. **``rule_id`` / ``level`` 由引擎注入，不从 YAML 里读。** 契约要求
   ``Finding.rule_id`` 与 ``rules[].id`` 对应，而一个 checker 会被多条规则复用
   （三条 ``log_pattern`` 规则共用一个类）。让人在 params 里手抄一遍 rule_id，
   迟早出现"告警归属到别的规则"。
3. **注入失败不能让整轮巡检崩。** 抛的是 :class:`ParamError`，由 task 层记成
   "这一条失败"，其余规则照跑（FR-1.6）。

参数的 dataclass 类型靠 ``__init__`` 的注解识别，不额外要求 checker 声明
``params_cls`` —— 契约里没有这个属性，加一个就要改契约。
"""

from __future__ import annotations

import dataclasses
import inspect
import types
import typing
from typing import Any, Mapping

from ..config.rules import RuleDef
from .errors import ParamError

#: checker 类 → params 类型（或 None）。``get_type_hints`` 不便宜，缓存一份。
_PARAMS_TYPE_CACHE: dict[type, type | None] = {}


def _unwrap_optional(annotation: Any) -> Any:
    """``X | None`` / ``Optional[X]`` → ``X``。"""
    origin = typing.get_origin(annotation)
    if origin is types.UnionType or origin is typing.Union:
        args = [arg for arg in typing.get_args(annotation) if arg is not type(None)]
        if len(args) == 1:
            return args[0]
    return annotation


def params_type(checker_cls: type) -> type | None:
    """推断 checker 接受的 params 类型。返回 None 表示这个 checker 不吃参数。

    推断失败（注解写错、写成字符串且无法解析）时抛 :class:`ParamError`：
    此时"当作没参数"会让规则里所有阈值被静默忽略，比报错危险得多。
    """
    if checker_cls in _PARAMS_TYPE_CACHE:
        return _PARAMS_TYPE_CACHE[checker_cls]

    init = checker_cls.__dict__.get("__init__") or getattr(checker_cls, "__init__", None)
    if init is None or init is object.__init__:
        _PARAMS_TYPE_CACHE[checker_cls] = None
        return None

    try:
        signature = inspect.signature(init)
        hints = typing.get_type_hints(init)
    except Exception as exc:  # noqa: BLE001 - 注解无法解析时给出可执行的提示
        raise ParamError(
            f"checker {getattr(checker_cls, 'id', checker_cls.__name__)!r} 的 __init__ "
            f"类型标注无法解析：{exc}；请把它写成 `params: XxxParams | None = None`",
            checker_id=str(getattr(checker_cls, "id", "")),
        ) from exc

    positional = [
        param
        for name, param in signature.parameters.items()
        if name != "self"
        and param.kind in (param.POSITIONAL_OR_KEYWORD, param.KEYWORD_ONLY)
    ]
    if not positional:
        _PARAMS_TYPE_CACHE[checker_cls] = None
        return None

    first = positional[0]
    annotation = hints.get(first.name, first.annotation)
    if annotation is inspect.Parameter.empty:
        raise ParamError(
            f"checker {getattr(checker_cls, 'id', checker_cls.__name__)!r} 的 __init__ "
            f"第一个参数 {first.name!r} 缺少类型标注，引擎无法注入规则参数",
            checker_id=str(getattr(checker_cls, "id", "")),
        )

    resolved = _unwrap_optional(annotation)
    if not (isinstance(resolved, type) and dataclasses.is_dataclass(resolved)):
        raise ParamError(
            f"checker {getattr(checker_cls, 'id', checker_cls.__name__)!r} 的 __init__ "
            f"参数类型应当是 dataclass，实际是 {resolved!r}",
            checker_id=str(getattr(checker_cls, "id", "")),
        )

    _PARAMS_TYPE_CACHE[checker_cls] = resolved
    return resolved


def accepts_key(checker_cls: type, key: str) -> bool:
    """checker 的 params 是否接收某个键。

    引擎注入 ``rule_id`` / ``level`` 时**按字段过滤**，没有的字段直接丢掉 ——
    对 ``rule_id`` 是对的（不是每个 checker 都需要身份），但对 ``level`` 就成了
    沉默的谎：站点把某条规则从 high 改成 low，配置被丢掉、行为一点没变、也不报错。

    有了这个判断，调用方能"发现被丢掉"并出声，而不是假装配置生效了。
    """
    try:
        cls = params_type(checker_cls)
    except ParamError:
        return False
    if cls is None or not dataclasses.is_dataclass(cls):
        return False
    return key in {f.name for f in dataclasses.fields(cls)}


def _required_fields(cls: type) -> list[str]:
    return [
        f.name
        for f in dataclasses.fields(cls)
        if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING
    ]


def build_params(
    rule: RuleDef,
    checker_cls: type,
    *,
    injected: Mapping[str, Any] | None = None,
) -> Any | None:
    """把一条规则的 ``params`` 变成 checker 的 params 实例。

    ``injected`` 是引擎强制写入的键（``rule_id`` / ``level``），**不参与未知键校验**：
    checker 的 params 里没有这两个字段时直接丢弃，不算配置错误。
    """
    cls = params_type(checker_cls)
    checker_id = str(getattr(checker_cls, "id", rule.checker))
    if cls is None:
        # 不吃参数的 checker：params 里却写了东西，说明配置对不上实现
        if rule.params:
            raise ParamError(
                f"规则 {rule.id!r} 配了 params，但 checker {checker_id!r} 不接受参数；"
                f"可选：删掉 params 或改 checker",
                rule_id=rule.id,
                checker_id=checker_id,
            )
        return None

    field_names = {f.name for f in dataclasses.fields(cls)}

    unknown = sorted(set(rule.params) - field_names - {"rule_id", "level"})
    if unknown:
        raise ParamError(
            f"规则 {rule.id!r} 的 params 里有 checker {checker_id!r} 不认识的键："
            f"{', '.join(unknown)}；可选：{', '.join(sorted(field_names))}",
            rule_id=rule.id,
            checker_id=checker_id,
        )

    payload: dict[str, Any] = dict(rule.params)
    merged_injected = {"rule_id": rule.id, "level": rule.level, **(injected or {})}
    # 显式写在 params 里的同名键优先于注入值（除了 rule_id：它必须与规则一致，
    # 由契约保证，注入值覆盖配置值）
    for key, value in merged_injected.items():
        if key in field_names:
            payload[key] = value

    missing = [name for name in _required_fields(cls) if name not in payload]
    if missing:
        raise ParamError(
            f"规则 {rule.id!r} 缺少 checker {checker_id!r} 的必填参数：{', '.join(missing)}",
            rule_id=rule.id,
            checker_id=checker_id,
        )

    try:
        return cls(**payload)
    except TypeError as exc:
        raise ParamError(
            f"规则 {rule.id!r} 的参数无法构造 {cls.__name__}：{exc}",
            rule_id=rule.id,
            checker_id=checker_id,
        ) from exc


def instantiate(rule: RuleDef, checker_cls: type, *, injected: Mapping[str, Any] | None = None) -> Any:
    """造一个 checker 实例。不吃参数的直接无参构造。"""
    params = build_params(rule, checker_cls, injected=injected)
    return checker_cls() if params is None else checker_cls(params)


__all__ = ["build_params", "instantiate", "params_type"]
