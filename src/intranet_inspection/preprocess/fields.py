"""`Event.fields` 的键名常量与校验（字典见 docs/event-fields.md）。

这一层只负责"键名和取值是否合规"，不负责抽取 —— 抽取在 M3 的各格式解析器里。
把它单独拆出来是为了让**所有解析器共用一套键名**，避免出现 `ip` / `src_ip` / `client_ip`
三种写法各自为政，到 M4 写 checker 时才发现对不上。

三条硬约定（与文档第七节一致）：

1. `fields` 的键只能是 :data:`CORE_KEYS` 或 :data:`OPTIONAL_KEYS` 里的（不允许自造）
2. 核心 5 键必须**存在**，值可以是 ``None``
3. ``action`` 必须是 :data:`ACTIONS` 里的值，``message`` 不得为空
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping

#: 每条 Event 都必须出现的键。取不到值时填 ``None``，但键不能缺 ——
#: 缺键会让 checker 写出 ``fields.get("user")`` / ``fields["user"]`` 两种风格。
CORE_KEYS: tuple[str, ...] = ("user", "src_ip", "action", "unit", "message")

#: 按日志类型出现的键，没有就 ``None``。
OPTIONAL_KEYS: tuple[str, ...] = (
    "port",
    "path",
    "status",
    "method",
    "ua",
    "user_valid",
    "dst_ip",
)

#: 全部合法键。
FIELD_KEYS: tuple[str, ...] = CORE_KEYS + OPTIONAL_KEYS

#: ``action`` 的闭集。checker 只按这些值分支，不再各自写正则猜"成功还是失败"。
ACTIONS: frozenset[str] = frozenset(
    {
        "auth_success",
        "auth_failure",
        "sudo_command",
        "sudo_failure",
        "http_request",
        "exec",
        "file_change",
        "config_change",
        "service_install",
        "account_change",
        "log_clear",
        "other",
    }
)

#: 表示"无值"的字面量。Web 日志的 ``-`` 必须归一成 ``None``，
#: 否则报告里会出现 ``user="-"`` 这种要人脑翻译的东西。
NULL_TOKENS: frozenset[str] = frozenset({"-", "", "n/a", "null", "unknown"})

#: 需要转成整数的键。字符串端口会让 ``port > 1024`` 这类比较在 Python 里静默走字符串比较。
INT_KEYS: frozenset[str] = frozenset({"port", "status"})


class FieldError(ValueError):
    """字段不合规。message 里会指名是哪个键、什么问题。"""


def empty_fields(action: str = "other", message: str = "") -> dict[str, Any]:
    """给出一个键齐全、值全为 ``None`` 的骨架，解析器按需填。"""
    fields: dict[str, Any] = {key: None for key in FIELD_KEYS}
    fields["action"] = action
    fields["message"] = message
    return fields


def normalize_value(value: Any) -> Any:
    """把 ``-`` / 空串这类"伪空值"归一成 ``None``；整数字段强制转 int。"""
    if isinstance(value, str) and value.strip().lower() in NULL_TOKENS:
        return None
    return value


def build_fields(message: str, action: str = "other", **kwargs: Any) -> dict[str, Any]:
    """构造一个合规的 ``fields``。解析器统一走这里，别自己拼 dict。"""
    unknown = sorted(set(kwargs) - set(FIELD_KEYS))
    if unknown:
        raise FieldError(
            f"未定义的字段键：{unknown}；合法键为 {list(FIELD_KEYS)}（新增键需先改 docs/event-fields.md）"
        )
    if action not in ACTIONS:
        raise FieldError(f"action 取值非法：{action!r}；合法值见 ACTIONS（共 {len(ACTIONS)} 个）")

    fields = empty_fields(action=action, message=message)
    for key, value in kwargs.items():
        fields[key] = normalize_value(value)

    for key in INT_KEYS:
        value = fields.get(key)
        if value is None:
            continue
        try:
            fields[key] = int(value)
        except (TypeError, ValueError) as exc:
            raise FieldError(f"字段 {key} 必须是整数，收到 {value!r}") from exc

    problems = validate_fields(fields)
    if problems:
        raise FieldError("；".join(problems))
    return fields


def validate_fields(fields: Mapping[str, Any]) -> list[str]:
    """返回问题清单，空列表表示合规。供测试与预处理层自检使用。"""
    problems: list[str] = []

    unknown = sorted(set(fields) - set(FIELD_KEYS))
    if unknown:
        problems.append(f"出现字典外的键：{unknown}")

    missing = [key for key in CORE_KEYS if key not in fields]
    if missing:
        problems.append(f"缺少核心键：{missing}")

    action = fields.get("action")
    if action is not None and action not in ACTIONS:
        problems.append(f"action 非法：{action!r}")

    if not str(fields.get("message") or "").strip():
        problems.append("message 为空：证据链与规则匹配都依赖正文")

    for key in INT_KEYS:
        value = fields.get(key)
        if value is not None and not isinstance(value, int):
            problems.append(f"{key} 应为 int，实际是 {type(value).__name__}")

    for key, value in fields.items():
        if value == "-":
            problems.append(f"{key} 用了 '-' 占位，请改成 None")

    return problems


def top_level_keys() -> tuple[str, ...]:
    """Event 顶层字段（不含 fields 内部键）。

    ``ts`` / ``host`` 属于这里 —— 它们**不进** ``fields``，
    否则同一份数据存两处，checker 会分裂成两种写法。
    """
    return ("ts", "source", "host", "fields", "raw", "locator")


def fold_legacy_keys(fields: Mapping[str, Any]) -> dict[str, Any]:
    """把误放进 ``fields`` 的顶层键（ts/host/source/raw/locator）剔除。

    M3 联调时若某处解析器把 host 塞进了 fields，这里兜一层，
    并把它记进日志，避免悄悄多出两套写法。
    """
    legacy = set(top_level_keys()) - {"fields"}
    return {k: v for k, v in fields.items() if k not in legacy}
