"""预处理热路径的两个快路径（M7 性能优化后的语义钉子）。

解析占 10 万行巡检耗时的 90%，其中三成花在"每行都做一遍的通用检查"上。两处改了实现，
但**语义必须一模一样**，所以单独立一份钉子：

1. `_truncate_fraction()` 原来用正则找小数位，现在手写扫描 —— 输出必须与原实现逐字节相同；
2. `build_fields()` 不再对自己刚拼出来的 dict 跑整套 `validate_fields()` ——
   但"message 不能为空"这条必须还在，而 `validate_fields()` 对**外来**字典的检查一条都不能少。

为什么值得单独立文件：这两处都是"改实现不改行为"的类型，行为一旦漂移，
暴露它的不是崩溃而是**结论变了**（比如某类行的 message 空了却被放过，聚合时凭空多出一批空事件）。
"""

from __future__ import annotations

import pytest

from intranet_inspection.preprocess.fields import (
    ACTIONS,
    FieldError,
    build_fields,
    normalize_value,
    validate_fields,
)
from intranet_inspection.preprocess.timestamps import _truncate_fraction, parse_iso8601


# ----------------------------------------------------- 小数位截断：逐字节等价


@pytest.mark.parametrize(
    "text, expected",
    [
        ("2026-11-08T05:09:48.123456789Z", "2026-11-08T05:09:48.123456Z"),
        ("2026-11-08T13:21:02.401221+08:00", "2026-11-08T13:21:02.401221+08:00"),
        ("2026-11-08T13:21:02+08:00", "2026-11-08T13:21:02+08:00"),
        ("2026-11-08T13:21:02.123+08:00", "2026-11-08T13:21:02.123+08:00"),
        ("2026-11-08T13:21:02.1234567+08:00", "2026-11-08T13:21:02.123456+08:00"),
        # 小数点在末尾、没有数字：原样返回（后面的 fromisoformat 会拒绝，交给它）
        ("2026-11-08T13:21:02.", "2026-11-08T13:21:02."),
        ("nonsense", "nonsense"),
    ],
)
def test_truncate_fraction_matches_old_behaviour(text, expected):
    assert _truncate_fraction(text) == expected


def test_nanosecond_timestamp_is_still_accepted():
    """RFC3339 纳秒（9 位小数）是真实存在的写法，3.10 的 fromisoformat 不认。"""
    parsed = parse_iso8601("2026-11-08T05:09:48.123456789Z")
    assert parsed is not None and parsed.microsecond == 123456


# ----------------------------------------------------- 伪空值归一：快路径不改变结果


@pytest.mark.parametrize(
    "value, expected",
    [
        ("-", None),
        ("", None),
        ("  ", None),
        ("NULL", None),
        ("n/a", None),
        ("admin", "admin"),
        # 长度接近阈值的普通值不能被误判成空值
        ("a-b", "a-b"),
        ("-x-", "-x-"),
        # 长字符串走快路径，结果仍应是"不是空值"
        ("Failed password for invalid user admin " * 3, "Failed password for invalid user admin " * 3),
    ],
)
def test_normalize_value_semantics_unchanged(value, expected):
    assert normalize_value(value) == expected


def test_normalize_value_ignores_non_strings():
    for value in (None, 0, 7, 1.5, ["-"]):
        assert normalize_value(value) is value


# ----------------------------------------------------- build_fields：只放松"自己检查自己"


def test_build_fields_still_rejects_empty_message():
    """唯一保留下来的检查 —— message 来自解析器的原始行，不是我们构造的。"""
    with pytest.raises(FieldError, match="message 为空"):
        build_fields("   ", action="auth_failure")


def test_build_fields_normalizes_and_casts():
    fields = build_fields("hello", action="auth_failure", user="-", port="2222")
    assert fields["user"] is None, "伪空值必须归一成 None，不能留 '-'"
    assert fields["port"] == 2222, "整数字段要转成 int"


def test_build_fields_rejects_unknown_key_and_bad_action():
    with pytest.raises(FieldError, match="未定义的字段键"):
        build_fields("hello", action="other", totally_new_key="x")
    with pytest.raises(FieldError, match="action 取值非法"):
        build_fields("hello", action="not_an_action")


def test_build_fields_rejects_non_numeric_int_field():
    with pytest.raises(FieldError, match="必须是整数"):
        build_fields("hello", action="other", port="not-a-number")


def test_validate_fields_still_guards_foreign_dicts():
    """对外来字典，`validate_fields()` 的每一条检查都还在。"""
    bad = {
        "action": next(iter(ACTIONS)),  # 合法 action
        "message": "x",
        "port": "8080",  # 该是 int
        "status": "-",  # 占位符
        "extra_key": 1,  # 字典外的键
        # 缺 user / message 之类的核心键由 CORE_KEYS 决定，这里不硬编码键名
    }
    problems = validate_fields(bad)
    joined = "；".join(problems)
    assert "字典外的键" in joined
    assert "port 应为 int" in joined
    assert "'-' 占位" in joined
