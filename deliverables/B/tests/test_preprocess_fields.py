"""`Event.fields` 键名契约的测试（字典见 docs/event-fields.md）。"""

from __future__ import annotations

import pytest

from intranet_inspection.preprocess.fields import (
    ACTIONS,
    CORE_KEYS,
    FIELD_KEYS,
    OPTIONAL_KEYS,
    FieldError,
    build_fields,
    empty_fields,
    fold_legacy_keys,
    normalize_value,
    top_level_keys,
    validate_fields,
)


def test_core_and_optional_keys_are_stable():
    """键集合改动会波及所有 checker，这里钉死，改动必须走文档评审。"""
    assert CORE_KEYS == ("user", "src_ip", "action", "unit", "message")
    assert set(OPTIONAL_KEYS) == {"port", "path", "status", "method", "ua", "user_valid", "dst_ip"}
    assert len(FIELD_KEYS) == len(set(FIELD_KEYS))


def test_no_overlap_between_top_level_and_fields():
    """ts / host 必须在顶层，不能同时出现在 fields 里 —— 否则同一数据存两处。"""
    assert set(FIELD_KEYS).isdisjoint(set(top_level_keys()))
    assert {"ts", "host"} <= set(top_level_keys())


def test_actions_is_closed_set():
    assert len(ACTIONS) == 12
    assert {"auth_success", "auth_failure", "sudo_failure", "http_request", "log_clear"} <= ACTIONS


def test_ssh_line_fields():
    """按调研表 L-01 的真实行构造：invalid user 要同时给出 user 与 user_valid。"""
    fields = build_fields(
        message="Failed password for invalid user admin from 192.168.96.1 port 51234 ssh2",
        action="auth_failure",
        user="admin",
        user_valid=False,
        src_ip="192.168.96.1",
        port="51234",
        unit="sshd",
    )
    assert fields["port"] == 51234 and isinstance(fields["port"], int)
    assert fields["user_valid"] is False
    assert validate_fields(fields) == []


def test_nginx_dash_becomes_none():
    """combined 格式的用户字段是 `-`，必须归一成 None。"""
    fields = build_fields(
        message='GET /admin.php HTTP/1.1',
        action="http_request",
        user="-",
        src_ip="192.168.96.129",
        status="404",
        path="/admin.php",
        method="GET",
        ua="Nikto/2.1.6",
        unit="nginx",
    )
    assert fields["user"] is None
    assert fields["status"] == 404
    assert "Nikto" in fields["ua"]


def test_missing_optional_keys_filled_with_none():
    fields = build_fields(message="something", action="other")
    for key in FIELD_KEYS:
        assert key in fields
    assert fields["src_ip"] is None and fields["user"] is None


def test_unknown_key_rejected():
    with pytest.raises(FieldError, match="未定义的字段键"):
        build_fields(message="x", action="other", client_ip="1.2.3.4")


def test_bad_action_rejected():
    with pytest.raises(FieldError, match="action 取值非法"):
        build_fields(message="x", action="login_failed")


def test_non_integer_port_rejected():
    with pytest.raises(FieldError, match="必须是整数"):
        build_fields(message="x", action="other", port="51234abc")


def test_validate_flags_dash_placeholder():
    problems = validate_fields(empty_fields(action="other", message="x") | {"user": "-"})
    assert any("'-'" in p for p in problems)


def test_validate_flags_empty_message():
    fields = empty_fields(action="other", message="   ")
    assert any("message 为空" in p for p in validate_fields(fields))


def test_validate_flags_missing_core_key():
    fields = empty_fields(action="other", message="x")
    del fields["src_ip"]
    assert any("缺少核心键" in p for p in validate_fields(fields))


def test_normalize_value_handles_null_tokens():
    assert normalize_value("-") is None
    assert normalize_value("") is None
    assert normalize_value("unknown") is None
    assert normalize_value("root") == "root"
    assert normalize_value(0) == 0


def test_fold_legacy_keys_strips_top_level_leakage():
    leaked = {"user": "root", "host": "lab-ubuntu", "ts": "2026-11-08T05:00:00Z"}
    cleaned = fold_legacy_keys(leaked)
    assert cleaned == {"user": "root"}
