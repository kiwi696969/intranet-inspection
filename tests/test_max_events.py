"""``targets.max_events``：单源事件上限（日志暴涨/投毒时的内存兜底）。

语义只有一条：**超限必须出声**。悄悄只读前 N 条会让"没告警"与"没读完"同形，
所以截断要进 warnings；默认 100000（保守上限），0 表示显式不限。
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from tests.conftest import build_loaded, make_rule
from intranet_inspection.config.schema import AppConfig, TargetsConfig
from intranet_inspection.engine import InspectionEngine, StateStore

AUTH = "/var/log/auth.log"

BRUTE_FORCE_RULE = dict(
    checker="ssh_brute_force",
    level="high",
    params={
        "source": "auth",
        "failed_attempts": 10,
        "window_minutes": 5,
        "success_after_fail": True,
        "ignore_users": [],
    },
)

ROOT_LOGIN_RULE = dict(
    checker="log_pattern",
    level="medium",
    params={
        "source": "auth",
        "pattern": r"Accepted \S+ for root from (?P<ip>\S+)",
        "group_by": "ip",
    },
)


def _engine(tmp_path, make_reader, text, *, max_events=None):
    rules = [
        make_rule("ssh_brute_force", compliance=("8.1.4.1",), **BRUTE_FORCE_RULE),
        make_rule("ssh_root_login", compliance=("8.1.4.1",), **ROOT_LOGIN_RULE),
    ]
    targets = {"log_sources": [{"name": "auth", "format": "syslog", "candidates": [AUTH]}]}
    if max_events is not None:
        targets["max_events"] = max_events
    loaded = build_loaded(tmp_path, rules=rules, targets=targets)
    reader = make_reader({AUTH: text})
    return InspectionEngine(loaded, reader=reader, state=StateStore(":memory:"))


def test_default_conservative_limit_keeps_full_text(tmp_path, make_reader, auth_log_text):
    result = _engine(tmp_path, make_reader, auth_log_text).run()
    assert "ssh_brute_force" in {f.rule_id for f in result.findings}
    assert not any("max_events" in w for w in result.warnings)


def test_high_limit_does_not_truncate(tmp_path, make_reader, auth_log_text):
    result = _engine(tmp_path, make_reader, auth_log_text, max_events=1000).run()
    assert "ssh_brute_force" in {f.rule_id for f in result.findings}
    assert not any("max_events" in w for w in result.warnings)


def test_exact_limit_is_not_truncation(tmp_path, make_reader, auth_log_text):
    lines = auth_log_text.splitlines()[:3]
    result = _engine(tmp_path, make_reader, "\n".join(lines) + "\n", max_events=3).run()
    assert not any("max_events" in w for w in result.warnings)


def test_truncates_and_warns(tmp_path, make_reader, auth_log_text):
    """只处理前 3 条：爆破证据在后半段，所以既不出告警，也必须写明已截断。"""
    result = _engine(tmp_path, make_reader, auth_log_text, max_events=3).run()
    assert "ssh_brute_force" not in {f.rule_id for f in result.findings}
    hits = [w for w in result.warnings if "max_events" in w]
    assert len(hits) == 1
    assert "max_events=3" in hits[0] and "截断" in hits[0]


def test_negative_is_rejected():
    with pytest.raises(ValidationError):
        TargetsConfig(max_events=-1)
    with pytest.raises(ValidationError):
        AppConfig.model_validate({"targets": {"max_events": -1}})


def test_schema_default_is_conservative():
    assert TargetsConfig().max_events == 100_000
    assert TargetsConfig(max_events=0).max_events == 0


def test_explicit_zero_means_unlimited(tmp_path, make_reader):
    lines = ["2026-11-08T13:21:02+08:00 lab sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2"] * 5
    result = _engine(tmp_path, make_reader, "\n".join(lines) + "\n", max_events=0).run()
    assert not any("max_events" in w for w in result.warnings)
