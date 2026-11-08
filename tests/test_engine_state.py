"""状态库：冷静期去重 + 按源分片的结论缓存（FR-9.1 / FR-9.2 / NFR-2.3）。

两条最容易被写错的语义，各有用例锁死：

1. **等级升高必须突破冷静期。** 若 ``medium`` 升 ``high`` 也被拦，
   等于把"情况变严重了"静默吞掉。
2. **位置不进指纹。** 同一问题第二天在新行号上出现，必须仍被拦下。
   这条在 ``test_fingerprint_stability.py`` 里已有覆盖，这里从"库"这一侧再验一次。
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from intranet_inspection.engine.state import (
    EMIT_ESCALATED,
    EMIT_EXPIRED,
    EMIT_NEW,
    EMIT_SUPPRESSED,
    StateStore,
    finding_from_dict,
    finding_to_dict,
)
from intranet_inspection.models import Evidence, Finding, Severity

NOW = datetime(2026, 11, 8, 12, 0, tzinfo=timezone.utc)


def _finding(*, level: Severity = Severity.HIGH, subject: str = "192.168.96.1", line: int = 1221):
    return Finding(
        rule_id="ssh_brute_force",
        level=level,
        title="SSH 暴力破解",
        subject=subject,
        evidence=Evidence(
            raw_lines=["Failed password for root"],
            locations=[f"/var/log/auth.log:{line}"],
            reproduce="grep -n 'Failed password' /var/log/auth.log",
        ),
    )


@pytest.fixture
def store():
    with StateStore(":memory:") as state:
        yield state


def _emit(store, finding, *, window=60, now=NOW):
    return store.should_emit(
        finding.fingerprint,
        rule_id=finding.rule_id,
        level=finding.level,
        host=finding.host,
        subject=finding.subject,
        window_minutes=window,
        now=now,
    )


# ---------------------------------------------------------------- 冷静期
def test_first_sighting_is_new(store):
    assert _emit(store, _finding()) == (True, EMIT_NEW)


def test_same_finding_within_window_is_suppressed(store):
    finding = _finding()
    _emit(store, finding)
    send, reason = _emit(store, finding, now=NOW + timedelta(minutes=30))
    assert send is False
    assert reason == EMIT_SUPPRESSED


def test_window_expiry_releases(store):
    finding = _finding()
    _emit(store, finding)
    send, reason = _emit(store, finding, now=NOW + timedelta(minutes=61))
    assert send is True
    assert reason == EMIT_EXPIRED


def test_escalation_breaks_through_window(store):
    """medium → high 必须发：冷静期的目的是"别重复打扰"，不是"别让人知道更糟了"。"""
    _emit(store, _finding(level=Severity.MEDIUM))
    send, reason = _emit(store, _finding(level=Severity.HIGH), now=NOW + timedelta(minutes=5))
    assert send is True
    assert reason == EMIT_ESCALATED


def test_downgrade_does_not_break_through(store):
    _emit(store, _finding(level=Severity.HIGH))
    send, _ = _emit(store, _finding(level=Severity.MEDIUM), now=NOW + timedelta(minutes=5))
    assert send is False


def test_zero_window_disables_dedup(store):
    finding = _finding()
    _emit(store, finding, window=0)
    send, _ = _emit(store, finding, window=0, now=NOW + timedelta(seconds=1))
    assert send is True


def test_occurrences_accumulate(store):
    finding = _finding()
    for _ in range(3):
        _emit(store, finding)
    assert store.seen_count() == 1


def test_line_numbers_do_not_split_fingerprints(store):
    """同一问题换了行号仍是同一条 —— 日志每天都在长，行号每天都在变。"""
    _emit(store, _finding(line=1221))
    send, reason = _emit(store, _finding(line=1450), now=NOW + timedelta(minutes=10))
    assert send is False
    assert reason == EMIT_SUPPRESSED


def test_different_subject_is_different_problem(store):
    _emit(store, _finding(subject="192.168.96.1"))
    send, _ = _emit(store, _finding(subject="192.168.96.2"), now=NOW + timedelta(minutes=5))
    assert send is True


def test_forget_allows_re_alerting(store):
    finding = _finding()
    _emit(store, finding)
    assert store.forget(finding.fingerprint) is True
    send, reason = _emit(store, finding, now=NOW + timedelta(minutes=5))
    assert (send, reason) == (True, EMIT_NEW)


# ---------------------------------------------------------------- 结论缓存
def test_source_cache_roundtrip(store):
    finding = _finding()
    store.save_source(
        "auth",
        signature="sig-1",
        path="/var/log/auth.log",
        inode=7,
        size=1024,
        mtime=1.5,
        lines=27,
        findings=[finding],
        now=NOW,
    )
    cached = store.load_source("auth")
    assert cached is not None
    assert cached["signature"] == "sig-1"
    assert cached["lines"] == 27
    assert len(cached["findings"]) == 1
    restored = finding_from_dict(cached["findings"][0])
    assert restored.fingerprint == finding.fingerprint
    assert restored.level is Severity.HIGH


def test_saving_same_source_overwrites(store):
    store.save_source("auth", signature="a", path="/a", findings=[], now=NOW)
    store.save_source("auth", signature="b", path="/a", findings=[], now=NOW)
    assert store.source_count() == 1
    assert store.load_source("auth")["signature"] == "b"


def test_unknown_source_returns_none(store):
    assert store.load_source("nope") is None


def test_corrupt_cache_is_treated_as_missing(store, monkeypatch):
    """缓存坏了就当没缓存：重跑一遍总比崩掉强，更不能给出错误的"没问题"。"""
    store.save_source("auth", signature="a", path="/a", findings=[], now=NOW)
    with store._tx() as conn:  # noqa: SLF001 - 故意破坏数据验证降级
        conn.execute("UPDATE source_state SET findings_json = '{broken' WHERE name = 'auth'")
    cached = store.load_source("auth")
    assert cached["findings"] == []
    assert cached["signature"] == ""


# ---------------------------------------------------------------- 巡检记录
def test_run_record_and_recent(store):
    store.record_run(
        "run-1",
        started_at=NOW,
        finished_at=NOW + timedelta(seconds=3),
        config_digest="d1",
        mode="incremental",
        findings=2,
        suppressed=1,
        failed=0,
        summary={"counts": {"high": 1}},
    )
    runs = store.recent_runs()
    assert len(runs) == 1
    assert runs[0]["run_id"] == "run-1"
    assert runs[0]["mode"] == "incremental"


def test_stats_and_reset(store):
    _emit(store, _finding())
    store.save_source("auth", signature="a", path="/a", findings=[], now=NOW)
    store.record_run(
        "run-1",
        started_at=NOW,
        finished_at=NOW,
        config_digest="d",
        mode="full",
        findings=0,
        suppressed=0,
        failed=0,
    )
    stats = store.stats()
    assert stats["fingerprints"] == 1
    assert stats["sources"] == 1
    assert stats["runs"] == 1

    store.reset()
    assert store.seen_count() == 0
    assert store.source_count() == 0
    assert store.run_count() == 0


# ---------------------------------------------------------------- 序列化
def test_finding_serialization_keeps_compliance_and_detail():
    finding = replace(_finding(), compliance=["8.1.4.1"], detail="补充说明")
    restored = finding_from_dict(finding_to_dict(finding))
    assert restored.compliance == ["8.1.4.1"]
    assert restored.detail == "补充说明"
    assert restored.evidence.reproduce == finding.evidence.reproduce
