"""去重与冷静期测试。

要钉住的不变量：

1. 同一指纹在窗口内只通知一次（否则运维会被刷到关规则）
2. **抑制不丢数据**：窗口内仍然累加 ``occurrences``
3. 窗口过后重新通知（问题还在、没人处理，必须再提醒）
4. ``notified=False`` 的巡检**不刷新** ``notified_at`` —— 刷了冷静期就永远不过期
5. 状态文件坏了不能把巡检搞挂（方向要偏"多发"而不是"静默漏报"）
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from intranet_inspection.alert.dedupe import (
    ACTION_COOLDOWN,
    ACTION_NEW,
    ACTION_REOPEN,
    ACTION_SUMMARY,
    AlertState,
    DedupePolicy,
    JsonStateStore,
    apply_decision,
    decide,
)
from intranet_inspection.models import Severity

NOW = datetime(2026, 11, 12, 10, 0, 0, tzinfo=timezone.utc)
FP = "a1b2c3d4e5f60718"


def test_first_sight_is_new() -> None:
    decision = decide(None, fingerprint=FP, level=Severity.HIGH, now=NOW)
    assert decision.action == ACTION_NEW
    assert decision.occurrences == 1
    assert not decision.is_quiet


def test_repeat_inside_window_is_quiet_but_counted() -> None:
    previous = AlertState(
        fingerprint=FP,
        first_seen=(NOW - timedelta(minutes=5)).isoformat(),
        last_seen=(NOW - timedelta(minutes=5)).isoformat(),
        notified_at=(NOW - timedelta(minutes=5)).isoformat(),
        occurrences=2,
    )
    decision = decide(previous, fingerprint=FP, level=Severity.HIGH, now=NOW)
    assert decision.action == ACTION_COOLDOWN
    assert decision.is_quiet
    assert decision.occurrences == 3
    assert decision.window_minutes == 15


def test_every_tenth_repeat_sends_a_summary() -> None:
    previous = AlertState(
        fingerprint=FP,
        notified_at=(NOW - timedelta(minutes=1)).isoformat(),
        occurrences=9,
    )
    decision = decide(previous, fingerprint=FP, level=Severity.HIGH, now=NOW)
    assert decision.action == ACTION_SUMMARY
    assert decision.occurrences == 10
    assert not decision.is_quiet


def test_window_expiry_reopens_the_alert() -> None:
    previous = AlertState(
        fingerprint=FP,
        notified_at=(NOW - timedelta(minutes=16)).isoformat(),
        occurrences=4,
    )
    decision = decide(previous, fingerprint=FP, level=Severity.HIGH, now=NOW)
    assert decision.action == ACTION_REOPEN
    assert decision.occurrences == 5


def test_window_depends_on_final_severity() -> None:
    previous = AlertState(
        fingerprint=FP,
        notified_at=(NOW - timedelta(minutes=20)).isoformat(),
        occurrences=1,
    )
    # 20 分钟前通知过：high（15 分钟窗口）该重开，medium（60 分钟）仍在冷静期
    assert decide(previous, fingerprint=FP, level=Severity.HIGH, now=NOW).action == ACTION_REOPEN
    assert decide(previous, fingerprint=FP, level=Severity.MEDIUM, now=NOW).action == ACTION_COOLDOWN


def test_custom_policy_window_is_honoured() -> None:
    policy = DedupePolicy().windows  # 取默认值后覆盖 high
    custom = DedupePolicy(windows={**policy, Severity.HIGH: timedelta(minutes=1)})
    previous = AlertState(fingerprint=FP, notified_at=(NOW - timedelta(minutes=2)).isoformat())
    assert decide(previous, fingerprint=FP, level=Severity.HIGH, now=NOW, policy=custom).action == ACTION_REOPEN


def test_quiet_run_does_not_refresh_notified_at() -> None:
    """核心回归：如果每次巡检都刷新 notified_at，冷静期永远不过期，告警再也发不出去。"""
    states: dict[str, AlertState] = {}
    first = decide(None, fingerprint=FP, level=Severity.HIGH, now=NOW)
    state = apply_decision(
        states, first, fingerprint=FP, rule_id="ssh_brute_force", subject="10.0.0.1",
        level=Severity.HIGH, now=NOW, notified=True,
    )
    notified_at = state.notified_at

    later = NOW + timedelta(minutes=5)
    again = decide(state, fingerprint=FP, level=Severity.HIGH, now=later)
    state = apply_decision(
        states, again, fingerprint=FP, rule_id="ssh_brute_force", subject="10.0.0.1",
        level=Severity.HIGH, now=later, notified=notified_at is None,
    )
    assert state.notified_at == notified_at
    assert state.occurrences == 2
    assert state.first_seen == NOW.isoformat()


def test_state_store_roundtrip(tmp_path: Path) -> None:
    store = JsonStateStore(tmp_path / "state" / "alerts.json")
    state = AlertState(
        fingerprint=FP,
        rule_id="ssh_brute_force",
        subject="10.0.0.1",
        level="high",
        first_seen=NOW.isoformat(),
        last_seen=NOW.isoformat(),
        occurrences=3,
        notified_at=NOW.isoformat(),
    )
    store.save({FP: state})
    loaded = store.load()
    assert loaded[FP].occurrences == 3
    assert loaded[FP].rule_id == "ssh_brute_force"


def test_missing_state_file_is_first_run(tmp_path: Path) -> None:
    assert JsonStateStore(tmp_path / "nope.json").load() == {}


def test_corrupt_state_file_does_not_crash(tmp_path: Path) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    assert JsonStateStore(broken).load() == {}
