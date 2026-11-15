"""分级策略测试：级别由规则声明，运行期只能"升降一级"且必须给理由。

不变量（改任何一条都说明策略坏了）：

1. 没有因子时，结果 === base（策略不该偷偷改级别）
2. 净变化最多 ±1（多因子叠加不许飞出）
3. 不可降级规则"降不下去"，但**不会**被抬到比 base 更高
4. 每次升降都必须在 ``severity_reason`` 里留下可读原因
"""

from __future__ import annotations

import pytest

from intranet_inspection.alert.severity import (
    FACTOR_ASSET_CRITICAL,
    FACTOR_PERSISTENT,
    FACTOR_WHITELISTED,
    SUPPRESS_MAINTENANCE,
    SUPPRESS_WHITELIST,
    FindingContext,
    SeverityPolicy,
    evaluate_severity,
)
from intranet_inspection.models import Severity


def ctx(**kwargs) -> FindingContext:
    base = {"rule_id": "ssh_brute_force", "base_severity": Severity.HIGH}
    base.update(kwargs)
    return FindingContext(**base)


def test_plain_finding_keeps_its_declared_level() -> None:
    result = evaluate_severity(ctx(), SeverityPolicy())
    assert result.severity is Severity.HIGH
    assert result.reasons == ("base=high",)
    assert result.suppressed_reason is None


@pytest.mark.parametrize(
    "level", [Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
)
def test_no_factor_means_no_change_for_every_level(level: Severity) -> None:
    result = evaluate_severity(ctx(base_severity=level), SeverityPolicy())
    assert result.severity is level


def test_whitelist_downgrades_one_step_and_leaves_trace() -> None:
    result = evaluate_severity(ctx(whitelisted=True), SeverityPolicy())
    assert result.severity is Severity.MEDIUM
    assert f"-1 {FACTOR_WHITELISTED}" in result.reasons
    assert result.suppressed_reason == SUPPRESS_WHITELIST


def test_maintenance_window_is_a_suppression_not_a_drop() -> None:
    result = evaluate_severity(ctx(in_maintenance=True), SeverityPolicy())
    assert result.suppressed_reason == SUPPRESS_MAINTENANCE
    assert result.severity is Severity.MEDIUM


def test_no_downgrade_rule_resists_the_downgrade() -> None:
    result = evaluate_severity(
        ctx(rule_id="uid_zero_account", whitelisted=True), SeverityPolicy()
    )
    assert result.severity is Severity.HIGH
    assert "floor=high" in result.reasons


def test_no_downgrade_does_not_upgrade_a_medium_finding() -> None:
    """``file_integrity`` 的"基线外新增"是 medium；"不可降级"≠"必须升级"。"""
    result = evaluate_severity(
        ctx(rule_id="file_integrity", base_severity=Severity.MEDIUM), SeverityPolicy()
    )
    assert result.severity is Severity.MEDIUM
    assert all("floor" not in reason for reason in result.reasons)


def test_multiple_upgrade_factors_clamp_to_one_step() -> None:
    result = evaluate_severity(
        ctx(
            base_severity=Severity.MEDIUM,
            asset_criticality="critical",
            occurrences=5,
            affected_assets=9,
            compliance_mandatory=True,
        ),
        SeverityPolicy(),
    )
    assert result.severity is Severity.HIGH
    assert "clamp=±1" in result.reasons
    assert f"+1 {FACTOR_ASSET_CRITICAL}" in result.reasons
    assert f"+1 {FACTOR_PERSISTENT}" in result.reasons


def test_upgrade_at_ceiling_says_so_instead_of_silently_ignoring() -> None:
    result = evaluate_severity(ctx(asset_criticality="critical"), SeverityPolicy())
    assert result.severity is Severity.HIGH
    assert "cap=high" in result.reasons


def test_persistence_needs_both_count_and_window() -> None:
    frequent = evaluate_severity(ctx(occurrences=3, window_days=7), SeverityPolicy())
    assert f"+1 {FACTOR_PERSISTENT}" in frequent.reasons

    old = evaluate_severity(ctx(occurrences=30, window_days=90), SeverityPolicy())
    assert all("persistent" not in reason for reason in old.reasons)


def test_policy_can_turn_off_adjustment_entirely() -> None:
    policy = SeverityPolicy(max_shift=0)
    result = evaluate_severity(ctx(whitelisted=True), policy)
    assert result.severity is Severity.HIGH
    assert "clamp=±0" in result.reasons


def test_floor_only_holds_the_base_level_it_does_not_lift_above_it() -> None:
    """``cron_suspicious`` 的 base 是 low：托底只托回 low，不会跳到 high。"""
    result = evaluate_severity(
        ctx(rule_id="cron_suspicious", base_severity=Severity.LOW, known_exception=True),
        SeverityPolicy(),
    )
    assert result.severity is Severity.LOW
    assert "floor=low" in result.reasons
