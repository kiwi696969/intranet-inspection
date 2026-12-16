"""告警流水线测试：条款注入 → 分级 → 去重 → 落盘，以及"数据源缺失也要进告警链路"。"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from intranet_inspection.alert import (
    RULE_ID_DATA_SOURCE_MISSING,
    AlertPipeline,
    FileChannel,
    JsonStateStore,
    JsonlChannel,
    coverage_findings,
)
from intranet_inspection.compliance import load_compliance
from intranet_inspection.models import Evidence, Finding, Severity
from intranet_inspection.reader import (
    STATUS_MISSING,
    STATUS_OK,
    STATUS_SKIPPED,
    STATUS_UNREADABLE,
    LogSource,
    SourceCoverage,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 12, 9, 0, 0, tzinfo=timezone.utc)


def finding(
    rule_id: str = "ssh_brute_force",
    level: Severity = Severity.HIGH,
    subject: str = "10.0.0.1",
    host: str = "localhost",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        level=level,
        title="SSH 暴力破解",
        subject=subject,
        evidence=Evidence(
            raw_lines=["Failed password for root from 10.0.0.1"],
            locations=["tests/fixtures/logs/auth_ubuntu24.log:4"],
            reproduce="grep -nE 'Failed password' tests/fixtures/logs/auth_ubuntu24.log",
        ),
        host=host,
        detail="13 次失败",
    )


# ------------------------------------------------------- 数据源覆盖 → Finding


def test_ok_and_skipped_sources_produce_no_finding() -> None:
    coverages = [
        SourceCoverage(name="auth", path="/var/log/auth.log", status=STATUS_OK, lines=4412),
        SourceCoverage(name="nginx_access", path=None, status=STATUS_SKIPPED, reason="optional"),
    ]
    assert coverage_findings(coverages) == []


def test_missing_required_source_is_info_not_silence() -> None:
    coverage = SourceCoverage(
        name="auth", path=None, status=STATUS_MISSING, reason="候选路径均不存在：/var/log/auth.log、/var/log/secure"
    )
    source = LogSource(name="auth", candidates=("/var/log/auth.log", "/var/log/secure"))
    found = coverage_findings([coverage], [source])

    assert len(found) == 1
    assert found[0].rule_id == RULE_ID_DATA_SOURCE_MISSING
    assert found[0].level is Severity.INFO
    # subject 必须与引擎 ``engine.coverage.missing_finding`` 一致（``log_source:名字``）：
    # 写裸名字的话，同一条源经引擎和经本函数会得到两个指纹 → 同一件事报两遍
    assert found[0].subject == "log_source:auth"
    # 证据必须指向"当时要找的路径"，否则事后没法复核
    assert found[0].evidence.locations == ["/var/log/auth.log"]
    assert "ls -l /var/log/auth.log /var/log/secure" in found[0].evidence.reproduce


def test_unreadable_is_distinct_from_missing() -> None:
    """权限不足不是"没装这个服务"：一个是环境正常，一个是有人在挡。"""
    coverage = SourceCoverage(
        name="auth", path="/var/log/auth.log", status=STATUS_UNREADABLE, reason="无权限读取"
    )
    found = coverage_findings([coverage], [LogSource(name="auth", candidates=("/var/log/auth.log",))])
    assert found[0].level is Severity.MEDIUM
    assert "无法读取" in found[0].title


# ---------------------------------------------------------------- 流水线


def test_pipeline_injects_compliance_from_config() -> None:
    cmap = load_compliance(ROOT / "rules" / "compliance.yaml")
    bundle = AlertPipeline(compliance=cmap).run([finding()], dry_run=True, now=NOW)
    assert bundle.alerts[0].compliance == ["8.1.4.1", "8.1.4.3", "8.1.4.4"]
    assert bundle.alerts[0].severity is Severity.HIGH
    assert bundle.alerts[0].severity_reason == ("base=high",)


def test_second_run_is_suppressed_not_duplicated(tmp_path: Path) -> None:
    pipeline = AlertPipeline(store=JsonStateStore(tmp_path / "state.json"))
    first = pipeline.run([finding()], dry_run=True, now=NOW)
    second = pipeline.run([finding()], dry_run=True, now=NOW + timedelta(minutes=3))

    assert len(first.alerts) == 1 and first.alerts[0].occurrences == 1
    assert second.alerts == []                      # 不重复通知
    assert len(second.suppressed) == 1              # 但**入库留痕**
    assert second.suppressed[0].occurrences == 2
    assert second.suppressed[0].suppressed_reason.startswith("cooldown")


def test_suppressed_alerts_are_still_serialisable(tmp_path: Path) -> None:
    pipeline = AlertPipeline(store=JsonStateStore(tmp_path / "state.json"))
    pipeline.run([finding()], dry_run=True, now=NOW)
    second = pipeline.run([finding()], dry_run=True, now=NOW + timedelta(minutes=1))
    record = second.suppressed[0].to_dict()
    assert record["status"] == "suppressed"
    assert record["fingerprint"] == finding().fingerprint
    assert record["evidence"]["locations"] == ["tests/fixtures/logs/auth_ubuntu24.log:4"]


def test_dry_run_writes_nothing(tmp_path: Path) -> None:
    out = tmp_path / "alerts"
    pipeline = AlertPipeline(
        channels=(FileChannel(out), JsonlChannel(out / "alerts.jsonl")),
    )
    bundle = pipeline.run([finding()], dry_run=True, now=NOW)
    assert bundle.dry_run is True
    assert not out.exists()


def test_channels_write_same_structured_payload(tmp_path: Path) -> None:
    out = tmp_path / "alerts"
    pipeline = AlertPipeline(
        channels=(FileChannel(out), JsonlChannel(out / "alerts.jsonl")),
    )
    pipeline.run([finding()], dry_run=False, now=NOW)

    archive = next(out.glob("alerts-*.json"))
    payload = json.loads(archive.read_text(encoding="utf-8"))
    assert payload["alerts"][0]["rule_id"] == "ssh_brute_force"
    assert payload["alerts"][0]["severity"] == "high"
    assert payload["coverage"] == []  # 本轮没传覆盖信息就写空数组，不留悬空字段

    lines = (out / "alerts.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["fingerprint"] == payload["alerts"][0]["fingerprint"]


def test_channel_failure_is_recorded_not_swallowed(tmp_path: Path) -> None:
    """通道坏了不许丢告警：错误进 delivery_errors，报告里会显示。"""

    class BrokenChannel:
        name = "broken"

        def emit(self, bundle) -> int:  # noqa: ANN001
            raise OSError("磁盘满")

    bundle = AlertPipeline(channels=(BrokenChannel(),)).run([finding()], dry_run=False, now=NOW)
    assert bundle.delivery_errors == ["broken: 磁盘满"]
    assert len(bundle.alerts) == 1  # 告警本身还在


def test_data_source_missing_lands_in_unmapped_section() -> None:
    """工具自身的覆盖度问题不挂等保条款，报告里单列"安全增强项"。"""
    cmap = load_compliance(ROOT / "rules" / "compliance.yaml")
    coverage = SourceCoverage(name="syslog", path=None, status=STATUS_MISSING, reason="不存在")
    bundle = AlertPipeline(compliance=cmap).run([], coverage=[coverage], dry_run=True, now=NOW)

    assert bundle.total == 1
    assert bundle.alerts[0].compliance == []
    assert [alert.rule_id for alert in bundle.unmapped()] == [RULE_ID_DATA_SOURCE_MISSING]


def test_alerts_sorted_by_severity_then_rule() -> None:
    items = [
        finding("sudo_failure", Severity.LOW, "a"),
        finding("ssh_root_login", Severity.MEDIUM, "b"),
        finding("ssh_brute_force", Severity.HIGH, "c"),
    ]
    bundle = AlertPipeline().run(items, dry_run=True, now=NOW)
    assert [alert.rule_id for alert in bundle.alerts] == [
        "ssh_brute_force",
        "ssh_root_login",
        "sudo_failure",
    ]


# ------------------------------------------- 跨资产扩散（+1 spread 的输入）
#
# 这一组守的是「判据有、输入无」那类问题：``severity.py`` 里
# ``affected_assets >= spread_threshold`` 早就写了，单测也直接喂 9 能升一级，
# 但流水线从来不填 ``affected_assets``，于是线上永远走不到那条分支。
# 下面五条从两个方向卡住：该升的必须升（多主机），不该升的一条都不许升
# （单机、命中次数多不等于资产多、不同规则不互相抬）。


def test_single_host_never_triggers_spread() -> None:
    """单机巡检：host 全是默认 localhost，资产数恒 1，判定与从前一致。"""
    bundle = AlertPipeline().run([finding(level=Severity.MEDIUM)], dry_run=True, now=NOW)

    assert bundle.alerts[0].severity is Severity.MEDIUM
    assert "+1 spread" not in bundle.alerts[0].severity_reason


def test_same_rule_on_five_hosts_raises_one_level() -> None:
    """同一规则落在 5 台机上 = 一次面状暴露，升一级并留下理由。"""
    items = [
        finding(level=Severity.MEDIUM, subject=f"10.0.0.{i}", host=f"web{i:02d}")
        for i in range(1, 6)
    ]
    bundle = AlertPipeline().run(items, dry_run=True, now=NOW)

    assert len(bundle.alerts) == 5
    for alert in bundle.alerts:
        assert alert.severity is Severity.HIGH, alert.severity_reason
        assert "+1 spread" in alert.severity_reason


def test_four_hosts_is_below_threshold() -> None:
    """4 台差一台，不许升 —— 阈值是 5，不能拿 "大概差不多" 当达标。"""
    items = [
        finding(level=Severity.MEDIUM, subject=f"10.0.0.{i}", host=f"web{i:02d}")
        for i in range(1, 5)
    ]
    bundle = AlertPipeline().run(items, dry_run=True, now=NOW)

    for alert in bundle.alerts:
        assert alert.severity is Severity.MEDIUM
        assert "+1 spread" not in alert.severity_reason


def test_many_hits_on_one_host_is_occurrence_not_spread() -> None:
    """一台机上同一规则命中 5 次，仍是 1 个资产 —— 那是 occurrences 的事，不是扩散。"""
    items = [finding(level=Severity.MEDIUM, subject=f"10.0.0.{i}") for i in range(1, 6)]
    bundle = AlertPipeline().run(items, dry_run=True, now=NOW)

    assert len(bundle.alerts) == 5
    for alert in bundle.alerts:
        assert "+1 spread" not in alert.severity_reason


def test_different_rules_on_different_hosts_do_not_add_up() -> None:
    """五条不同规则各占一台主机：总主机数够 5，但它们不是一个面，不许互相抬级。"""
    rule_ids = (
        "ssh_brute_force",
        "web_scan",
        "sudo_failure",
        "web_injection",
        "web_login_brute",
    )
    items = [
        finding(rule_id=rule_id, level=Severity.MEDIUM, subject="10.0.0.1", host=f"web{i:02d}")
        for i, rule_id in enumerate(rule_ids)
    ]
    bundle = AlertPipeline().run(items, dry_run=True, now=NOW)

    assert len(bundle.alerts) == 5
    for alert in bundle.alerts:
        assert "+1 spread" not in alert.severity_reason
