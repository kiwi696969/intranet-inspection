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


def finding(rule_id: str = "ssh_brute_force", level: Severity = Severity.HIGH, subject: str = "10.0.0.1") -> Finding:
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
