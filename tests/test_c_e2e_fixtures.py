"""端到端回归：真实的样本日志必须产出**可复现**的 Finding。

这条用例来自 B 的验收要求：抽查任意告警的 ``locator``，按里面的 ``文件:行号``
能直接定位到原文。所以这里不只断言"有告警"，而是拿 locator 回原文取那一行对照 ——
只断言条数，等于默许证据链是编的。
"""

from __future__ import annotations

from pathlib import Path

from intranet_inspection.alert import AlertPipeline
from intranet_inspection.checks.log_rules import SshBruteForce, SshBruteForceParams
from intranet_inspection.compliance import load_compliance
from intranet_inspection.context import Context
from intranet_inspection.preprocess import Preprocessor
from intranet_inspection.reader import FileReader, LogSource

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = "tests/fixtures/logs/auth_ubuntu24.log"


def load_events():
    reader = FileReader(root=ROOT)
    source = LogSource(name="auth", candidates=(FIXTURE,), fmt="syslog")
    events = list(Preprocessor().iter_events(reader, source))
    return reader, source, events


def test_brute_force_finding_points_at_the_real_line() -> None:
    reader, source, events = load_events()
    assert reader.coverage[0].lines == 27  # 契约 §5.4 的"读到了多少行"

    ctx = Context(reader=reader, extras={"events": events, "log_sources": [source]})
    checker = SshBruteForce(
        SshBruteForceParams(rule_id="ssh_brute_force", failed_attempts=10, window_minutes=5)
    )
    findings = checker.run(ctx)
    assert len(findings) == 1

    finding = findings[0]
    assert finding.subject == "192.168.96.1"
    assert "失败后成功登录" in finding.title  # 样本里确有 Accepted，升级提示不能丢

    path, lineno = finding.evidence.locations[0].rsplit(":", 1)
    original = (ROOT / path).read_text(encoding="utf-8").splitlines()[int(lineno) - 1]
    assert "Failed password" in original
    assert "192.168.96.1" in original
    assert path in finding.evidence.reproduce


def test_same_fixture_still_matches_after_compliance_and_reporting() -> None:
    """走完整个告警链路后，指纹与条款号都不能变。"""
    reader, source, events = load_events()
    ctx = Context(reader=reader, extras={"events": events, "log_sources": [source]})
    findings = SshBruteForce(
        SshBruteForceParams(rule_id="ssh_brute_force", failed_attempts=10, window_minutes=5)
    ).run(ctx)

    cmap = load_compliance(ROOT / "rules" / "compliance.yaml")
    bundle = AlertPipeline(compliance=cmap).run(
        findings, coverage=reader.coverage, dry_run=True
    )
    alert = bundle.alerts[0]
    assert alert.fingerprint == findings[0].fingerprint  # 注入条款不影响身份
    assert alert.compliance == ["8.1.4.1", "8.1.4.3", "8.1.4.4"]
    assert alert.severity_reason == ("base=high",)
