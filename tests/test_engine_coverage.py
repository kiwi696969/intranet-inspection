"""日志源探测与"数据源覆盖"（契约 §5.3 / §5.4）。

这一节的每个断言都指向同一个安全问题：**"读不到日志"和"读到日志但没问题"
在报告里必须一眼可分**，否则"本次 0 条高危"会被读成"系统很安全"。
"""

from __future__ import annotations

from intranet_inspection.engine.coverage import (
    MISSING_RULE_ID,
    count_lines,
    mark_unreadable,
    missing_finding,
    probe,
)
from intranet_inspection.models import Severity
from intranet_inspection.reader import STATUS_MISSING, STATUS_OK, STATUS_SKIPPED, STATUS_UNREADABLE
from intranet_inspection.reader.sources import LogSource


def _source(name="auth", candidates=("/var/log/auth.log", "/var/log/secure"), optional=False):
    return LogSource(name=name, candidates=candidates, optional=optional)


def test_picks_first_existing_candidate(make_reader):
    reader = make_reader({"/var/log/secure": "x"})
    coverage = probe(reader, [_source()])[0]
    assert coverage.status == STATUS_OK
    assert coverage.path == "/var/log/secure"


def test_first_match_wins_even_if_later_exists(make_reader):
    """顺序语义必须定死：找到即停，不看后面的。"""
    reader = make_reader({"/var/log/auth.log": "a", "/var/log/secure": "b"})
    assert probe(reader, [_source()])[0].path == "/var/log/auth.log"


def test_missing_non_optional_is_missing(make_reader):
    coverage = probe(make_reader({}), [_source()])[0]
    assert coverage.status == STATUS_MISSING
    assert coverage.triggers_missing_finding


def test_missing_optional_is_skipped_quietly(make_reader):
    """站点没装 nginx 就没有 access.log，这不是问题。"""
    coverage = probe(make_reader({}), [_source(name="nginx", optional=True)])[0]
    assert coverage.status == STATUS_SKIPPED
    assert not coverage.triggers_missing_finding
    assert "optional" in coverage.format_line()


def test_format_line_follows_contract_shape(make_reader):
    reader = make_reader({"/var/log/auth.log": "a\nb\n"})
    coverage = probe(reader, [_source()])[0]
    coverage.lines = count_lines(reader, coverage.path)
    assert coverage.format_line() == "auth ✓ /var/log/auth.log 2 行"


def test_missing_finding_is_info_with_evidence(make_reader):
    """缺失也要产出发现，且证据不能为空。

    ``Finding.__post_init__`` 要求 evidence 非空 —— 若这里给空证据，
    "日志没读到"这个结论根本发不出来，正好落在最需要它的场景里。
    """
    source = _source()
    coverage = probe(make_reader({}), [source])[0]
    finding = missing_finding(coverage, source)

    assert finding is not None
    assert finding.rule_id == MISSING_RULE_ID
    assert finding.level is Severity.INFO
    assert finding.subject == "log_source:auth"
    # 证据：探测过的路径 + 配置项 + 可复现命令
    assert finding.evidence.locations == ["/var/log/auth.log"]
    assert finding.evidence.config_ref == "targets.log_sources[auth].candidates"
    assert "/var/log/secure" in finding.evidence.reproduce
    assert "不代表没有问题" in finding.detail


def test_optional_missing_produces_no_finding(make_reader):
    source = _source(name="nginx", optional=True)
    coverage = probe(make_reader({}), [source])[0]
    assert missing_finding(coverage, source) is None


def test_found_source_produces_no_finding(make_reader):
    source = _source()
    coverage = probe(make_reader({"/var/log/auth.log": "x"}), [source])[0]
    assert missing_finding(coverage, source) is None


def test_written_findings_are_unique_per_source(make_reader):
    """两台机器同一规则缺失，指纹不能撞 —— host 与 subject 都要进身份。"""
    sources = [_source(name="auth"), _source(name="auth_web", candidates=("/var/log/web.log",))]
    coverages = probe(make_reader({}), sources)
    findings = [missing_finding(c, s) for c, s in zip(coverages, sources)]
    assert findings[0].fingerprint != findings[1].fingerprint


def test_count_lines_is_streaming_and_safe(make_reader):
    reader = make_reader({"/var/log/auth.log": "a\nb\nc\n"})
    assert count_lines(reader, "/var/log/auth.log") == 3
    assert count_lines(reader, "/nope.log") == 0


def test_mark_unreadable_updates_status():
    from intranet_inspection.reader.sources import SourceCoverage

    coverage = SourceCoverage(name="auth", path="/var/log/auth.log", status=STATUS_OK, lines=10)
    mark_unreadable(coverage, "权限不足")
    assert coverage.status == STATUS_UNREADABLE
    assert coverage.lines == 0
    assert "权限不足" in coverage.reason
    assert coverage.triggers_missing_finding
