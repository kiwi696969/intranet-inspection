"""逻辑日志源解析与"数据源覆盖"测试（契约 v1 §5.3 / §5.4）。"""

from __future__ import annotations

import pytest

from intranet_inspection.reader import (
    STATUS_MISSING,
    STATUS_OK,
    STATUS_SKIPPED,
    STATUS_UNREADABLE,
    FileReader,
    LogSource,
    SourceCoverage,
    format_coverage,
    resolve_candidates,
)


def _touch(directory, name: str, text: str = "line\n"):
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# --------------------------------------------------------- 候选路径解析语义


def test_resolve_takes_first_existing_candidate(tmp_path):
    _touch(tmp_path, "secure")
    _touch(tmp_path, "auth.log")
    reader = FileReader(root=tmp_path)
    source = LogSource(name="auth", candidates=("auth.log", "secure"))
    assert reader.resolve_source(source).path == "auth.log"


def test_resolve_falls_back_when_first_missing(tmp_path):
    """Debian 上没有 secure、RHEL 上没有 auth.log，靠候选列表兼容。"""
    _touch(tmp_path, "secure")
    reader = FileReader(root=tmp_path)
    source = LogSource(name="auth", candidates=("auth.log", "secure"))
    assert reader.resolve_source(source).path == "secure"


def test_resolve_stops_at_first_hit(tmp_path):
    """找到即停：后面的候选存在也不该被采用（否则两台机器的行为会漂移）。"""
    _touch(tmp_path, "a.log")
    _touch(tmp_path, "b.log")
    reader = FileReader(root=tmp_path)
    source = LogSource(name="s", candidates=("a.log", "b.log"))
    assert reader.resolve_source(source).path == "a.log"


def test_missing_non_optional_is_reported(tmp_path):
    reader = FileReader(root=tmp_path)
    coverage = reader.resolve_source(LogSource(name="auth", candidates=("auth.log", "secure")))
    assert coverage.status == STATUS_MISSING
    assert coverage.path is None
    assert coverage.triggers_missing_finding is True
    assert "auth.log" in coverage.reason and "secure" in coverage.reason


def test_missing_optional_is_silently_skipped(tmp_path):
    reader = FileReader(root=tmp_path)
    coverage = reader.resolve_source(
        LogSource(name="nginx_access", candidates=("nginx/access.log",), optional=True)
    )
    assert coverage.status == STATUS_SKIPPED
    assert coverage.triggers_missing_finding is False
    assert "optional" in coverage.format_line()


def test_resolve_candidates_pure_function():
    files = {"b"}
    assert resolve_candidates(["a", "b", "c"], lambda p: p in files) == "b"
    assert resolve_candidates(["x"], lambda p: False) is None


# --------------------------------------------------------------- 覆盖情况呈现


def test_read_source_counts_lines(tmp_path):
    _touch(tmp_path, "auth.log", "l1\nl2\nl3\n")
    reader = FileReader(root=tmp_path)
    rows = list(reader.read_source(LogSource(name="auth", candidates=("auth.log",))))
    assert rows == [(1, "l1"), (2, "l2"), (3, "l3")]
    assert reader.coverage[0].lines == 3
    assert reader.coverage[0].status == STATUS_OK


def test_read_sources_tags_source_name(tmp_path):
    _touch(tmp_path, "auth.log", "a1\n")
    _touch(tmp_path, "nginx/access.log", "n1\n")
    reader = FileReader(root=tmp_path)
    rows = list(
        reader.read_sources(
            [
                LogSource(name="auth", candidates=("auth.log",)),
                LogSource(name="nginx_access", candidates=("nginx/access.log",)),
            ]
        )
    )
    assert rows == [("auth", 1, "a1"), ("nginx_access", 1, "n1")]


def test_coverage_block_matches_contract_format(tmp_path):
    """报告 §5.4 的呈现：读到 / 未找到（optional）必须一眼可分。"""
    _touch(tmp_path, "auth.log", "x\ny\n")
    reader = FileReader(root=tmp_path)
    list(
        reader.read_sources(
            [
                LogSource(name="auth", candidates=("auth.log",)),
                LogSource(name="nginx_access", candidates=("nginx/access.log",), optional=True),
            ]
        )
    )
    block = reader.format_coverage()
    assert "数据源覆盖：" in block
    assert "auth ✓ auth.log 2 行" in block
    assert "nginx_access ✗ 未找到（optional，跳过）" in block


def test_unreadable_is_distinct_from_missing(tmp_path):
    """权限不足 ≠ 文件不存在：报告里要区分开。"""
    reader = FileReader(root=tmp_path)
    coverage = SourceCoverage(name="audit", path="audit/audit.log", status=STATUS_UNREADABLE)
    coverage.reason = "无权限读取"
    assert coverage.triggers_missing_finding is True
    assert "无权限读取" in coverage.format_line()


def test_reader_survives_missing_source(tmp_path):
    """整轮巡检不能因为一份日志缺失而失败（契约 §5.3）。"""
    reader = FileReader(root=tmp_path)
    assert list(reader.read_source(LogSource(name="x", candidates=("nope.log",)))) == []


def test_config_item_parsing():
    source = LogSource.from_config(
        {"name": "auth", "format": "syslog", "candidates": ["/var/log/auth.log"], "optional": False}
    )
    assert source.name == "auth" and source.fmt == "syslog" and not source.optional

    with pytest.raises(ValueError, match="candidates"):
        LogSource.from_config({"name": "bad"})

    with pytest.raises(ValueError, match="name"):
        LogSource.from_config({"name": "", "candidates": ["x"]})


def test_format_coverage_empty():
    assert "未配置" in format_coverage([])
