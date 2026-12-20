"""B 侧边界路径的护栏：错误/退化分支也是行为。

覆盖率报告显示 B 模块 ~93%；缺的那 7% 几乎全是**错误与退化路径**（解析失败、读不到、
超长行、快照缺失）。这些分支恰恰是报告里"要写清楚"的部分 —— 测它们不是刷数字，
而是把"出错时会怎么表现"钉住。

本文件覆盖：
- 预处理：空行跳过计数、解析失败记录与 20 条上限、`collect_events` 便捷封装
- 读取：超长行截断计数、编码回退计数、`describe()` 体现降级
- 快照：glob 语义（`**`/`*`/`?`/`[]`/未闭合 `[`）、单文件读不到不毁整次、目录探测异常不冒泡、
  `SnapshotReader` 的缺失/可读/重置、超长行截断、非法 `missing` 参数
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from intranet_inspection.preprocess import Preprocessor, collect_events
from intranet_inspection.reader import (
    STATUS_MISSING,
    STATUS_OK,
    FileReader,
    LogSource,
    SnapshotReader,
    create_snapshot,
)
from intranet_inspection.reader.snapshot import _glob_to_regex, _looks_like_dir

SYSLOG_LINE = (
    "Nov  8 13:21:02 lab-centos7 sshd[2048]: Failed password for invalid user admin "
    "from 192.168.96.1 port 51234 ssh2"
)


def _src(path: Path, name: str = "auth", fmt: str = "syslog") -> LogSource:
    return LogSource(name=name, candidates=(str(path),), fmt=fmt)


# ------------------------------------------------------------------ 预处理边界


def test_blank_lines_are_skipped_and_counted(tmp_path):
    path = tmp_path / "a.log"
    path.write_text(f"{SYSLOG_LINE}\n\n   \n{SYSLOG_LINE}\n", encoding="utf-8")
    pre = Preprocessor()

    events = list(pre.iter_events(FileReader(), _src(path)))

    assert len(events) == 2
    assert pre.stats.skipped_blank == 2
    assert pre.stats.lines == 4, "空行也计入 lines，但在 events 之前被丢掉"


def test_parse_failures_are_recorded_and_capped(tmp_path):
    """25 条坏行：全部计入 parse_failures，但 failures 明细只留 20 条（防止撑爆报告）。"""
    path = tmp_path / "bad.log"
    path.write_text("\n".join(f"garbage line {i}" for i in range(25)) + "\n", encoding="utf-8")
    # 关掉多行合并：默认开启时 25 行垃圾会被并成 1 条记录，测不到 20 条明细上限
    pre = Preprocessor(merge_multiline=False)

    events = list(pre.iter_events(FileReader(), _src(path)))

    assert events == []
    assert pre.stats.parse_failures == 25
    assert len(pre.stats.failures) == 20
    assert all("无法" in reason or "缺" in reason for reason in pre.stats.failures)


def test_collect_events_returns_events_and_stats(tmp_path):
    path = tmp_path / "a.log"
    path.write_text(f"{SYSLOG_LINE}\nGARBAGE\n", encoding="utf-8")

    events, stats = collect_events(FileReader(), _src(path), merge_multiline=False)

    assert len(events) == 1
    assert stats.events == 1 and stats.parse_failures == 1


# ------------------------------------------------------------------ 读取边界


def test_long_line_truncation_is_reported_in_stats(tmp_path):
    path = tmp_path / "long.log"
    path.write_text("x" * 500 + "\nok\n", encoding="utf-8")
    reader = FileReader(max_line_bytes=100)

    rows = list(reader.iter_lines(str(path)))

    assert len(rows[0][1]) == 100
    assert reader.last_stats.truncated_lines == 1
    assert reader.last_stats.degraded is True
    assert "truncated_lines=1" in reader.last_stats.describe()


def test_degraded_reader_reports_fallback_in_describe(tmp_path):
    """混进非法 UTF-8 字节的行：不崩、计数、describe 里能看出整轮"降级过"。"""
    path = tmp_path / "mixed.log"
    path.write_bytes("ok one\n".encode("utf-8") + b"\xff\xfe broken\n" + "ok two\n".encode("utf-8"))
    reader = FileReader()

    rows = list(reader.iter_lines(str(path)))

    assert len(rows) == 3
    assert reader.last_stats.decode_fallbacks == 1
    assert "decode_fallbacks=1" in reader.last_stats.describe()


# ------------------------------------------------------------------ 快照：glob 语义


def _matches(pattern: str, candidate: str) -> bool:
    return bool(_glob_to_regex(pattern).match(candidate))


def test_double_star_crosses_directories_and_single_star_does_not():
    assert _matches("etc/**/*.conf", "etc/a/b.conf")
    assert _matches("etc/**/*.conf", "etc/x.conf"), "**/ 要允许零层目录"
    assert not _matches("etc/*.conf", "etc/sub/x.conf"), "* 不许跨目录（与 fnmatch 的关键差别）"
    assert _matches("etc/*.conf", "etc/x.conf")


def test_question_mark_matches_one_char_and_class_matches_set():
    assert _matches("etc/?.conf", "etc/a.conf")
    assert not _matches("etc/?.conf", "etc/ab.conf")
    assert not _matches("etc/?.conf", "etc//.conf"), "? 不匹配 /"
    assert _matches("etc/[ab].conf", "etc/a.conf")
    assert not _matches("etc/[ab].conf", "etc/c.conf")


def test_negated_class_and_unclosed_bracket():
    assert _matches("etc/[!a].conf", "etc/b.conf")
    assert not _matches("etc/[!a].conf", "etc/a.conf")
    # 未闭合的 [ 当普通字符，不能抛 re.error
    assert _matches("etc/a[b", "etc/a[b")
    assert not _matches("etc/a[b", "etc/a[b]")


# ------------------------------------------------------------------ 快照：采集容错


class _HalfBrokenReader(FileReader):
    """一个文件读不出来，其余正常 —— 用来验"单个文件失败不毁整次快照"。"""

    def __init__(self, root: Path, broken: set[str]):
        super().__init__(root=root)
        self._broken = broken

    def read_bytes(self, path: str):
        if Path(path).name in self._broken:
            raise OSError("模拟读失败")
        return super().read_bytes(path)


def test_snapshot_capture_records_unreadable_file_as_missing(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("ok\n", encoding="utf-8")
    (src / "b.txt").write_text("boom\n", encoding="utf-8")

    manifest = create_snapshot(_HalfBrokenReader(src, {"b.txt"}), ["a.txt", "b.txt"], tmp_path / "snap")

    assert any(e.logical_path.endswith("a.txt") for e in manifest.entries.values())
    assert manifest.missing, "读不到的文件必须记进 missing，不能静默消失"
    assert any(item.endswith("b.txt") for item in manifest.missing)


def test_looks_like_dir_treats_probe_failure_as_not_a_dir():
    class _Probe:
        def is_dir(self, path):
            raise OSError("探不到")

    assert _looks_like_dir(_Probe(), "/x", ["/x"]) is False


# ------------------------------------------------------------------ 快照读取器行为


def _snap(tmp_path: Path, content: str = "hello\nworld\n") -> tuple[Path, SnapshotReader]:
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    (src / "a.log").write_text(content, encoding="utf-8")
    snap = tmp_path / "snap"
    manifest = create_snapshot(FileReader(root=src), ["a.log"], snap, snapshot_id="s1")
    logical = next(iter(manifest.entries))
    return snap, SnapshotReader(snap), logical


def test_missing_source_is_reported_as_missing_not_failure(tmp_path):
    _, reader, _ = _snap(tmp_path)

    cov = reader.track_source(LogSource(name="nope", candidates=("does-not-exist.log",)))

    assert cov.status == STATUS_MISSING
    assert cov.path is None
    assert reader.coverage == (cov,)
    reader.reset_coverage()
    assert reader.coverage == ()


def test_read_source_yields_lines_and_counts(tmp_path):
    _, reader, logical = _snap(tmp_path)

    rows = list(reader.read_source(LogSource(name="a", candidates=(logical,))))

    assert [r[1] for r in rows] == ["hello", "world"]
    assert reader.coverage[0].status == STATUS_OK
    assert reader.coverage[0].lines == 2


def test_expand_sources_rejects_unknown_missing_mode(tmp_path):
    _, reader, _ = _snap(tmp_path)

    with pytest.raises(ValueError):
        reader.expand_sources(["a.log"], missing="explode")


def test_snapshot_reader_truncates_overlong_line(tmp_path):
    snap, _, logical = _snap(tmp_path, content="y" * 400 + "\n")
    reader = SnapshotReader(snap, max_line_bytes=100)

    rows = list(reader.iter_lines(logical))

    assert len(rows) == 1
    assert len(rows[0][1]) < 160
    assert rows[0][1].startswith("y" * 50)
