"""多行合并与流水线测试（FR-2.3 / 契约 §三 Reader → Event）。"""

from __future__ import annotations

from pathlib import Path

import pytest

from intranet_inspection.preprocess import Preprocessor, merge_lines
from intranet_inspection.preprocess.multiline import MultiLineMerger
from intranet_inspection.reader import FileReader, LogSource

FIXTURES = Path(__file__).parent / "fixtures" / "logs"


def _lines(name: str):
    return list(FileReader().iter_lines(str(FIXTURES / name)))


# --------------------------------------------------------------- 多行合并


def test_java_stack_merged_into_one_record():
    records = merge_lines(_lines("app_multiline.log"))
    first = records[0]
    assert first.start_lineno == 1
    assert first.end_lineno == 8
    assert first.merged
    assert "Caused by:" in first.text
    assert "... 27 more" in first.text


def test_line_count_matches_fixture_readme():
    """README 说 12 行 → 5 条。逐行规则（不合窗口）给出的正是 5 条。"""
    records = merge_lines(_lines("app_multiline.log"))
    assert [r.start_lineno for r in records] == [1, 9, 10, 11, 12]


def test_window_merge_same_thread():
    """同线程 + 2 秒内：上传 WARN 与拦截 ERROR 合成一条（README 的另一种读法）。"""
    records = merge_lines(_lines("app_multiline.log"), window_seconds=2.0)
    assert [r.start_lineno for r in records] == [1, 9, 10, 12]
    assert "path traversal attempt blocked" in records[2].text


def test_window_merge_requires_same_thread():
    """不同线程即使时间相邻也不合并，否则会把两个请求揉成一个。"""
    lines = [
        (1, "2026-11-08T13:00:00.000+08:00 INFO [t-1] a.B - one"),
        (2, "2026-11-08T13:00:00.500+08:00 INFO [t-2] a.B - two"),
    ]
    assert len(merge_lines(lines, window_seconds=5.0)) == 2


def test_file_starting_mid_stack_is_not_dropped():
    """日志被轮转后从堆栈中间开始：第一行没有时间戳，也要成一条记录。"""
    merger = MultiLineMerger()
    assert merger.feed(1, "\tat com.example.Foo.bar(Foo.java:10)") == []
    finished = merger.flush()
    assert len(finished) == 1 and finished[0].start_lineno == 1


def test_max_lines_guard():
    merger = MultiLineMerger(max_lines=3)
    merger.feed(1, "2026-11-08T13:00:00Z INFO x - start")
    for i in range(2, 20):
        merger.feed(i, f"\tat frame{i}")
    record = merger.flush()[0]
    assert "超出 max_lines" in record.text


# --------------------------------------------------------------- 流水线


def _source(name: str, fmt: str) -> LogSource:
    return LogSource(name=name.replace(".", "_"), candidates=(str(FIXTURES / name),), fmt=fmt)


def test_pipeline_auth_ubuntu_event_count():
    pre = Preprocessor()
    events = list(pre.iter_events(FileReader(), _source("auth_ubuntu24.log", "syslog")))
    assert len(events) == 27
    assert pre.stats.events == 27 and pre.stats.parse_failures == 0


def test_pipeline_centros_failure_events():
    events = list(Preprocessor().iter_events(FileReader(), _source("auth_centos7_secure.log", "syslog")))
    failures = [e for e in events if e.fields["action"] == "auth_failure"]
    assert len(failures) == 11
    assert all(e.fields["src_ip"] == "192.168.96.1" for e in failures)


def test_pipeline_nginx_events_not_merged():
    """Web 日志一行一请求，绝不能按多行合并（否则整份文件并成一条）。"""
    events = list(Preprocessor().iter_events(FileReader(), _source("nginx_access.log", "nginx")))
    assert len(events) == 14
    assert {e.fields["status"] for e in events} >= {200, 401, 404}


def test_pipeline_locator_points_to_start_line():
    events = list(Preprocessor().iter_events(FileReader(), _source("app_multiline.log", "app")))
    first = events[0]
    assert first.locator.endswith("app_multiline.log:1")
    assert "\n" in first.fields["message"]  # 合并后的正文含堆栈
    assert first.raw.startswith("2026-11-08T13:22:01")  # raw 仍只是首行


def test_pipeline_events_are_utc_and_ordered():
    events = list(Preprocessor().iter_events(FileReader(), _source("auth_ubuntu24.log", "syslog")))
    assert all(e.ts.utcoffset().total_seconds() == 0 for e in events)
    assert events == sorted(events, key=lambda e: e.ts)


def test_pipeline_ts_inherited_for_continuation():
    events = list(Preprocessor().iter_events(FileReader(), _source("app_multiline.log", "app")))
    assert events[0].fields["action"] == "auth_failure"


def test_pipeline_missing_source_yields_nothing():
    source = LogSource(name="nope", candidates=("/no/such/file.log",), fmt="syslog")
    reader = FileReader()
    assert list(Preprocessor().iter_events(reader, source)) == []
    assert reader.coverage[0].status == "missing"


def test_pipeline_unknown_format_raises():
    source = _source("auth_ubuntu24.log", "tomcat-xyz")
    with pytest.raises(KeyError):
        list(Preprocessor().iter_events(FileReader(), source))


def test_pipeline_stats_describe():
    pre = Preprocessor()
    list(pre.iter_events(FileReader(), _source("nginx_access.log", "nginx")))
    assert "lines=14" in pre.stats.describe()
    assert "events=14" in pre.stats.describe()


# ------------------------------------------- log_sources[].host（A 于 11-08 提）


def test_config_host_used_when_line_has_none():
    """Web 访问日志行内没有主机名；不配 host 就全落到 localhost，多机结果分不清。"""
    source = LogSource(
        name="nginx_access",
        candidates=(str(FIXTURES / "nginx_access.log"),),
        fmt="nginx",
        host="web-01",
    )
    events = list(Preprocessor().iter_events(FileReader(), source))
    assert {e.host for e in events} == {"web-01"}


def test_line_host_wins_over_config_host():
    """syslog 行内有真实主机名时，行内优先（配置只是补空）。"""
    source = LogSource(
        name="auth",
        candidates=(str(FIXTURES / "auth_ubuntu24.log"),),
        fmt="syslog",
        host="mis-configured",
    )
    events = list(Preprocessor().iter_events(FileReader(), source))
    assert {e.host for e in events} == {"lab-ubuntu"}


def test_default_host_still_localhost():
    source = LogSource(
        name="nginx_access",
        candidates=(str(FIXTURES / "nginx_access.log"),),
        fmt="nginx",
    )
    events = list(Preprocessor().iter_events(FileReader(), source))
    assert {e.host for e in events} == {"localhost"}


def test_two_hosts_same_source_name_are_distinguishable(tmp_path):
    """多主机归集：同名逻辑源，不同 host 目录 → 事件能区分来源。"""
    for host in ("web-01", "web-02"):
        target = tmp_path / host / "access.log"
        target.parent.mkdir(parents=True)
        target.write_text(
            '192.168.96.5 - - [08/Nov/2026:13:00:00 +0800] "GET / HTTP/1.1" 200 1 "-" "x"\n',
            encoding="utf-8",
        )

    hosts = set()
    for host in ("web-01", "web-02"):
        source = LogSource(name="nginx_access", candidates=(f"{host}/access.log",), fmt="nginx", host=host)
        events = list(Preprocessor().iter_events(FileReader(root=tmp_path), source))
        hosts.update(e.host for e in events)
    assert hosts == {"web-01", "web-02"}


# ------------------------------------- 契约最小 Reader（没有 track_source）的降级
#
# 契约 §三 的 Reader 协议只有 exists / stat / read_text / iter_lines / glob。
# `track_source` 是 B 的扩展，v1.3 提案未进契约（A 2026-11-12 定：不进契约，
# 按 AttributeError 降级）。所以 `iter_events` 不能硬依赖它 ——
# 否则任何第三方 Reader 或最小测试替身都会在解析前就崩，而这属于**契约外的隐式依赖**。


class _MinimalReader:
    """只实现契约要求的那几个方法，**故意不提供** track_source / coverage。"""

    def __init__(self, files: dict[str, str]):
        self.files = dict(files)

    def exists(self, path: str) -> bool:
        return path in self.files

    def stat(self, path: str):
        from intranet_inspection.context import FileStat

        if path not in self.files:
            raise FileNotFoundError(path)
        return FileStat(path=path, size=len(self.files[path]), mtime=0.0, inode=1)

    def read_text(self, path: str, encoding: str | None = None) -> str:
        return self.files[path]

    def read_bytes(self, path: str) -> bytes:
        return self.files[path].encode("utf-8")

    def iter_lines(self, path: str):
        for i, line in enumerate(self.files[path].splitlines(), start=1):
            yield i, line

    def glob(self, pattern: str) -> list[str]:
        return []


def test_iter_events_degrades_without_track_source():
    """Reader 没有 track_source 时仍然能解析出事件（不抛 AttributeError）。"""
    path = str(FIXTURES / "auth_ubuntu24.log")
    text = Path(path).read_text(encoding="utf-8")
    reader = _MinimalReader({path: text})
    assert not hasattr(reader, "track_source")

    pre = Preprocessor()
    events = list(pre.iter_events(reader, LogSource(name="auth", candidates=(path,), fmt="syslog")))

    assert len(events) == 27
    assert events[0].source == "auth"
    # 降级路径自己记了一份覆盖，行数仍然可统计
    assert pre.coverage is not None
    assert pre.coverage.status == "ok"
    assert pre.coverage.lines == 27


def test_iter_events_degrades_and_reports_missing_source():
    """候选路径都不存在时，降级路径也要安静返回空，而不是崩。"""
    reader = _MinimalReader({})
    pre = Preprocessor()
    missing = LogSource(name="syslog", candidates=("/nope/a.log",), optional=False)
    assert list(pre.iter_events(reader, missing)) == []
    assert pre.coverage is None
