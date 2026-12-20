"""滚动日志检测测试（FR-2.6）。

分两块：
- 静态：同一条日志的历史归档怎么归组、怎么排新旧
- 动态：正在读的时候文件被轮转/截断，能不能发现并且不静默丢数据
"""

from __future__ import annotations

import os

import pytest

from intranet_inspection.reader import FileReader, RotationWatcher, group_rotations
from intranet_inspection.reader import file_reader as fr_module


def _touch(directory, name: str, text: str = "x\n"):
    path = directory / name
    path.write_bytes(text.encode("utf-8"))
    return path


# --------------------------------------------------------------- 静态归档归组


def test_group_sequence_rotations_oldest_first(tmp_path):
    _touch(tmp_path, "access.log")
    _touch(tmp_path, "access.log.1")
    _touch(tmp_path, "access.log.2.gz")
    _touch(tmp_path, "access.log.3")
    _touch(tmp_path, "unrelated.log.1")

    info = group_rotations(str(tmp_path / "access.log"))

    assert [os.path.basename(p) for p in info.chain] == [
        "access.log.3",
        "access.log.2.gz",
        "access.log.1",
        "access.log",
    ]
    assert info.is_rotated is True
    assert "历史归档 3 个" in info.describe()


def test_group_date_rotations_oldest_first(tmp_path):
    _touch(tmp_path, "app.log")
    _touch(tmp_path, "app.log-20261108.gz")
    _touch(tmp_path, "app.log-20261101.gz")

    chain = [os.path.basename(p) for p in group_rotations(str(tmp_path / "app.log")).chain]
    assert chain == ["app.log-20261101.gz", "app.log-20261108.gz", "app.log"]


def test_no_archives_returns_active_only(tmp_path):
    _touch(tmp_path, "solo.log")
    info = group_rotations(str(tmp_path / "solo.log"))
    assert info.is_rotated is False
    assert [os.path.basename(p) for p in info.chain] == ["solo.log"]


def test_reader_exposes_rotation_group(tmp_path):
    _touch(tmp_path, "access.log")
    _touch(tmp_path, "access.log.1")
    reader = FileReader(root=tmp_path)
    assert [os.path.basename(p) for p in reader.rotation_group("access.log").chain] == [
        "access.log.1",
        "access.log",
    ]


# --------------------------------------------------------------- 运行期检测


def test_watcher_reports_no_change(tmp_path):
    path = _touch(tmp_path, "w.log", "abc\n")
    watcher = RotationWatcher(str(path))
    assert watcher.check() is None


def test_watcher_reports_truncation(tmp_path):
    path = _touch(tmp_path, "t.log", "a" * 100)
    watcher = RotationWatcher(str(path))
    path.write_bytes(b"a")  # copytruncate：inode 不变，文件变短
    assert watcher.check() == "truncated"


def test_watcher_reports_rotation(tmp_path):
    path = _touch(tmp_path, "r.log", "old\n")
    watcher = RotationWatcher(str(path))
    fresh = tmp_path / "r.log.tmp"
    fresh.write_bytes(b"new\n")
    os.replace(fresh, path)  # 新 inode 顶上旧路径
    assert watcher.check() == "rotated"


def test_watcher_reports_missing(tmp_path):
    path = _touch(tmp_path, "m.log", "x\n")
    watcher = RotationWatcher(str(path))
    os.remove(path)
    assert watcher.check() == "missing"


# ------------------------------------------------- 读取过程中轮转的接线验证


class _StubWatcher:
    """把"轮转发生了"这件事确定性地注入，避免依赖真实的并发文件操作。"""

    events: list[str | None] = []

    def __init__(self, path):
        self.path = path

    def check(self):
        return _StubWatcher.events.pop(0) if _StubWatcher.events else None


def _install_stub(monkeypatch, events):
    _StubWatcher.events = list(events)
    monkeypatch.setattr(fr_module, "RotationWatcher", _StubWatcher)


def test_iter_lines_stops_on_rotation(tmp_path, monkeypatch):
    path = tmp_path / "live.log"
    path.write_bytes(("\n".join(f"line-{i}" for i in range(50)) + "\n").encode("utf-8"))
    _install_stub(monkeypatch, ["rotated"])

    reader = FileReader(chunk_size=32)
    got = [line for _, line in reader.iter_lines(str(path))]

    assert reader.last_stats.rotation_events == ["rotated"]
    assert len(got) < 50  # 发现轮转即停，不假装读完了


def test_iter_lines_follows_rotation(tmp_path, monkeypatch):
    path = tmp_path / "live.log"
    path.write_bytes(("a\nb\nc\n").encode("utf-8"))
    _install_stub(monkeypatch, ["rotated"])

    reader = FileReader(chunk_size=2)
    list(reader.iter_lines(str(path), follow_rotation=True))
    assert reader.last_stats.rotation_events == ["rotated"]


def test_rotation_hook_receives_event(tmp_path, monkeypatch):
    path = tmp_path / "hook.log"
    path.write_bytes(b"x\n")
    _install_stub(monkeypatch, ["truncated"])

    seen: list[tuple[str, str]] = []
    reader = FileReader(chunk_size=1)
    reader._rotation_hook = lambda p, e: seen.append((p, e))
    list(reader.iter_lines(str(path)))

    assert seen and seen[0][1] == "truncated"


@pytest.mark.parametrize("follow", [False, True])
def test_rotation_never_raises(tmp_path, monkeypatch, follow):
    """轮转只影响"读到哪"，属可预期事件，不该抛异常打断整轮巡检。"""
    path = tmp_path / "safe.log"
    path.write_bytes(b"1\n2\n3\n")
    _install_stub(monkeypatch, ["rotated"])
    list(FileReader(chunk_size=2).iter_lines(str(path), follow_rotation=follow))
