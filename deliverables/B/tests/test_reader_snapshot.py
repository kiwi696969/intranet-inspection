"""快照与回放测试（FR-8.1/8.2/8.4）。

M5 的核心承诺是「**换一个数据源重放同一次巡检**」。所以这里不只测"能读"，
更要测"读出来的和首轮完全一样"——同一份 checker 代码，回放结论必须可复现。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from intranet_inspection.checks.log_rules import SshBruteForce
from intranet_inspection.context import Context
from intranet_inspection.preprocess import Preprocessor
from intranet_inspection.reader import (
    FileReader,
    LogSource,
    SnapshotError,
    SnapshotReader,
    create_snapshot,
)

FIXTURES = Path(__file__).parent / "fixtures" / "logs"
AUTH = "tests/fixtures/logs/auth_ubuntu24.log"


@pytest.fixture
def snapshot_dir(tmp_path):
    """把三份样本打进一个快照。用相对路径，模拟"巡检时按 root 读到的逻辑路径"。"""
    paths = [
        "tests/fixtures/logs/auth_ubuntu24.log",
        "tests/fixtures/logs/auth_centos7_secure.log",
        "tests/fixtures/logs/nginx_access.log",
    ]
    reader = FileReader()
    create_snapshot(reader, paths, tmp_path / "snap", snapshot_id="20261108-160000", tool_version="0.1.0")
    return tmp_path / "snap"


# ------------------------------------------------------------------ 采集


def test_snapshot_manifest_records_entries(tmp_path):
    manifest = create_snapshot(
        FileReader(), [AUTH], tmp_path / "s", snapshot_id="sid-1", tool_version="9.9.9", config_digest="abc"
    )
    assert manifest.id == "sid-1"
    assert manifest.tool_version == "9.9.9" and manifest.config_digest == "abc"
    assert AUTH in manifest.entries
    assert (tmp_path / "s" / "manifest.json").is_file()


def test_snapshot_uses_posix_paths_for_portability(tmp_path):
    """Windows 采集、Linux 回放是常态：清单里不能存反斜杠。"""
    create_snapshot(FileReader(), [AUTH], tmp_path / "s")
    data = json.loads((tmp_path / "s" / "manifest.json").read_text(encoding="utf-8"))
    assert all("\\" not in key for key in data["entries"])


def test_snapshot_records_missing_paths(tmp_path):
    """不存在的路径记进 missing，而不是让整次快照失败。"""
    manifest = create_snapshot(FileReader(), [AUTH, "/no/such/file.log"], tmp_path / "s")
    assert AUTH in manifest.entries
    assert "/no/such/file.log" in manifest.missing


def test_snapshot_dedups_identical_content(tmp_path):
    """两份内容相同的日志共用一份存储（不重复占空间）。"""
    a = tmp_path / "a.log"
    b = tmp_path / "b.log"
    a.write_text("same\n", encoding="utf-8")
    b.write_text("same\n", encoding="utf-8")

    manifest = create_snapshot(FileReader(root=tmp_path), ["a.log", "b.log"], tmp_path / "s")
    names = {e.stored_name for e in manifest.entries.values()}
    assert len(names) == 1


# ------------------------------------------------------------- 回放一致性


def test_replay_lines_identical_to_original(snapshot_dir):
    """首轮与回放必须逐行一致 —— 这是 M5 的全部意义。"""
    original = list(FileReader().iter_lines(str(FIXTURES / "auth_ubuntu24.log")))
    replay = list(SnapshotReader(snapshot_dir).iter_lines(AUTH))
    assert replay == original


def test_replay_events_identical(snapshot_dir):
    """同一份 checker 跑首轮与回放，产出的事件字段必须一样（除 locator 前缀）。"""
    def events(reader):
        source = LogSource(name="auth", candidates=(AUTH,), fmt="syslog")
        return list(Preprocessor().iter_events(reader, source))

    live = events(FileReader())
    replay = events(SnapshotReader(snapshot_dir))

    assert len(live) == len(replay) == 27
    for a, b in zip(live, replay):
        assert a.ts == b.ts and a.host == b.host
        assert a.fields == b.fields
        assert a.raw == b.raw


def test_replay_findings_identical(snapshot_dir):
    """回放出的告警与首轮同一指纹、同一标题 —— 复盘时对不上账就等于没有复现能力。"""
    def findings(reader):
        source = LogSource(name="auth", candidates=(AUTH,), fmt="syslog")
        events = list(Preprocessor().iter_events(reader, source))
        return SshBruteForce().run(Context(reader=reader, extras={"events": events}))

    live = findings(FileReader())
    replay = findings(SnapshotReader(snapshot_dir))
    assert len(live) == len(replay) == 1
    assert live[0].fingerprint == replay[0].fingerprint
    assert live[0].title == replay[0].title


def test_replay_does_not_touch_real_files(snapshot_dir, monkeypatch):
    """回放**不得**穿透到真实文件系统：把 FileReader.read_bytes 打成炸弹，回放仍要正常。"""
    def boom(*_args, **_kwargs):
        raise AssertionError("回放不应该读真实文件")

    monkeypatch.setattr(FileReader, "read_bytes", boom)
    assert len(list(SnapshotReader(snapshot_dir).iter_lines(AUTH))) == 27


# --------------------------------------------------------------- 完整性


def test_tampered_snapshot_is_rejected(snapshot_dir):
    """存储文件被改动时必须拒绝加载 —— 工具自己的证据链被改比漏报更严重。"""
    entry = SnapshotReader(snapshot_dir).manifest.entries[AUTH]
    target = snapshot_dir / "files" / entry.stored_name
    target.write_bytes(target.read_bytes().replace(b"Failed", b"Hacked"))

    with pytest.raises(SnapshotError, match="被改动"):
        SnapshotReader(snapshot_dir)


def test_manifest_path_traversal_is_rejected(tmp_path):
    """清单改成 `../../etc/shadow` 就成了任意文件读取，必须拦住。"""
    snap = tmp_path / "s"
    (snap / "files").mkdir(parents=True)
    secret = tmp_path / "secret.txt"
    secret.write_text("top secret\n", encoding="utf-8")
    (snap / "manifest.json").write_text(
        json.dumps(
            {
                "version": 1,
                "id": "x",
                "entries": {
                    "evil": {
                        "logical_path": "evil",
                        "stored_name": "../../secret.txt",
                        "sha256": "0" * 64,
                        "size": 11,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(SnapshotError):
        SnapshotReader(snap, verify=False).read_bytes("evil")


def test_missing_manifest_raises(tmp_path):
    with pytest.raises(SnapshotError, match="清单"):
        SnapshotReader(tmp_path)


def test_broken_manifest_json_raises(tmp_path):
    (tmp_path / "manifest.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(SnapshotError, match="JSON"):
        SnapshotReader(tmp_path)


def test_unknown_path_raises(tmp_path):
    create_snapshot(FileReader(), [AUTH], tmp_path / "s")
    reader = SnapshotReader(tmp_path / "s")
    assert reader.exists("/nope") is False
    with pytest.raises(SnapshotError, match="没有该文件"):
        reader.read_bytes("/nope")


# ----------------------------------------------------- Reader 协议与数据源覆盖


def test_implements_reader_protocol(snapshot_dir):
    from intranet_inspection.context import Reader

    assert isinstance(SnapshotReader(snapshot_dir), Reader)


def test_stat_matches_original_size(snapshot_dir):
    stat = SnapshotReader(snapshot_dir).stat(AUTH)
    assert stat.size == (FIXTURES / "auth_ubuntu24.log").stat().st_size


def test_encoding_fallback_within_snapshot(tmp_path):
    """GBK 日志进快照后回放仍能正确解码（编码链在读取层，与数据源无关）。"""
    target = tmp_path / "gbk.log"
    target.write_bytes("数据库连接失败\n".encode("gbk"))
    create_snapshot(FileReader(root=tmp_path), ["gbk.log"], tmp_path / "s")

    reader = SnapshotReader(tmp_path / "s")
    assert "数据库连接失败" in reader.read_text("gbk.log")


def test_source_coverage_in_replay(snapshot_dir):
    """回放的"数据源覆盖"要能区分：快照里有 / 快照里没有且非 optional。"""
    reader = SnapshotReader(snapshot_dir)
    good = LogSource(name="auth", candidates=(AUTH,), fmt="syslog")
    bad = LogSource(name="nginx", candidates=("/var/log/nginx/access.log",), fmt="nginx")
    opt = LogSource(name="opt", candidates=("/var/log/opt.log",), fmt="syslog", optional=True)

    list(reader.read_source(good))
    list(reader.read_source(bad))
    list(reader.read_source(opt))

    statuses = {c.name: c.status for c in reader.coverage}
    assert statuses == {"auth": "ok", "nginx": "missing", "opt": "skipped"}
    assert "auth ✓" in reader.format_coverage()


def test_glob_and_read_sources(snapshot_dir):
    reader = SnapshotReader(snapshot_dir)
    assert len(reader.glob("tests/fixtures/logs/*.log")) == 3
    rows = list(reader.read_sources([LogSource(name="auth", candidates=(AUTH,), fmt="syslog")]))
    assert len(rows) == 27 and rows[0][0] == "auth"
