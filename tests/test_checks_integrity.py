"""哈希基线与完整性检查项测试（FR-3.2 / FR-3.4 / FR-6.4）。"""

from __future__ import annotations

import hashlib

import pytest

from intranet_inspection.checks.baseline import (
    Baseline,
    BaselineEntry,
    build_baseline,
    collect_paths,
    diff_baseline,
    hash_file,
    is_whitelisted,
)
from intranet_inspection.checks.file_integrity import FileIntegrity, FileIntegrityParams
from intranet_inspection.context import Context
from intranet_inspection.reader import FileReader


def _write(path, text: str, encoding: str = "utf-8"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode(encoding))
    return path


# ------------------------------------------------------------------ 基线采集


def test_hash_file_matches_hashlib(tmp_path):
    path = _write(tmp_path / "a.conf", "Port 22\n")
    entry = hash_file(FileReader(), str(path))
    assert entry.digest == hashlib.sha256(b"Port 22\n").hexdigest()
    assert entry.size == 8


def test_hash_uses_raw_bytes_for_gbk(tmp_path):
    """GBK 文件必须按原始字节算，否则读成 str 再 encode 就成了 UTF-8 字节。"""
    path = tmp_path / "gbk.conf"
    payload = "端口 22\n".encode("gbk")
    path.write_bytes(payload)
    entry = hash_file(FileReader(), str(path))
    assert entry.digest == hashlib.sha256(payload).hexdigest()


def test_collect_paths_recurses_directories(tmp_path):
    _write(tmp_path / "etc" / "ssh" / "sshd_config", "Port 22\n")
    _write(tmp_path / "etc" / "passwd", "root:x:0:0\n")
    paths = collect_paths(FileReader(root=tmp_path), ["etc"])
    assert paths == ["etc/passwd", "etc/ssh/sshd_config"]


def test_build_baseline_skips_unreadable(tmp_path):
    _write(tmp_path / "ok.conf", "x\n")
    baseline = build_baseline(FileReader(root=tmp_path), ["ok.conf", "missing.conf"])
    assert list(baseline.entries) == ["ok.conf"]


def test_baseline_roundtrip_json(tmp_path):
    _write(tmp_path / "a.txt", "a\n")
    baseline = build_baseline(FileReader(root=tmp_path), ["a.txt"])
    out = tmp_path / "baseline.json"
    baseline.save(str(out))

    loaded = Baseline.load(str(out))
    assert loaded.algorithm == "sha256"
    assert loaded.entries["a.txt"].digest == baseline.entries["a.txt"].digest


# ------------------------------------------------------------------ 三态差异


def test_diff_detects_modified(tmp_path):
    target = _write(tmp_path / "cfg" / "app.conf", "v1\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["cfg"])

    target.write_bytes(b"v2\n")
    diff = diff_baseline(baseline, reader, ["cfg"])

    assert len(diff.modified) == 1
    path, old, new = diff.modified[0]
    assert path == "cfg/app.conf"
    assert old != new
    assert diff.added == [] and diff.deleted == []


def test_diff_detects_added_and_deleted(tmp_path):
    _write(tmp_path / "cfg" / "keep.conf", "k\n")
    gone = _write(tmp_path / "cfg" / "gone.conf", "g\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["cfg"])

    gone.unlink()
    _write(tmp_path / "cfg" / "new.conf", "n\n")
    diff = diff_baseline(baseline, reader, ["cfg"])

    assert [p for p, _ in diff.added] == ["cfg/new.conf"]
    assert [p for p, _ in diff.deleted] == ["cfg/gone.conf"]
    assert diff.modified == []
    assert diff.total == 2 and diff.changed


def test_diff_no_change(tmp_path):
    _write(tmp_path / "cfg" / "a.conf", "same\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["cfg"])
    diff = diff_baseline(baseline, reader, ["cfg"])
    assert diff.changed is False and diff.total == 0


def test_whitelist_suppresses_alerts(tmp_path):
    target = _write(tmp_path / "cfg" / "app.log", "v1\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["cfg"])
    target.write_bytes(b"v2\n")

    assert diff_baseline(baseline, reader, ["cfg"]).changed is True
    assert diff_baseline(baseline, reader, ["cfg"], whitelist=["cfg/*.log"]).changed is False


def test_is_whitelisted_uses_fnmatch():
    assert is_whitelisted("cfg/app.log", ["*.log"])
    assert not is_whitelisted("cfg/app.conf", ["*.log"])


# ------------------------------------------------------------ 检查项产出


def _ctx(tmp_path, baseline=None, **extras):
    reader = FileReader(root=tmp_path)
    payload = dict(extras)
    if baseline is not None:
        payload["baseline"] = baseline
    return Context(reader=reader, extras=payload)


def test_checker_emits_finding_per_modified_file(tmp_path):
    target = _write(tmp_path / "etc" / "ssh" / "sshd_config", "PermitRootLogin no\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])

    target.write_bytes(b"PermitRootLogin yes\n")
    checker = FileIntegrity(FileIntegrityParams(roots=["etc"]))
    findings = checker.run(_ctx(tmp_path, baseline))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "file_integrity"
    assert finding.subject == "etc/ssh/sshd_config"
    assert "->" in finding.evidence.hash_diff
    assert finding.evidence.reproduce.startswith("sha256sum ")


def test_finding_fingerprint_is_stable_across_runs(tmp_path):
    """同一处问题重复出现，指纹必须一致 —— C 的冷静期依赖它。"""
    target = _write(tmp_path / "etc" / "passwd", "root:x:0:0\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    target.write_bytes(b"root:x:0:0\nbackdoor:x:0:0\n")

    checker = FileIntegrity(FileIntegrityParams(roots=["etc"]))
    first = checker.run(_ctx(tmp_path, baseline))[0]
    second = checker.run(_ctx(tmp_path, baseline))[0]
    assert first.fingerprint == second.fingerprint


def test_deleted_file_finding_has_evidence(tmp_path):
    gone = _write(tmp_path / "etc" / "shadow", "x\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    gone.unlink()

    findings = FileIntegrity(FileIntegrityParams(roots=["etc"])).run(_ctx(tmp_path, baseline))
    assert len(findings) == 1
    assert "<missing>" in findings[0].evidence.hash_diff


def test_added_file_finding_level_medium(tmp_path):
    _write(tmp_path / "etc" / "a.conf", "a\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    _write(tmp_path / "etc" / "evil.conf", "e\n")

    findings = FileIntegrity(FileIntegrityParams(roots=["etc"])).run(_ctx(tmp_path, baseline))
    assert len(findings) == 1 and findings[0].level.value == "medium"


def test_report_flags_can_disable_categories(tmp_path):
    _write(tmp_path / "etc" / "a.conf", "a\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    _write(tmp_path / "etc" / "b.conf", "b\n")

    params = FileIntegrityParams(roots=["etc"], report_added=False)
    assert FileIntegrity(params).run(_ctx(tmp_path, baseline)) == []


def test_checker_without_baseline_returns_empty(tmp_path):
    _write(tmp_path / "etc" / "a.conf", "a\n")
    checker = FileIntegrity(FileIntegrityParams(roots=[]))
    assert checker.run(_ctx(tmp_path)) == []


def test_baseline_entry_roundtrip():
    entry = BaselineEntry(path="p", digest="abc", size=1, mtime=2.0)
    assert BaselineEntry(**entry.to_dict()) == entry


def test_mtime_hint_is_not_duplicated(tmp_path):
    """每条 mtime 提示只能产出一条结论。

    合并 B 的包时这段被粘了两遍，`ignore_mtime: false` 下每条提示产两份完全相同的行。
    原有用例用 `in` 断言，所以没红 —— 这里改用**计数与唯一性**，重复一次就红。
    """
    import os
    import time

    target = _write(tmp_path / "etc" / "a.conf", "a\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    later = time.time() + 120
    os.utime(target, (later, later))

    findings = FileIntegrity(FileIntegrityParams(roots=["etc"])).run(_ctx(tmp_path, baseline))
    hints = [f for f in findings if "mtime 变化" in f.title]
    assert len(hints) == 1
    assert len({f.fingerprint for f in hints}) == 1
