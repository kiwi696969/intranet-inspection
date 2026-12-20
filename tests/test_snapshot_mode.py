"""快照回放必须能还原权限位。

## 为什么要专门测这个

``SnapshotReader.stat()`` 早期硬编码返回 ``mode=0o644``。后果不是"报错了"，
而是 **``suid_scan`` / ``perm_scan`` 在回放场景下一律判成"全部合规"** ——
假阴性，而且从输出上看像是巡检通过。这类缺陷在测试里最难发现，因为没有异常。

现在清单里存 ``mode``（快照格式 v2），并且 ``mode == 0`` 一律当"未知"处理，
由 checker 出一条 INFO 说明"本轮判不了"，而不是给一个假的通过结论。
"""

from __future__ import annotations

import hashlib
import json
import os

from intranet_inspection.context import Context
from intranet_inspection.checks.fs_meta import PermScan, PermScanParams, SuidScan, SuidScanParams
from intranet_inspection.reader.file_reader import FileReader
from intranet_inspection.reader.snapshot import SnapshotReader, create_snapshot

SUID = 0o4755


def _write_manifest(root, entries, *, version=2):
    """手工造一个最小快照目录，``entries`` 是 ``[(逻辑路径, 内容, 额外字段)]``。"""
    files_dir = root / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "version": version,
        "id": "20261109-120000",
        "created_at": "2026-11-09T12:00:00+00:00",
        "tool_version": "test",
        "config_digest": "",
        "missing": [],
        "entries": {},
    }
    for logical, content, extra in entries:
        data = content.encode("utf-8")
        digest = hashlib.sha256(data).hexdigest()
        stored = f"{digest[:32]}.txt"
        (files_dir / stored).write_bytes(data)
        entry = {
            "logical_path": logical,
            "stored_name": stored,
            "sha256": digest,
            "size": len(data),
            "mtime": 1.0,
            "inode": 1,
        }
        entry.update(extra)
        manifest["entries"][logical] = entry
    (root / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")
    return SnapshotReader(root)


# ---------------------------------------------------------- 采集侧：真的记下来


def test_create_snapshot_records_real_mode(tmp_path):
    target = tmp_path / "src" / "tool"
    target.parent.mkdir(parents=True)
    target.write_text("binary\n", encoding="utf-8")
    reader = FileReader(root=tmp_path / "src")

    manifest = create_snapshot(reader, ["tool"], tmp_path / "snap", snapshot_id="s1")
    entry = manifest.entries["tool"]

    if os.name == "nt":
        # Windows 的 st_mode 是合成值（可写就是 0o666），没有被当作真实权限位 ——
        # Reader 返回 0（未知），快照照实记录 0。这条断言防止有人"好心"把它填成 0o666。
        assert entry.mode == 0
    else:
        assert entry.mode == os.stat(target).st_mode
        assert entry.mode != 0


def test_manifest_version_is_three(tmp_path):
    """v3 = v2 的 ``mode`` + **目录条目**。

    目录条目是为了一件事：让"``/etc`` 被改成 777"这类问题在回放里也能被判定。
    v2 之前清单只存文件，目录权限位从来没被采集过。
    """
    target = tmp_path / "src" / "a.txt"
    target.parent.mkdir(parents=True)
    target.write_text("x\n", encoding="utf-8")
    manifest = create_snapshot(FileReader(root=tmp_path / "src"), ["a.txt"], tmp_path / "snap")
    assert manifest.version == 3

    raw = json.loads((tmp_path / "snap" / "manifest.json").read_text(encoding="utf-8"))
    assert raw["version"] == 3
    assert "mode" in raw["entries"]["a.txt"]
    assert raw["entries"]["a.txt"]["kind"] == "file"


def test_snapshot_roundtrip_preserves_mode(tmp_path):
    target = tmp_path / "src" / "tool"
    target.parent.mkdir(parents=True)
    target.write_text("binary\n", encoding="utf-8")
    create_snapshot(FileReader(root=tmp_path / "src"), ["tool"], tmp_path / "snap")

    replay = SnapshotReader(tmp_path / "snap")
    expected = 0 if os.name == "nt" else os.stat(target).st_mode
    assert replay.stat("tool").mode == expected


def test_windows_mode_is_reported_as_unknown_not_0644(tmp_path):
    """**回归**：Windows 的 st_mode 是合成值，不能当真权限位用。

    Windows 上每个可写文件都报 ``0o666``、每个目录报 ``0o777``。
    早期 ``FileReader.stat()`` 原样透传，于是 ``perm_scan`` 把**每一个文件**
    都判成"对所有用户可写"—— C 的样例报告里就因此多了三条假告警
    （`/etc/passwd` 0o666、`/etc/shadow` 0o666、`/etc` 0o777），
    而那三条在 Windows 上对任何可写文件都成立，毫无区分度。

    现在非 POSIX 平台一律返回 0（未知），由 checker 走"判不了"的 INFO 通道。
    """
    target = tmp_path / "etc" / "passwd"
    target.parent.mkdir(parents=True)
    target.write_text("root:x:0:0::/root:/bin/bash\n", encoding="utf-8")

    stat = FileReader(root=tmp_path).stat("etc/passwd")
    if os.name == "nt":
        assert stat.mode == 0
    else:
        assert stat.mode & 0o777 == os.stat(target).st_mode & 0o777


def test_perm_scan_on_non_posix_platform_yields_info_not_high(tmp_path):
    """同一个文件，Windows 上必须出 INFO（判不了），不能出 HIGH（假告警）。"""
    target = tmp_path / "etc" / "passwd"
    target.parent.mkdir(parents=True)
    target.write_text("root:x:0:0::/root:/bin/bash\n", encoding="utf-8")
    # 显式 chmod：umask 002 时新文件是 0664（同组可写，PermScan 会按 MEDIUM 报）
    # —— 测试要钉的是"0644 合规"，不能把宿主 umask 混进期望值（Kali 默认 umask 002 实测踩到）。
    target.chmod(0o644)

    reader = FileReader(root=tmp_path)
    findings = PermScan(PermScanParams(paths=["etc/passwd"])).run(Context(reader=reader, dry_run=True))

    if os.name == "nt":
        assert [f.level.value for f in findings] == ["info"]
        assert any("权限位" in f.title for f in findings)
    else:
        assert findings == []  # 0644 合规


# ---------------------------------------------------------- 回放侧：权限判定


def test_suid_detected_from_replay(tmp_path):
    """SUID 文件要在回放里被认出来，同时**目录本身**会进「无法判定」。

    为什么会有第二条（INFO）：快照清单只存文件，**目录的权限位从来没被采集过**。
    回放时 ``iter_entries`` 仍会把根目录当成审计对象（``/usr/bin`` 的 mode 本身有意义），
    于是它必然落入"无法判定"。这不是噪声，是这套格式的真实局限，写在这里比藏起来好：
    真机上能判、回放里判不了 —— 想消除就得把目录条目录进清单（v3 清单的事）。
    """
    reader = _write_manifest(tmp_path / "snap", [("/usr/bin/.evil", "bin", {"mode": SUID})])
    findings = SuidScan(SuidScanParams(roots=["/usr/bin"])).run(Context(reader=reader, dry_run=True))

    suid = next(f for f in findings if f.level.value == "high")
    assert suid.subject == "/usr/bin/.evil"
    assert suid.evidence.locations == ["/usr/bin/.evil"]

    unknown = [f for f in findings if f.level.value == "info"]
    assert len(unknown) == 1 and "无法判定权限位" in unknown[0].title


def test_perm_violation_detected_from_replay(tmp_path):
    reader = _write_manifest(tmp_path / "snap", [("/etc/passwd", "x", {"mode": 0o666})])
    findings = PermScan(PermScanParams(paths=["/etc/passwd"])).run(Context(reader=reader, dry_run=True))

    assert [f.subject for f in findings] == ["/etc/passwd"]
    assert findings[0].level.value == "high"


def test_clean_permissions_stay_clean_in_replay(tmp_path):
    reader = _write_manifest(tmp_path / "snap", [("/etc/shadow", "x", {"mode": 0o640})])
    assert PermScan(PermScanParams(paths=["/etc/shadow"])).run(Context(reader=reader, dry_run=True)) == []


# ------------------------------------------------- 老清单：未知要明说，不能装没事


def test_old_manifest_without_mode_is_unknown_not_0644(tmp_path):
    reader = _write_manifest(tmp_path / "snap", [("/usr/bin/sudo", "bin", {})], version=1)
    st = reader.stat("/usr/bin/sudo")
    assert st.mode == 0, "缺 mode 的旧清单必须报『未知』，不能给一个假的 0644"


def test_old_manifest_yields_info_from_suid_scan(tmp_path):
    reader = _write_manifest(tmp_path / "snap", [("/usr/bin/sudo", "bin", {})], version=1)
    findings = SuidScan(SuidScanParams(roots=["/usr/bin"])).run(Context(reader=reader, dry_run=True))

    assert len(findings) == 1
    assert findings[0].level.value == "info"
    assert "无法判定权限位" in findings[0].title


def test_old_manifest_yields_info_from_perm_scan(tmp_path):
    reader = _write_manifest(tmp_path / "snap", [("/etc/passwd", "x", {})], version=1)
    findings = PermScan(PermScanParams(paths=["/etc/passwd"])).run(Context(reader=reader, dry_run=True))

    assert [f.level.value for f in findings] == ["info"]


def test_unknown_does_not_hide_real_findings(tmp_path):
    """部分未知时，能判定的那部分照样要报，别被 INFO 盖过去。"""
    reader = _write_manifest(
        tmp_path / "snap",
        [("/usr/bin/.evil", "bin", {"mode": SUID}), ("/usr/bin/other", "bin", {})],
    )
    findings = SuidScan(SuidScanParams(roots=["/usr/bin"])).run(Context(reader=reader, dry_run=True))

    levels = sorted(f.level.value for f in findings)
    assert levels == ["high", "info"]
    assert {f.subject for f in findings if f.level.value == "high"} == {"/usr/bin/.evil"}
