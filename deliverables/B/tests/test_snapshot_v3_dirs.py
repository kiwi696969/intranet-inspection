"""快照清单 v3：目录条目（M8 收尾 · 关闭"目录权限位无法回放"这个局限）。

## 为什么要专门立一份

v2 之前清单只存**文件**，于是有一类问题天然无法回放复核：

> `/etc` 被改成 `777`（或 `/usr/bin` 被改成组可写）—— 真机巡检报得出，回放报不出。
> 因为目录的权限位从来没被采集过，回放只能把该目录列进"无法判定"。

v3 把**被请求的目录**也记进清单（不存字节，只存 `mode` / `mtime` / `inode`）。
这份文件守的就是"v3 真的关掉了这个口子"，以及"老 v2 快照没变坏"。

依赖平台的部分显式说明：Windows 上 `FileReader` 报的目录 `mode` 恒为 0（合成值），
所以"采集侧真的记到了非零 mode"只能在 Linux 上验证；这里用**手工构造清单**验证
`Reader + checker` 这条链（这才是回放要看的部分），与平台无关。
"""

from __future__ import annotations

import hashlib
import json

from intranet_inspection.checks.fs_meta import PermScan, PermScanParams
from intranet_inspection.context import Context
from intranet_inspection.reader.file_reader import FileReader
from intranet_inspection.reader.snapshot import SnapshotReader, create_snapshot


def _manifest(root, entries, *, version=3):
    """手工造一份快照：``entries`` 是 ``[(逻辑路径, 内容, 额外字段)]``。

    ``内容为 None`` → 目录条目（不写文件、不算哈希）。
    """
    files_dir = root / "files"
    files_dir.mkdir(parents=True, exist_ok=True)
    data_manifest = {
        "version": version,
        "id": "20261114-200000",
        "created_at": "2026-11-14T12:00:00+00:00",
        "tool_version": "test",
        "config_digest": "",
        "missing": [],
        "entries": {},
    }
    for logical, content, extra in entries:
        if content is None:
            entry = {
                "logical_path": logical,
                "stored_name": "",
                "sha256": "",
                "size": 0,
                "mtime": 1.0,
                "inode": 2,
                "kind": "dir",
            }
        else:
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
                "kind": "file",
            }
        entry.update(extra)
        data_manifest["entries"][logical] = entry
    (root / "manifest.json").write_text(json.dumps(data_manifest, ensure_ascii=False), encoding="utf-8")
    return SnapshotReader(root)


# ------------------------------------------------- 核心：目录权限位能被判定


def test_v3_dir_entry_makes_world_writable_dir_detectable(tmp_path):
    """`/etc` 在快照里是 0o777 → 回放也能报"敏感路径权限过宽"。

    这正是 v2 时代报不出来的那条：目录没有条目 → `stat` 抛错 → checker 跳过。
    """
    reader = _manifest(
        tmp_path / "snap",
        [
            ("/etc", None, {"mode": 0o777}),
            ("/etc/passwd", "root:x:0:0\n", {"mode": 0o644}),
        ],
    )
    findings = PermScan(PermScanParams(paths=["/etc"])).run(Context(reader=reader, dry_run=True))

    subjects = [item.subject for item in findings]
    assert "/etc" in subjects, f"目录权限位没被判定，实际结论：{subjects}"
    assert any(item.level.value == "high" for item in findings)


def test_v3_clean_dir_is_not_reported(tmp_path):
    """目录权限正常就不该报 —— 别为了"能报"变成"都报"。"""
    reader = _manifest(
        tmp_path / "snap",
        [("/etc", None, {"mode": 0o755}), ("/etc/passwd", "root:x:0:0\n", {"mode": 0o644})],
    )
    findings = PermScan(PermScanParams(paths=["/etc"])).run(Context(reader=reader, dry_run=True))
    assert findings == []


def test_v2_manifest_still_degrades_to_unknown(tmp_path):
    """老 v2 快照没有目录条目 → 目录仍"判不了"，出一条 INFO 而不是假通过。

    向后兼容的口径：**老清单不会变坏，只是回答不了新问题**。
    """
    reader = _manifest(
        tmp_path / "snap",
        [("/etc/passwd", "root:x:0:0\n", {"mode": 0o644})],
        version=2,
    )
    findings = PermScan(PermScanParams(paths=["/etc"])).run(Context(reader=reader, dry_run=True))

    assert [item.level.value for item in findings] == ["info"]
    assert "无法判定权限位" in findings[0].title


# ------------------------------------------------- 目录条目不被当成文件


def test_glob_and_expand_return_files_only(tmp_path):
    """目录条目绝不能被当成文件返回 —— 否则 `cron_scan` 会把目录读进去直接抛错。"""
    reader = _manifest(
        tmp_path / "snap",
        [
            ("/etc", None, {"mode": 0o755}),
            ("/etc/passwd", "root:x:0:0\n", {"mode": 0o644}),
            ("/etc/cron.d", None, {"mode": 0o755}),
            ("/etc/cron.d/backdoor", "* * * * * root id\n", {"mode": 0o600}),
        ],
    )

    assert reader.glob("/etc/*") == ["/etc/passwd"]
    assert reader.expand_sources(["/etc"], missing="skip") == [
        "/etc/cron.d/backdoor",
        "/etc/passwd",
    ]


def test_verify_skips_dir_entries(tmp_path):
    """目录没有字节可校验；`verify()` 不能因为"找不到存储文件"就报快照损坏。"""
    reader = _manifest(tmp_path / "snap", [("/etc", None, {"mode": 0o755})])
    reader.verify()  # 不抛即通过


def test_create_snapshot_records_requested_directories(tmp_path):
    """真实采集侧：请求了目录，就应当留下目录条目（与平台无关的那部分）。"""
    site = tmp_path / "site"
    (site / "etc" / "cron.d").mkdir(parents=True)
    (site / "etc" / "passwd").write_bytes(b"root:x:0:0\n")

    manifest = create_snapshot(FileReader(root=site), ["etc"], tmp_path / "snap")

    assert manifest.version == 3
    assert "etc" in manifest.entries and manifest.entries["etc"].is_dir
    assert not manifest.entries["etc/passwd"].is_dir


# ---------------------------------------- 路径写法差异：别把文件当目录（C 实测踩到）


def test_norm_strips_dot_prefix():
    """`./a/b` 与 `a/b` 是同一处 —— 不归一，清单里会出现两条不同的键。"""
    from intranet_inspection.reader.snapshot import _norm

    assert _norm("./a/b") == "a/b"
    assert _norm("a//b") == "a/b"
    assert _norm("a/./b") == "a/b"


def test_file_request_written_with_dot_prefix_is_not_a_dir_entry(tmp_path):
    """`./etc/passwd` 请求的是**文件**，不能被误记成目录条目。

    2026-11-14 实测：判定目录靠"展开结果里有没有这个字符串"，而 `./x` 与 `x`
    是两个字符串 → demo 的 `--snapshot` 把 5 个文件全记成了目录条目。
    """
    site = tmp_path / "site"
    (site / "etc").mkdir(parents=True)
    (site / "etc" / "passwd").write_bytes(b"root:x:0:0\n")

    manifest = create_snapshot(FileReader(root=site), ["./etc/passwd"], tmp_path / "snap")

    assert "etc/passwd" in manifest.entries
    assert manifest.entries["etc/passwd"].is_dir is False
    assert [k for k, e in manifest.entries.items() if e.is_dir] == []


def test_directory_request_written_with_dot_prefix_is_recorded(tmp_path):
    """`./etc` 请求的是目录 → 必须有目录条目，且键与文件的写法一致。"""
    site = tmp_path / "site"
    (site / "etc").mkdir(parents=True)
    (site / "etc" / "passwd").write_bytes(b"root:x:0:0\n")

    manifest = create_snapshot(FileReader(root=site), ["./etc"], tmp_path / "snap")

    assert manifest.entries["etc"].is_dir is True
    assert manifest.entries["etc/passwd"].is_dir is False
