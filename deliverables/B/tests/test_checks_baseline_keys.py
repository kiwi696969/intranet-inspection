"""基线键的写法差异：真机建的反斜杠 vs 快照回放的正斜杠（2026-11-15 实测缺陷）。

## 这个缺陷怎么暴露的

A 的装机自检 `inspect selfcheck` 第 5 项「回放一致」在合并后的树上直接红：

```
真机 13 条 / 回放 16 条不一致；只在回放：file_integrity
```

多出的 3 条不是新问题，是**同一批文件被判了两次**：

| 侧 | 键的写法 | 来源 |
|---|---|---|
| 基线（`baseline.json`） | `C:\\target\\etc\\passwd` | 真机 `build_baseline` 采集时写入 |
| 回放读到（`SnapshotReader`） | `C:/target/etc/passwd` | 清单统一正斜杠（可移植性要求）|

`diff_baseline` 拿两个字符串直接比 → 基线侧"文件消失了"（high）、当前侧"基线外新增"（medium）。
**两个都是假的**，而且方向相反、互相覆盖，报告上看起来像系统被改了一轮。

修法：比较时两侧都走 `diff_key()`（`normpath` + 正斜杠），但**不改写基线里存的原始路径** ——
报告要显示用户当初配置的那个写法。

这份文件守两件事：①归一后不再假报；②归一**不能**把真的删除/新增吞掉。
"""

from __future__ import annotations

import hashlib
import os

from intranet_inspection.checks.baseline import (
    Baseline,
    BaselineEntry,
    build_baseline,
    diff_baseline,
    diff_key,
)
from intranet_inspection.reader import FileReader
from intranet_inspection.reader.snapshot import SnapshotReader, create_snapshot

M = 1_760_000_000.0


def _snapshot(tmp_path, files: dict[str, bytes]):
    """按配置路径采一份快照（含目录条目），返回 (snapshot_reader, 目录绝对路径)。"""
    site = tmp_path / "site"
    site.mkdir()
    for relative, content in files.items():
        path = site / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        os.utime(path, (M, M))
    dest = tmp_path / "snap"
    create_snapshot(FileReader(root=site), ["etc"], dest)
    return SnapshotReader(dest), site


def test_diff_key_normalizes_both_separators_and_dot_segments():
    assert diff_key("C:\\a\\b\\c") == diff_key("C:/a/b/c")
    assert diff_key("./a/b") == diff_key("a/b")
    assert diff_key("a//b") == diff_key("a/b")


def test_backslash_baseline_keys_match_forward_slash_paths(tmp_path):
    """基线键是反斜杠、回放路径是正斜杠 → **零差异**，不是"一删一增"。

    这正是 selfcheck「回放一致」红掉的那三条。
    """
    reader, _site = _snapshot(tmp_path, {"etc/passwd": b"root:x:0:0\n"})

    # 基线用真机写法（反斜杠）；Reader 在快照里给出的键是正斜杠 —— 两边指同一份文件
    windows_key = "etc\\passwd"
    assert "\\" in windows_key and diff_key(windows_key) == "etc/passwd"
    baseline = Baseline(
        entries={
            windows_key: BaselineEntry(
                path=windows_key,
                digest=hashlib.sha256(b"root:x:0:0\n").hexdigest(),
                size=11,
                mtime=M,
            )
        }
    )

    diff = diff_baseline(baseline, reader, ["etc"], ignore_mtime=True)

    assert diff.modified == [], "同一份文件被判成内容修改"
    assert diff.added == [], "同一份文件被判成基线外新增"
    assert diff.deleted == [], "同一份文件被判成基线中已消失"


def test_real_deletion_is_still_reported(tmp_path):
    """归一不能把**真的**删除吞掉 —— 基线里有、快照里没有，仍要报 deleted。"""
    reader, _site = _snapshot(tmp_path, {"etc/passwd": b"root:x:0:0\n"})

    gone_key = "etc\\crontab"
    baseline = Baseline(
        entries={
            "etc\\passwd": BaselineEntry(
                path="etc\\passwd",
                digest=hashlib.sha256(b"root:x:0:0\n").hexdigest(),
                size=11,
                mtime=M,
            ),
            gone_key: BaselineEntry(path=gone_key, digest="0" * 64, size=9, mtime=M),
        }
    )

    diff = diff_baseline(baseline, reader, ["etc"], ignore_mtime=True)

    deleted = [path for path, _digest in diff.deleted]
    assert deleted == [gone_key], f"真删除没被报出来，实际：{diff.deleted}"


def test_build_baseline_then_diff_on_same_input_has_no_diff(tmp_path):
    """建完立刻比，必须零差异 —— 键归一是最后一道防线，不能让"刚建完就有差异"。"""
    site = tmp_path / "site"
    (site / "etc").mkdir(parents=True)
    (site / "etc" / "passwd").write_bytes(b"root:x:0:0\n")

    baseline = build_baseline(FileReader(root=site), ["etc"])
    diff = diff_baseline(baseline, FileReader(root=site), ["etc"], ignore_mtime=True)

    assert (diff.added, diff.deleted, diff.modified) == ([], [], [])
