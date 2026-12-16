"""基线导出 / 导入（FR-3.4）：可移植、**自带校验**、导入前先验。

## 这份文件为什么值得单独写

`Baseline.save()` 写出来的就是 JSON，手工拷一份也能用 —— 但**离线比对的前提是基线本身可信**：

| 坏法 | 手工拷 JSON 的后果 | 本模块的处理 |
|---|---|---|
| 拷到一半断了 | 比对时提示"文件都不一致" → 被当真告警 | 结构/FAQ 校验不通过，**拒绝导入** |
| 编辑器另存成 UTF-16/GBK | `json.loads` 抛栈，或读出乱码路径 | 明确报"不是 UTF-8 文本，请重新导出" |
| 有人在包里改了一条 digest | 比对结果偏向"少报一条"，**没人发现** | 校验值不匹配 → 拒绝导入 |
| 目标已有基线，路径写错 | 悄悄覆盖，历史告警一次清零 | 默认拒绝，`--force` 才写 |

所以这里守四类：往返一致、篡改可检、坏包有话说、覆盖要显式。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from intranet_inspection.checks.baseline import Baseline, BaselineEntry
from intranet_inspection.checks.baseline_bundle import (
    BUNDLE_FORMAT,
    BaselineBundleError,
    entries_digest,
    from_bundle,
    read_bundle,
    to_bundle,
    write_bundle,
)
from intranet_inspection.cli import app


def _baseline(tmp_path: Path, n: int = 3) -> Baseline:
    entries = {}
    for index in range(n):
        path = f"/etc/file{index}.conf"
        entries[path] = BaselineEntry(
            path=path, digest=f"{index:064d}", size=10 + index, mtime=1_760_000_000 + index
        )
    return Baseline(entries=entries)


def _write_baseline(tmp_path: Path, n: int = 3) -> Path:
    target = tmp_path / "var" / "baseline" / "baseline.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    _baseline(tmp_path, n).save(str(target))
    return target


# ------------------------------------------------------------------ 往返与校验


def test_round_trip_keeps_entries_and_algorithm(tmp_path):
    original = _baseline(tmp_path)
    path = write_bundle(original, tmp_path / "bundle.json")

    restored = read_bundle(path)

    assert set(restored.entries) == set(original.entries)
    assert restored.algorithm == original.algorithm
    for key, entry in original.entries.items():
        assert restored.entries[key].digest == entry.digest
        assert restored.entries[key].size == entry.size


def test_digest_is_stable_and_order_independent(tmp_path):
    """同一批条目、不同插入顺序，校验值必须相同 —— 否则每次导出都"校验值变了"。"""
    forward = _baseline(tmp_path)
    backward = Baseline(entries=dict(reversed(list(forward.entries.items()))), algorithm="sha256")

    assert entries_digest(forward) == entries_digest(backward)
    assert to_bundle(forward)["digest"] == to_bundle(backward)["digest"]


def test_tampered_entry_is_rejected(tmp_path):
    """有人改了包里一条 digest —— 这正是"手工拷 JSON"发现不了的那种坏法。"""
    payload = to_bundle(_baseline(tmp_path))
    first = next(iter(payload["entries"]))
    payload["entries"][first]["digest"] = "f" * 64

    with pytest.raises(BaselineBundleError) as excinfo:
        from_bundle(payload)

    assert "校验值不匹配" in str(excinfo.value)
    assert "--force" in str(excinfo.value), "错误消息要明确禁止用 force 绕过"


def test_wrong_format_is_rejected_with_guidance(tmp_path):
    payload = to_bundle(_baseline(tmp_path))
    payload["format"] = "someone-elses-export"

    with pytest.raises(BaselineBundleError) as excinfo:
        from_bundle(payload)

    assert "不是基线导出包" in str(excinfo.value)
    assert "inspect baseline show" in str(excinfo.value)


def test_newer_bundle_version_is_rejected(tmp_path):
    payload = to_bundle(_baseline(tmp_path))
    payload["version"] = 99

    with pytest.raises(BaselineBundleError) as excinfo:
        from_bundle(payload)

    assert "包版本" in str(excinfo.value)


def test_non_utf8_file_gives_actionable_error(tmp_path):
    """编辑器另存成 GBK/UTF-16 是最常见的"看起来能开"的坏包。"""
    broken = tmp_path / "bundle.json"
    broken.write_bytes("这是一份被另存过的包".encode("gbk"))

    with pytest.raises(BaselineBundleError) as excinfo:
        read_bundle(broken)

    assert "UTF-8" in str(excinfo.value)


def test_truncated_json_gives_actionable_error(tmp_path):
    path = write_bundle(_baseline(tmp_path), tmp_path / "bundle.json")
    text = path.read_text(encoding="utf-8")
    path.write_text(text[: len(text) // 2], encoding="utf-8")

    with pytest.raises(BaselineBundleError) as excinfo:
        read_bundle(path)
    assert "截断" in str(excinfo.value)


def test_write_is_atomic_and_leaves_no_temp_file(tmp_path):
    write_bundle(_baseline(tmp_path), tmp_path / "bundle.json")

    leftovers = [item.name for item in tmp_path.iterdir() if item.name.endswith(".tmp")]
    assert leftovers == [], "临时文件残留：半截文件比没有文件更危险"


# ------------------------------------------------------------------ CLI


def test_cli_export_then_import_round_trip(tmp_path):
    source = _write_baseline(tmp_path)
    runner = CliRunner()
    bundle = tmp_path / "export" / "baseline-bundle.json"

    exported = runner.invoke(
        app, ["baseline", "export", "-b", str(source), "-o", str(bundle)]
    )
    assert exported.exit_code == 0, exported.output
    assert "已导出 3 条" in exported.output
    assert "校验值" in exported.output

    target = tmp_path / "other" / "baseline.json"
    imported = runner.invoke(
        app, ["baseline", "import", str(bundle), "-b", str(target)]
    )
    assert imported.exit_code == 0, imported.output
    assert "已导入 3 条" in imported.output
    assert set(Baseline.load(str(target)).entries) == set(_baseline(tmp_path).entries)


def test_cli_import_refuses_to_overwrite_without_force(tmp_path):
    source = _write_baseline(tmp_path)
    bundle = tmp_path / "bundle.json"
    CliRunner().invoke(app, ["baseline", "export", "-b", str(source), "-o", str(bundle)])

    result = CliRunner().invoke(app, ["baseline", "import", str(bundle), "-b", str(source)])

    assert result.exit_code == 2
    assert "已存在" in result.output
    assert "--force" in result.output


def test_cli_import_with_force_overwrites(tmp_path):
    source = _write_baseline(tmp_path)
    bundle = tmp_path / "bundle.json"
    runner = CliRunner()
    runner.invoke(app, ["baseline", "export", "-b", str(source), "-o", str(bundle)])

    # 把目标基线改小，确认 force 真的写回了导出包里的内容
    _baseline(tmp_path, 1).save(str(source))
    assert len(Baseline.load(str(source)).entries) == 1

    result = runner.invoke(
        app, ["baseline", "import", str(bundle), "-b", str(source), "--force"]
    )
    assert result.exit_code == 0, result.output
    assert len(Baseline.load(str(source)).entries) == 3


def test_cli_export_missing_baseline_exits_two(tmp_path):
    result = CliRunner().invoke(
        app, ["baseline", "export", "-b", str(tmp_path / "nope.json"), "-o", str(tmp_path / "x.json")]
    )
    assert result.exit_code == 2
    assert "基线不存在" in result.output


def test_cli_import_bad_bundle_exits_two_without_touching_target(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"format": BUNDLE_FORMAT, "version": 1}), encoding="utf-8")
    target = tmp_path / "baseline.json"

    result = CliRunner().invoke(app, ["baseline", "import", str(bad), "-b", str(target)])

    assert result.exit_code == 2
    assert not target.exists(), "导入失败时不许留下半个基线文件"
