"""工具自身完整性台账（FR-3.5）：`trust.py` + `inspect trust`。

功能本身不复杂（算哈希、比哈希），这份文件守的是**几个容易做错的边界**：

- 台账**不含它自己** —— 否则 `accept` 完立刻 `verify` 就自报变更，第一条命令就不可信；
- **缺失与新增分开** —— 规则文件被删和被加是两件事，合并成"有变化"等于放弃诊断；
- 只有规则/配置类后缀进台账 —— 把 `.log` / `.pyc` 也算进去，每跑一次都报"变了"；
- **没有台账 ≠ 没问题** —— `verify` 必须 exit 2 并告诉人先 accept。
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from intranet_inspection.cli import app
from intranet_inspection.trust import (
    DEFAULT_MANIFEST_RELPATH,
    build_manifest,
    manifest_path,
    verify_manifest,
)


def _site(root: Path) -> Path:
    """最小安装根：rules 下两个 yaml、config 下一个 yaml，外加几个不该进台账的文件。"""
    (root / "rules").mkdir(parents=True)
    (root / "config").mkdir()
    (root / "rules" / "builtin.yaml").write_text("rules: []\n", encoding="utf-8")
    (root / "rules" / "compliance.yaml").write_text("maps: []\n", encoding="utf-8")
    (root / "config" / "site.yaml").write_text("tool: {}\n", encoding="utf-8")
    # 不该进台账的：
    (root / "rules" / "notes.txt").write_text("随手记\n", encoding="utf-8")
    (root / "rules" / "__pycache__").mkdir()
    (root / "rules" / "__pycache__" / "x.yaml").write_text("cache\n", encoding="utf-8")
    (root / "var").mkdir()
    (root / "var" / "run.log").write_text("log\n", encoding="utf-8")
    return root


# ------------------------------------------------------------------ 采集与比对


def test_accept_then_verify_is_clean(tmp_path):
    root = _site(tmp_path)
    manifest = build_manifest(root)
    diff = verify_manifest(manifest, root)

    assert diff.clean is True
    assert diff.counts == {"added": 0, "removed": 0, "modified": 0}


def test_only_tracked_suffixes_are_collected(tmp_path):
    root = _site(tmp_path)
    manifest = build_manifest(root)

    assert set(manifest.entries) == {
        "rules/builtin.yaml",
        "rules/compliance.yaml",
        "config/site.yaml",
    }, "日志/文本/缓存不该进台账"
    assert all("__pycache__" not in rel for rel in manifest.entries)


def test_modified_rule_is_reported(tmp_path):
    root = _site(tmp_path)
    manifest = build_manifest(root)

    target = root / "rules" / "builtin.yaml"
    target.write_text("rules: [{enabled: false}]\n", encoding="utf-8")

    diff = verify_manifest(manifest, root)
    assert diff.modified == ["rules/builtin.yaml"]
    assert diff.clean is False
    assert "修改 1" in diff.describe()


def test_added_and_removed_are_separate(tmp_path):
    """新增与缺失分开报 —— 合成一个"有变化"就失去了诊断价值。"""
    root = _site(tmp_path)
    manifest = build_manifest(root)

    (root / "rules" / "extra.yaml").write_text("new: true\n", encoding="utf-8")
    (root / "rules" / "compliance.yaml").unlink()

    diff = verify_manifest(manifest, root)
    assert diff.added == ["rules/extra.yaml"]
    assert diff.removed == ["rules/compliance.yaml"]
    assert diff.modified == []


def test_manifest_does_not_track_itself(tmp_path):
    """台账不能把自己算进去：accept 之后的第一次 verify 必须干净。"""
    root = _site(tmp_path)
    path = manifest_path(root)
    build_manifest(root).save(path)

    # 台账落在 var/trust/ 下，本来就不在 scope 内；这里显式把它塞进 scope 再验一次
    manifest = build_manifest(root, scopes=("rules", "config", DEFAULT_MANIFEST_RELPATH))
    manifest.save(path)
    diff = verify_manifest(manifest, root, scopes=("rules", "config", DEFAULT_MANIFEST_RELPATH))

    assert diff.clean is True, "台账把自己算进去了 → 每次 verify 都自报变更"


def test_root_change_is_noted_not_silently_ignored(tmp_path):
    """换机器/挪目录后哈希仍可能一致，但"根变了"这件事必须说出来。"""
    root = _site(tmp_path)
    manifest = build_manifest(root)
    manifest.root = "/somewhere/else"

    diff = verify_manifest(manifest, root)
    assert "换个机器" in diff.root_note or "换机器" in diff.root_note


def test_scope_narrows_collection(tmp_path):
    root = _site(tmp_path)
    manifest = build_manifest(root, scopes=("rules",))
    assert set(manifest.entries) == {"rules/builtin.yaml", "rules/compliance.yaml"}


# ------------------------------------------------------------------ CLI


def test_cli_verify_without_manifest_exits_two_with_guidance(tmp_path):
    root = _site(tmp_path)
    result = CliRunner().invoke(app, ["trust", "verify", "--root", str(root)])

    assert result.exit_code == 2, "没有台账不是「没问题」"
    assert "accept" in result.output


def test_cli_accept_then_verify_clean(tmp_path):
    root = _site(tmp_path)
    runner = CliRunner()

    accepted = runner.invoke(app, ["trust", "accept", "--root", str(root)])
    assert accepted.exit_code == 0, accepted.output
    verified = runner.invoke(app, ["trust", "verify", "--root", str(root)])
    assert verified.exit_code == 0, verified.output
    assert "一致" in verified.output


def test_cli_verify_reports_drift_and_exits_two(tmp_path):
    root = _site(tmp_path)
    runner = CliRunner()
    runner.invoke(app, ["trust", "accept", "--root", str(root)])

    (root / "rules" / "builtin.yaml").write_text("rules: [{enabled: false}]\n", encoding="utf-8")
    result = runner.invoke(app, ["trust", "verify", "--root", str(root)])

    assert result.exit_code == 2
    assert "rules/builtin.yaml" in result.output
    assert "accept" in result.output, "要告诉人怎么认下这次改动"


def test_cli_verify_json_is_parsable(tmp_path):
    root = _site(tmp_path)
    runner = CliRunner()
    runner.invoke(app, ["trust", "accept", "--root", str(root)])
    (root / "config" / "site.yaml").write_text("tool: {dry_run: false}\n", encoding="utf-8")

    import json

    result = runner.invoke(app, ["trust", "verify", "--root", str(root), "--json"])
    data = json.loads(result.output)
    assert result.exit_code == 2
    assert data["clean"] is False
    assert data["modified"] == ["config/site.yaml"]


def test_cli_show_lists_entries(tmp_path):
    root = _site(tmp_path)
    runner = CliRunner()
    runner.invoke(app, ["trust", "accept", "--root", str(root)])

    result = runner.invoke(app, ["trust", "show", "--root", str(root)])
    assert result.exit_code == 0
    assert "rules/builtin.yaml" in result.output
    assert "条目 3 个" in result.output


def test_cli_accept_with_empty_scope_fails_loudly(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    result = CliRunner().invoke(app, ["trust", "accept", "--root", str(empty)])
    assert result.exit_code == 2
    assert "没找到任何可纳入台账的文件" in result.output

# ------------------------------------------------------------------ 交付面 + 失败模式


def _delivery_site(root: Path) -> Path:
    """带 docs/ 与 scripts/ 的安装根（交付面台账要能扫到 .md 与 .py）。"""
    _site(root)
    (root / "docs").mkdir()
    (root / "docs" / "b-delivery.md").write_text("# 交付说明\n", encoding="utf-8")
    (root / "docs" / "m8-acceptance.md").write_text("# 验收\n", encoding="utf-8")
    (root / "scripts").mkdir()
    (root / "scripts" / "acceptance.py").write_text("# 验收脚本\n", encoding="utf-8")
    (root / "README.md").write_text("# 项目\n", encoding="utf-8")
    return root


def test_delivery_manifest_covers_docs_and_scripts(tmp_path):
    root = _delivery_site(tmp_path)
    runner = CliRunner()

    accepted = runner.invoke(app, ["trust", "accept", "--root", str(root), "--delivery"])
    assert accepted.exit_code == 0, accepted.output

    target = root / "var" / "trust" / "delivery-manifest.json"
    assert target.is_file(), "--delivery 要落独立台账，不能混进代码面那份"
    assert "docs/b-delivery.md" in target.read_text(encoding="utf-8")
    assert "scripts/acceptance.py" in target.read_text(encoding="utf-8")
    assert "rules/builtin.yaml" not in target.read_text(encoding="utf-8"), "交付面不该收代码面文件"


def test_delivery_verify_clean(tmp_path):
    root = _delivery_site(tmp_path)
    runner = CliRunner()
    runner.invoke(app, ["trust", "accept", "--root", str(root), "--delivery"])

    result = runner.invoke(app, ["trust", "verify", "--root", str(root), "--delivery"])
    assert result.exit_code == 0
    assert "一致" in result.output


def test_missing_mode_ignores_normal_edits(tmp_path):
    """改文档是正常工作 —— `--fail-on missing` 必须放行，否则这条检查会被关掉。"""
    root = _delivery_site(tmp_path)
    runner = CliRunner()
    runner.invoke(app, ["trust", "accept", "--root", str(root), "--delivery"])

    (root / "docs" / "b-delivery.md").write_text("# 交付说明\n\n## 4.44 新增一节\n", encoding="utf-8")

    result = runner.invoke(
        app, ["trust", "verify", "--root", str(root), "--delivery", "--fail-on", "missing"]
    )
    assert result.exit_code == 0, "正常修改被拦了，这条检查两周内一定被关"
    assert "修改 1" in result.output or "修改" in result.output, "不拦也要报出来"


def test_missing_mode_fails_when_a_doc_disappears(tmp_path):
    """文档被静默回退（整个文件没了）才是要拦的那种。"""
    root = _delivery_site(tmp_path)
    runner = CliRunner()
    runner.invoke(app, ["trust", "accept", "--root", str(root), "--delivery"])

    (root / "docs" / "m8-acceptance.md").unlink()

    result = runner.invoke(
        app, ["trust", "verify", "--root", str(root), "--delivery", "--fail-on", "missing"]
    )
    assert result.exit_code == 2
    assert "m8-acceptance.md" in result.output
    assert "静默回退" in result.output


def test_drift_mode_is_the_default_and_fails_on_any_change(tmp_path):
    root = _delivery_site(tmp_path)
    runner = CliRunner()
    runner.invoke(app, ["trust", "accept", "--root", str(root), "--delivery"])

    (root / "docs" / "b-delivery.md").write_text("# 改了\n", encoding="utf-8")

    result = runner.invoke(app, ["trust", "verify", "--root", str(root), "--delivery"])
    assert result.exit_code == 2, "默认模式要与旧行为一致（任何差异都红）"


def test_fail_on_none_never_fails(tmp_path):
    root = _delivery_site(tmp_path)
    runner = CliRunner()
    runner.invoke(app, ["trust", "accept", "--root", str(root), "--delivery"])
    (root / "docs" / "m8-acceptance.md").unlink()

    result = runner.invoke(
        app, ["trust", "verify", "--root", str(root), "--delivery", "--fail-on", "none"]
    )
    assert result.exit_code == 0
    assert "缺失" in result.output, "不拦也要把缺失印出来"


def test_invalid_fail_on_is_rejected(tmp_path):
    root = _delivery_site(tmp_path)
    result = CliRunner().invoke(
        app, ["trust", "verify", "--root", str(root), "--fail-on", "sometimes"]
    )
    assert result.exit_code == 2
    assert "drift / missing / none" in result.output



def test_crlf_and_lf_hash_the_same(tmp_path):
    """文本文件 CRLF ↔ LF 不算修改。

    为什么：`.gitattributes` 锁了 eol=lf，但 Windows 上 `Path.write_text` 默认写 CRLF
    （2026-12-26 的 `docs/doc-sections.json`、`scripts/soak.py` 就是这样）。
    git 认为工作区干净，raw 字节哈希却变了；不归一的话，Windows 签的台账到 Linux CI
    会被判 modified，CI 一旦按默认 drift 口径上闸就假红。
    """
    root = _site(tmp_path)
    manifest = build_manifest(root)

    # Windows 上 `write_text` 写出的是 CRLF；同一内容换成 LF 不算修改
    rule = root / "rules" / "builtin.yaml"
    rule.write_bytes(b"rules: []\n")
    assert verify_manifest(manifest, root).clean is True

    # 内容真的变了仍然要报（归一不能把修改也一起放过）
    rule.write_bytes(b"rules:\n  - id: x\n")
    diff = verify_manifest(manifest, root)
    assert diff.modified == ["rules/builtin.yaml"]
