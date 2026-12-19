"""文档章节单调性（治"文档被旧副本整体覆盖"）。

两次真实事故（README、`b-delivery.md`）都是**文件还在、内容回到旧版**，`pytest` 全绿。
`inspect trust` 只能看见"这个文件变了"，看不见它变回了哪个版本 —— 而"少了三节"才是回退的指纹。

这份文件守三件：
1. 仓库里没有任何章节被删（对着 `docs/doc-sections.json`）；
2. **没有快照 ≠ 通过**（与 `inspect trust` 无台账的判法一致）；
3. 真删掉一节时，检查确实会红（否则这条防线是装饰）。
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import doc_sections as ds  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


def test_no_section_was_removed_in_this_repo():
    """提交前最后一道闸：任何一份受监控文档都不许少章节。"""
    problems = ds.missing_sections(REPO)

    assert problems == {}, f"章节缺失（文档可能被旧副本覆盖）：{problems}"


def test_snapshot_is_not_empty_and_matches_current_docs():
    data = json.loads((REPO / "docs" / "doc-sections.json").read_text(encoding="utf-8"))

    assert data, "快照为空等于没有防线"
    for rel in ds.WATCHED:
        assert rel in data, f"{rel} 没进快照"
        assert data[rel], f"{rel} 抽出 0 个章节，抽取规则可能坏了"


def _mini_repo(tmp_path: Path, *, keep: int = 3) -> Path:
    """造一个只含一份受监控文档的小仓库，前 keep 节写进快照。"""
    root = tmp_path / "repo"
    (root / "docs").mkdir(parents=True)
    lines: list[str] = []
    for index in range(1, 5):
        lines.append(f"### 4.{index}0 第 {index} 节\n")
        lines.append("正文\n")
    (root / "docs" / "b-delivery.md").write_text("\n".join(lines), encoding="utf-8")

    sections = ds.sections(root / "docs" / "b-delivery.md")[:keep]
    payload = {"docs/b-delivery.md": sections}
    (root / "docs" / "doc-sections.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return root


def test_detects_doc_replaced_by_older_copy(tmp_path):
    """仿真那两次事故：文档被整体换回旧版（少一节）。"""
    root = _mini_repo(tmp_path, keep=3)
    assert ds.missing_sections(root) == {}, "前置条件：完整版应当通过"

    # 旧副本只有前两节
    (root / "docs" / "b-delivery.md").write_text(
        "### 4.10 第 1 节\n正文\n### 4.20 第 2 节\n正文\n", encoding="utf-8"
    )

    problems = ds.missing_sections(root)
    assert "docs/b-delivery.md" in problems
    assert any("4.30" in item for item in problems["docs/b-delivery.md"])


def test_appending_a_section_is_allowed(tmp_path):
    """正常写作（新增一节）不该红 —— 否则人会把这条检查关掉。"""
    root = _mini_repo(tmp_path, keep=3)
    doc = root / "docs" / "b-delivery.md"
    doc.write_text(doc.read_text(encoding="utf-8") + "\n### 4.50 新增一节\n正文\n", encoding="utf-8")

    assert ds.missing_sections(root) == {}


def test_missing_snapshot_is_not_a_pass(tmp_path):
    """没有快照时必须报问题，不能说"一致"（与 trust 无台账同口径）。"""
    root = tmp_path / "empty"
    (root / "docs").mkdir(parents=True)

    problems = ds.missing_sections(root)
    assert "<快照缺失>" in problems


def test_cli_accept_then_check_passes(tmp_path, monkeypatch):
    root = _mini_repo(tmp_path, keep=4)
    (root / "docs" / "doc-sections.json").unlink()
    monkeypatch.setattr(ds, "ROOT", root)
    monkeypatch.setattr(ds, "SNAPSHOT", root / "docs" / "doc-sections.json")

    assert ds.main(["--accept"]) == 0
    assert ds.main([]) == 0


def test_cli_check_returns_nonzero_on_missing(tmp_path, monkeypatch):
    root = _mini_repo(tmp_path, keep=3)
    monkeypatch.setattr(ds, "ROOT", root)
    monkeypatch.setattr(ds, "SNAPSHOT", root / "docs" / "doc-sections.json")
    (root / "docs" / "b-delivery.md").write_text("### 4.10 第 1 节\n", encoding="utf-8")

    assert ds.main([]) == 1


def test_watched_docs_all_exist_in_repo():
    """受监控清单里写了一份不存在的文档，等于静默少守一份。"""
    missing = [rel for rel in ds.WATCHED if not (REPO / rel).is_file()]
    assert missing == [], f"清单里有不存在的文档：{missing}"

# ------------------------------------------------------------------ 未登记的文档


def test_real_repo_has_no_unregistered_docs():
    """仓库里 docs/ 下每个 .md 都在 WATCHED 里（a-* 除外），否则它丢了也不会红。"""
    assert ds.unregistered(REPO) == []


def test_unregistered_doc_is_flagged(tmp_path, monkeypatch):
    """新写一份 .md 忘了登记 —— 快照里没有它，章节检查永远看不见它。"""
    root = _mini_repo(tmp_path, keep=4)
    (root / "docs" / "zzz-new-doc.md").write_text("### 1.1 新文档\n", encoding="utf-8")
    monkeypatch.setattr(ds, "ROOT", root)
    monkeypatch.setattr(ds, "SNAPSHOT", root / "docs" / "doc-sections.json")

    assert ds.unregistered(root) == ["zzz-new-doc.md"]
    assert ds.main([]) == 1


def test_accept_cannot_bypass_unregistered(tmp_path, monkeypatch):
    """`--accept` 只刷新已登记文档，不会替你登记新文件 —— 所以它也必须红。"""
    root = _mini_repo(tmp_path, keep=2)
    (root / "docs" / "zzz-new-doc.md").write_text("### 1.1 新文档\n", encoding="utf-8")
    before = (root / "docs" / "doc-sections.json").read_text(encoding="utf-8")
    monkeypatch.setattr(ds, "ROOT", root)
    monkeypatch.setattr(ds, "SNAPSHOT", root / "docs" / "doc-sections.json")

    assert ds.main(["--accept"]) == 1
    after = (root / "docs" / "doc-sections.json").read_text(encoding="utf-8")
    assert before == after, "被拦下时不该顺手把快照改了"


def test_a_prefix_docs_are_exempt(tmp_path):
    """a-* 是 A 的个人交付/合并记录，不进清单（边界，不越权）。"""
    root = _mini_repo(tmp_path, keep=4)
    (root / "docs" / "a-merge-x.md").write_text("## 一、合并说明\n", encoding="utf-8")

    assert ds.unregistered(root) == []


def test_registered_doc_is_not_unregistered(tmp_path):
    root = _mini_repo(tmp_path, keep=4)
    assert ds.unregistered(root) == []
