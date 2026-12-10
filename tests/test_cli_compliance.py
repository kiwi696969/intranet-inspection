"""``inspect compliance check`` 子命令测试。

这层只测"外壳"：参数怎么传、错误怎么归、退出码对不对。
校验规则本身在 ``test_compliance_map.py`` 里有更细的用例，这里不重复。
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from intranet_inspection.cli import app
from intranet_inspection.cli_compliance import run_check

ROOT = Path(__file__).resolve().parents[1]
BUILTIN = ROOT / "rules" / "builtin.yaml"
COMPLIANCE = ROOT / "rules" / "compliance.yaml"


@pytest.fixture(scope="module")
def builtin_doc() -> dict:
    return yaml.safe_load(BUILTIN.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def compliance_doc() -> dict:
    return yaml.safe_load(COMPLIANCE.read_text(encoding="utf-8"))


def write_pair(tmp_path: Path, builtin: dict, compliance: dict) -> tuple[Path, Path]:
    b = tmp_path / "builtin.yaml"
    c = tmp_path / "compliance.yaml"
    b.write_text(yaml.safe_dump(builtin, allow_unicode=True), encoding="utf-8")
    c.write_text(yaml.safe_dump(compliance, allow_unicode=True), encoding="utf-8")
    return b, c


# ------------------------------------------------------------------ 纯函数入口


def test_repo_rules_pass_and_report_five_of_eleven() -> None:
    """当前仓库的真实文件应当通过，且覆盖 5/11（.1~.4 加 .7 数据完整性）。"""
    result = run_check(BUILTIN, COMPLIANCE)
    assert result.ok, result.errors
    assert "覆盖 5/11" in result.matrix_text
    assert len(result.rule_ids) == 12
    assert len(result.uncovered) == 6


def test_run_check_is_stateless_across_calls(tmp_path: Path, compliance_doc: dict) -> None:
    """连调两次，第二次不能把第一次的错误带过来。

    这一条钉的是"模块级 errors 列表"那个写法 —— 单个脚本跑一次看不出问题，
    进了 CLI（同进程可多次调用）或测试套件就会串味。
    """
    bad = yaml.safe_load(yaml.safe_dump(compliance_doc))
    bad["mapping"]["no_such_rule"] = {"clauses": ["8.1.4.1"]}
    b, c = write_pair(tmp_path, {"schema": "rule.v1", "rules": [{"id": "a", "enabled": True}]}, bad)
    first = run_check(b, c)
    second = run_check(BUILTIN, COMPLIANCE)
    assert not first.ok
    assert second.ok, "第二次调用受了第一次的污染"
    assert second.errors == []


def test_unknown_rule_id_in_mapping_is_error(tmp_path: Path, builtin_doc: dict, compliance_doc: dict) -> None:
    bad = yaml.safe_load(yaml.safe_dump(compliance_doc))
    bad["mapping"]["typo_rule"] = {"clauses": ["8.1.4.1"]}
    b, c = write_pair(tmp_path, builtin_doc, bad)
    result = run_check(b, c)
    assert not result.ok
    assert any("typo_rule" in e and "不存在" in e for e in result.errors)


def test_enabled_rule_without_mapping_is_error(tmp_path: Path, builtin_doc: dict, compliance_doc: dict) -> None:
    b_doc = yaml.safe_load(yaml.safe_dump(builtin_doc))
    b_doc["rules"].append({"id": "brand_new_rule", "enabled": True, "checker": "x"})
    b, c = write_pair(tmp_path, b_doc, compliance_doc)
    result = run_check(b, c)
    assert not result.ok
    assert any("brand_new_rule" in e and "没有等保映射" in e for e in result.errors)


def test_missing_clause_metadata_is_error(tmp_path: Path, builtin_doc: dict, compliance_doc: dict) -> None:
    bad = yaml.safe_load(yaml.safe_dump(compliance_doc))
    bad["clauses"].pop("8.1.4.7")
    b, c = write_pair(tmp_path, builtin_doc, bad)
    result = run_check(b, c)
    assert not result.ok
    assert any("8.1.4.7" in e and "缺" in e for e in result.errors)


def test_extra_clause_out_of_range_is_warning_not_error(
    tmp_path: Path, builtin_doc: dict, compliance_doc: dict
) -> None:
    """8.1.4.12 超出三级的 11 个控制点，误加应当提示但不算失败。

    原来这条用的是 8.1.4.11（当时认为三级只到 .10，.11 是二级模板多出来的）。
    2026-11-21 改正后 .11 是自己人（个人信息保护），越界样例改用 .12。
    """
    doc = yaml.safe_load(yaml.safe_dump(compliance_doc))
    doc["clauses"]["8.1.4.12"] = {"title": "越界控制点", "summary": "三级没有这个控制点"}
    b, c = write_pair(tmp_path, builtin_doc, doc)
    result = run_check(b, c)
    assert result.ok
    assert any("8.1.4.12" in w for w in result.warnings)


def test_matrix_text_comes_from_shared_module() -> None:
    """矩阵排版必须来自 ``compliance.matrix``，不能在 CLI 另写一份。"""
    from intranet_inspection.compliance import build_matrix, load_compliance

    cmap = load_compliance(COMPLIANCE)
    enabled = [
        r["id"] for r in yaml.safe_load(BUILTIN.read_text(encoding="utf-8"))["rules"] if r.get("enabled", True)
    ]
    assert run_check(BUILTIN, COMPLIANCE).matrix_text == build_matrix(
        cmap, enabled_rule_ids=enabled
    ).format_text()


# ------------------------------------------------------------------ CLI 外壳


def test_cli_exit_zero_on_real_files() -> None:
    result = CliRunner().invoke(
        app, ["compliance", "check", "-b", str(BUILTIN), "-c", str(COMPLIANCE)]
    )
    assert result.exit_code == 0, result.output
    assert "自检通过" in result.output
    assert "覆盖 5/11" in result.output


def test_cli_exit_one_on_error(tmp_path: Path, builtin_doc: dict, compliance_doc: dict) -> None:
    bad = yaml.safe_load(yaml.safe_dump(compliance_doc))
    bad["mapping"]["typo_rule"] = {"clauses": ["8.1.4.1"]}
    b, c = write_pair(tmp_path, builtin_doc, bad)
    result = CliRunner().invoke(app, ["compliance", "check", "-b", str(b), "-c", str(c)])
    assert result.exit_code == 1
    assert "自检未通过" in result.output
    # 结构错误时不该再打一张看起来正常的矩阵
    assert "覆盖" not in result.output


def test_cli_missing_file_is_error_not_traceback(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        app,
        [
            "compliance",
            "check",
            "-b",
            str(tmp_path / "nope.yaml"),
            "-c",
            str(COMPLIANCE),
        ],
    )
    assert result.exit_code == 1
    assert "文件不存在" in result.output
