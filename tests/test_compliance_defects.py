"""映射层的**缺陷路径**：坏文件、坏结构、坏条款，以及"有原因没下一步"。

正常路径在 ``test_compliance_map.py`` / ``test_cli_compliance.py`` 里，这里只盯一件事：
**配置写错的时候，有没有给出能照着改的错**。

为什么值得单独一组：这些分支平时一行都不执行（仓库里的 YAML 是对的），所以它们退化
成 ``KeyError`` / 静默跳过，谁都不会发现 —— 直到验收那天手抖改错一个字段。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

import intranet_inspection.cli_compliance as cli_compliance
from intranet_inspection.cli import app
from intranet_inspection.cli_compliance import run_check
from intranet_inspection.compliance import (
    Clause,
    ComplianceError,
    ComplianceMap,
    MappingEntry,
    build_matrix,
    load_compliance,
    load_rule_ids,
)
from intranet_inspection.models import Evidence, Finding, Severity


# --------------------------------------------------------------- 加载层


def test_clause_short_and_lookup_helpers() -> None:
    """``Clause.short`` / ``entry`` / ``clause`` / ``rule_ids`` 是报告与 CLI 的取数口。"""
    cmap = ComplianceMap(
        standard="GB/T 22239-2019",
        level="三级",
        clauses={"8.1.4.1": Clause(id="8.1.4.1", title="身份鉴别")},
        mapping={"r1": MappingEntry(rule_id="r1", clauses=("8.1.4.1",))},
    )
    assert cmap.clause("8.1.4.1").short == "8.1.4.1 身份鉴别"
    assert cmap.entry("r1").clauses == ("8.1.4.1",)
    assert cmap.entry("nope") is None
    assert cmap.rule_ids == ["r1"]


def test_uncovered_clauses_are_sorted_numerically() -> None:
    """未覆盖清单也要按章节顺序 —— 字符串排序会得到 8.1.4.1 / 8.1.4.10 / 8.1.4.2。"""
    cmap = ComplianceMap(
        standard="s",
        level="三级",
        clauses={f"8.1.4.{i}": Clause(id=f"8.1.4.{i}", title=f"c{i}") for i in (1, 2, 10)},
        mapping={"r1": MappingEntry(rule_id="r1", clauses=("8.1.4.1",))},
    )
    assert [c.id for c in cmap.uncovered_clauses()] == ["8.1.4.2", "8.1.4.10"]


def test_attach_skips_findings_without_rule_id() -> None:
    """没有 ``rule_id`` 的 Finding 不能被赋值 —— 空字符串键会把映射表污染成 ``{'': []}``。"""

    class Anonymous:
        rule_id = ""

    counted = ComplianceMap(standard="s", level="三级").attach([Anonymous()])
    assert counted == 0


def test_load_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ComplianceError, match="映射文件不存在"):
        load_compliance(tmp_path / "__nope.yaml")


def test_load_rejects_non_mapping_top_level(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text("- 这是列表不是对象\n", encoding="utf-8")
    with pytest.raises(ComplianceError, match="顶层必须是对象"):
        load_compliance(path)


def test_load_rejects_missing_clauses_key(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(yaml.safe_dump({"mapping": {}}), encoding="utf-8")
    with pytest.raises(ComplianceError, match="缺少字段 'clauses'"):
        load_compliance(path)


def test_load_rejects_clauses_not_mapping(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(yaml.safe_dump({"clauses": ["8.1.4.1"], "mapping": {}}), encoding="utf-8")
    with pytest.raises(ComplianceError, match="clauses 必须是"):
        load_compliance(path)


def test_load_rejects_clause_body_not_mapping(tmp_path: Path) -> None:
    """``clauses: {8.1.4.1: "身份鉴别"}`` 这种写法很常见，要报出是哪里错。"""
    path = tmp_path / "c.yaml"
    path.write_text(
        yaml.safe_dump({"clauses": {"8.1.4.1": "身份鉴别"}, "mapping": {}}, allow_unicode=True),
        encoding="utf-8",
    )
    with pytest.raises(ComplianceError, match="内容必须是对象"):
        load_compliance(path)


def test_load_rejects_mapping_not_mapping(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(
        yaml.safe_dump({"clauses": {"8.1.4.1": {"title": "t"}}, "mapping": ["r1"]}),
        encoding="utf-8",
    )
    with pytest.raises(ComplianceError, match="mapping 必须是"):
        load_compliance(path)


def test_load_rejects_mapping_body_not_mapping(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(
        yaml.safe_dump({"clauses": {"8.1.4.1": {"title": "t"}}, "mapping": {"r1": ["8.1.4.1"]}}),
        encoding="utf-8",
    )
    with pytest.raises(ComplianceError, match="映射 r1 的内容必须是对象"):
        load_compliance(path)


def test_load_rejects_clauses_field_not_list(tmp_path: Path) -> None:
    path = tmp_path / "c.yaml"
    path.write_text(
        yaml.safe_dump(
            {"clauses": {"8.1.4.1": {"title": "t"}}, "mapping": {"r1": {"clauses": "8.1.4.1"}}}
        ),
        encoding="utf-8",
    )
    with pytest.raises(ComplianceError, match="必须是列表"):
        load_compliance(path)


def test_rule_ids_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ComplianceError, match="规则文件不存在"):
        load_rule_ids(tmp_path / "__nope.yaml")


# --------------------------------------------------------------- 校验层


def test_validate_flags_empty_clauses_and_unknown_clause() -> None:
    """空 clauses 与"引用了没定义的条款"都要报错 —— 前者拼错，后者会让报告引用不存在的标准。"""
    cmap = ComplianceMap(
        standard="s",
        level="三级",
        clauses={"8.1.4.1": Clause(id="8.1.4.1", title="身份鉴别")},
        mapping={
            "empty_rule": MappingEntry(rule_id="empty_rule", clauses=()),
            "bad_rule": MappingEntry(rule_id="bad_rule", clauses=("8.1.4.99",)),
        },
    )
    problems = cmap.validate(["empty_rule", "bad_rule"])
    assert any("clauses 为空" in p for p in problems)
    assert any("未定义的条款 8.1.4.99" in p for p in problems)


# --------------------------------------------------------------- 矩阵辅助


def _finding(rule_id: str, level: Severity) -> Finding:
    return Finding(
        rule_id=rule_id,
        level=level,
        title="t",
        subject="10.0.0.1",
        evidence=Evidence(locations=["/var/log/auth.log:1"], raw_lines=["raw"]),
    )


def _cmap_two_rules() -> ComplianceMap:
    return ComplianceMap(
        standard="GB/T 22239-2019",
        level="三级",
        clauses={
            "8.1.4.1": Clause(id="8.1.4.1", title="身份鉴别"),
            "8.1.4.3": Clause(id="8.1.4.3", title="安全审计"),
        },
        mapping={
            "r_id": MappingEntry(rule_id="r_id", clauses=("8.1.4.1",)),
            "r_audit": MappingEntry(rule_id="r_audit", clauses=("8.1.4.3",)),
        },
    )


def test_matrix_helpers_row_and_covered_rules() -> None:
    matrix = build_matrix(_cmap_two_rules(), [_finding("r_id", Severity.HIGH)])
    assert matrix.noncompliant and matrix.noncompliant[0].clause.id == "8.1.4.1"
    assert matrix.row("8.1.4.1") is not None
    assert matrix.row("8.1.4.99") is None
    assert matrix.covered_rules() == {"r_id", "r_audit"}
    text = matrix.format_text()
    assert "覆盖 2/2 个控制点" in text
    assert "本次命中 1" in text


# --------------------------------------------------------------- CLI 校验（合成缺陷）


def write_pair(tmp_path: Path, builtin: dict[str, Any], compliance: dict[str, Any]) -> tuple[Path, Path]:
    b = tmp_path / "builtin.yaml"
    c = tmp_path / "compliance.yaml"
    b.write_text(yaml.safe_dump(builtin, allow_unicode=True), encoding="utf-8")
    c.write_text(yaml.safe_dump(compliance, allow_unicode=True), encoding="utf-8")
    return b, c


def minimal_pair(
    *,
    extra_rules: list[dict[str, Any]] | None = None,
    mapping: dict[str, Any] | None = None,
    clauses: dict[str, Any] | None = None,
    schema_builtin: str = "rule.v1",
    schema_comp: str = "compliance.v1",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """11 个控制点 + 1 条规则的最小合法对，缺陷由参数局部注入。"""
    builtin = {"schema": schema_builtin, "rules": [{"id": "r1", "enabled": True}, *(extra_rules or [])]}
    comp = {
        "schema": schema_comp,
        "standard": "GB/T 22239-2019",
        "level": "三级",
        "clauses": clauses
        or {f"8.1.4.{i}": {"title": f"控制点{i}"} for i in range(1, 12)},
        "mapping": mapping if mapping is not None else {"r1": {"clauses": ["8.1.4.1"]}},
    }
    return builtin, comp


def test_run_check_missing_files_are_errors(tmp_path: Path) -> None:
    result = run_check(tmp_path / "__nope_b.yaml", tmp_path / "__nope_c.yaml")
    assert not result.ok
    assert any("文件不存在" in e for e in result.errors)
    assert result.matrix_text == "", "结构错误时不该再给矩阵"


def test_run_check_bad_yaml_is_error(tmp_path: Path) -> None:
    b = tmp_path / "b.yaml"
    b.write_text("schema: [未闭合\n", encoding="utf-8")
    c = tmp_path / "c.yaml"
    c.write_text(yaml.safe_dump({"schema": "compliance.v1", "clauses": {}, "mapping": {}}), encoding="utf-8")
    result = run_check(b, c)
    assert any("YAML 解析失败" in e for e in result.errors)


def test_run_check_wrong_schema_is_error(tmp_path: Path) -> None:
    builtin, comp = minimal_pair(schema_builtin="rule.v2", schema_comp="compliance.v0")
    b, c = write_pair(tmp_path, builtin, comp)
    result = run_check(b, c)
    assert any("builtin schema 应为 rule.v1" in e for e in result.errors)
    assert any("compliance schema 应为 compliance.v1" in e for e in result.errors)


def test_run_check_duplicate_rule_id_is_error(tmp_path: Path) -> None:
    builtin, comp = minimal_pair(extra_rules=[{"id": "r1", "enabled": True}])
    b, c = write_pair(tmp_path, builtin, comp)
    result = run_check(b, c)
    assert any("rule id 重复" in e for e in result.errors)


def test_run_check_handwritten_params_rule_id_is_error(tmp_path: Path) -> None:
    """``params.rule_id`` 是引擎注入的，手写且写错必须报 —— 写错比不写更危险。"""
    builtin, comp = minimal_pair(
        extra_rules=[{"id": "r2", "enabled": True, "params": {"rule_id": "r3"}}],
    )
    comp["mapping"]["r2"] = {"clauses": ["8.1.4.2"]}
    b, c = write_pair(tmp_path, builtin, comp)
    result = run_check(b, c)
    assert any("params.rule_id='r3' 与 id 不一致" in e for e in result.errors)


def test_run_check_clause_without_title_warns(tmp_path: Path) -> None:
    builtin, comp = minimal_pair()
    comp["clauses"]["8.1.4.1"] = {"summary": "只有摘要没标题"}
    b, c = write_pair(tmp_path, builtin, comp)
    result = run_check(b, c)
    assert any("缺 title" in w for w in result.warnings)


def test_run_check_mapping_with_empty_clauses_is_error(tmp_path: Path) -> None:
    builtin, comp = minimal_pair(mapping={"r1": {"clauses": []}})
    b, c = write_pair(tmp_path, builtin, comp)
    result = run_check(b, c)
    assert any("clauses 为空" in e for e in result.errors)


def test_run_check_uncovered_without_reason_warns(tmp_path: Path) -> None:
    """9 个控制点没规则覆盖、也没登记原因 —— 必须提示，不能当成"合格"。"""
    builtin, comp = minimal_pair()
    b, c = write_pair(tmp_path, builtin, comp)
    result = run_check(b, c)
    assert any("既无规则覆盖、也没登记未覆盖原因" in w for w in result.warnings)


def test_run_check_reason_without_next_step_warns(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """「有原因、没下一步」是这套校验最想抓的一类：承认缺项但说不出怎么补。

    仓库里两份常量是配套的，这里把"下一步"清空，模拟只写了一半的情况。
    """
    monkeypatch.setattr(cli_compliance, "UNCOVERED_NEEDS", {})
    builtin, comp = minimal_pair()
    b, c = write_pair(tmp_path, builtin, comp)
    result = run_check(b, c)
    assert any("没写「要覆盖需要什么」" in w for w in result.warnings)


def test_run_check_reserved_clause_is_called_out(tmp_path: Path) -> None:
    """只被「未启用」规则覆盖的控制点，等于没覆盖 —— 要在汇总里点名。"""
    builtin, comp = minimal_pair(
        extra_rules=[{"id": "r_off", "enabled": False}],
        mapping={"r1": {"clauses": ["8.1.4.1"]}, "r_off": {"clauses": ["8.1.4.9"]}},
    )
    b, c = write_pair(tmp_path, builtin, comp)
    result = run_check(b, c)
    assert result.reserved_line and "8.1.4.9" in result.reserved_line


def test_run_check_lists_uncovered_with_reason_and_need(tmp_path: Path) -> None:
    builtin, comp = minimal_pair()
    b, c = write_pair(tmp_path, builtin, comp)
    result = run_check(b, c)
    assert result.uncovered, "未覆盖清单不能空 —— 报告要靠它生成 3.1 节"
    _, _, reason, need = result.uncovered[0]
    assert reason and need


def test_cli_check_prints_uncovered_and_warns(tmp_path: Path) -> None:
    """命令行要把「未覆盖 + 原因 + 下一步」打在屏幕上，不能只写进返回值。"""
    builtin, comp = minimal_pair()
    b, c = write_pair(tmp_path, builtin, comp)
    result = CliRunner().invoke(app, ["compliance", "check", "-b", str(b), "-c", str(c)])
    assert result.exit_code == 0, result.output
    assert "本期未覆盖" in result.output
    assert "下一步" in result.output
    assert "[WARN]" in result.output


def test_cli_check_quiet_warnings_hides_them(tmp_path: Path) -> None:
    builtin, comp = minimal_pair()
    b, c = write_pair(tmp_path, builtin, comp)
    result = CliRunner().invoke(
        app, ["compliance", "check", "-b", str(b), "-c", str(c), "--quiet-warnings"]
    )
    assert result.exit_code == 0
    assert "[WARN]" not in result.output
