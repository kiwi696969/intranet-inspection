"""等保映射层测试：条款元数据、按 rule_id 注入、双向校验、合规矩阵。"""

from __future__ import annotations

from pathlib import Path

import pytest

from intranet_inspection.compliance import (
    UNCOVERED_REASONS,
    Clause,
    ComplianceError,
    ComplianceMap,
    MappingEntry,
    build_matrix,
    load_compliance,
    load_rule_ids,
)
from intranet_inspection.models import Evidence, Finding, Severity

ROOT = Path(__file__).resolve().parents[1]
COMPLIANCE = ROOT / "rules" / "compliance.yaml"
BUILTIN = ROOT / "rules" / "builtin.yaml"


@pytest.fixture(scope="module")
def cmap() -> ComplianceMap:
    return load_compliance(COMPLIANCE)


def finding(rule_id: str, level: Severity = Severity.HIGH, subject: str = "10.0.0.1") -> Finding:
    return Finding(
        rule_id=rule_id,
        level=level,
        title="t",
        subject=subject,
        evidence=Evidence(locations=["/var/log/auth.log:1"], raw_lines=["raw"]),
    )


# ------------------------------------------------------------------ 条款元数据


def test_third_level_has_exactly_eleven_control_points(cmap: ComplianceMap) -> None:
    assert set(cmap.clauses) == {f"8.1.4.{i}" for i in range(1, 12)}


def test_data_confidentiality_is_a_third_level_clause(cmap: ComplianceMap) -> None:
    """8.1.4.8 数据保密性**是**三级控制点，8.1.4.11 是个人信息保护。

    这条用例原来是反的（断言「三级没有数据保密性、别补出 8.1.4.11」），依据是 11-08
    那次核对 —— 那次核的是转载件且没回访原文。2026-11-21 按 GB/T 22239-2019 原文改正：
    三级 8.1.4 共 11 个控制点，.8 数据保密性 / .9 数据备份恢复 / .10 剩余信息保护 / .11 个人信息保护。
    """
    assert cmap.clause("8.1.4.8").title == "数据保密性"
    assert cmap.clause("8.1.4.11").title == "个人信息保护"


def test_titles_match_the_standard(cmap: ComplianceMap) -> None:
    assert cmap.clause("8.1.4.1").title == "身份鉴别"
    assert cmap.clause("8.1.4.3").title == "安全审计"
    assert cmap.clause("8.1.4.4").title == "入侵防范"


# ---------------------------------------------------------------------- 映射


def test_mapping_and_builtin_are_fully_aligned(cmap: ComplianceMap) -> None:
    """双向都对得上：没有拼错的 rule_id，也没有"该挂未挂"的规则。"""
    assert cmap.validate(load_rule_ids(BUILTIN)) == []


def test_ssh_brute_force_covers_three_clauses(cmap: ComplianceMap) -> None:
    assert cmap.clauses_for("ssh_brute_force") == ["8.1.4.1", "8.1.4.3", "8.1.4.4"]


def test_unmapped_rule_returns_empty_not_raise(cmap: ComplianceMap) -> None:
    """未映射不等于出错：增强项就该没有条款号，硬挂反而是伪造证据。"""
    assert cmap.clauses_for("data_source_missing") == []


def test_file_integrity_claims_data_integrity_but_not_audit(cmap: ComplianceMap) -> None:
    """2026-11-21 改判：8.1.4.7 b）自己列举了「鉴别数据、重要配置数据」，基线里正是这些。

    旧口径（11-08）把标准里的「重要数据」窄化成「业务数据」，据此判不挂 —— 原文没有这个限定。
    8.1.4.3 c）仍然不挂：那条要的是审计记录自身的保护与备份，而基线里没有 /var/log。
    """
    assert "8.1.4.7" in cmap.clauses_for("file_integrity")
    assert "8.1.4.3" not in cmap.clauses_for("file_integrity")


# ---------------------------------------------------------------------- 注入


def test_attach_uses_config_as_single_source_of_truth(cmap: ComplianceMap) -> None:
    item = finding("ssh_brute_force")
    item.compliance = ["9.9.9.9"]  # checker 自己写死的错值
    cmap.attach([item])
    assert item.compliance == ["8.1.4.1", "8.1.4.3", "8.1.4.4"]


def test_attach_counts_every_finding(cmap: ComplianceMap) -> None:
    items = [finding("sudo_failure", Severity.LOW), finding("unknown_rule")]
    assert cmap.attach(items) == 2
    assert items[0].compliance == ["8.1.4.3"]
    assert items[1].compliance == []


# ---------------------------------------------------------------------- 校验


def test_validate_reports_unknown_clause_and_typo_rule() -> None:
    cmap = ComplianceMap(
        standard="GB/T 22239-2019",
        level="第三级",
        clauses={"8.1.4.1": Clause(id="8.1.4.1", title="身份鉴别")},
        mapping={
            "ssh_brute_force": MappingEntry(rule_id="ssh_brute_force", clauses=("8.1.4.99",)),
            "ssh_brut_force": MappingEntry(rule_id="ssh_brut_force", clauses=("8.1.4.1",)),
        },
    )
    problems = cmap.validate(["ssh_brute_force", "file_integrity"])
    text = "\n".join(problems)
    assert "8.1.4.99" in text
    assert "ssh_brut_force" in text
    assert "file_integrity" in text  # 该挂未挂 → 提示


def test_load_rejects_broken_structure(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema: compliance.v1\nclauses: []\nmapping: {}\n", encoding="utf-8")
    with pytest.raises(ComplianceError):
        load_compliance(bad)


def test_load_rejects_unknown_schema(tmp_path: Path) -> None:
    bad = tmp_path / "old.yaml"
    bad.write_text("schema: compliance.v0\nclauses: {}\nmapping: {}\n", encoding="utf-8")
    with pytest.raises(ComplianceError):
        load_compliance(bad)


# ---------------------------------------------------------------------- 矩阵


def test_matrix_covers_five_of_eleven(cmap: ComplianceMap) -> None:
    """5/11：.1~.4 加 .7。分母 11 是标准原文的控制点数，不是 10。

    11-08 那版漏了 8.1.4.8 数据保密性、后三条各错位一格，覆盖数当时报的是 4/10。
    2026-11-21 按原文改正后分母变 11，加上 .7 得 5 —— 不是覆盖变多，是分母修对了。
    """
    matrix = build_matrix(cmap)
    assert matrix.total == 11
    assert matrix.covered_count == 5
    assert matrix.summary_line() == "覆盖 5/11 个控制点"


def test_matrix_rows_follow_numeric_order(cmap: ComplianceMap) -> None:
    """字符串排序会得到 8.1.4.1、8.1.4.10、8.1.4.2 —— 报告里看着像漏了中间几条。"""
    ids = [row.clause.id for row in build_matrix(cmap).rows]
    assert ids == [f"8.1.4.{i}" for i in range(1, 12)]


def test_every_uncovered_clause_explains_why(cmap: ComplianceMap) -> None:
    uncovered = [row.clause.id for row in build_matrix(cmap).uncovered]
    assert uncovered == ["8.1.4.5", "8.1.4.6", "8.1.4.8", "8.1.4.9", "8.1.4.10", "8.1.4.11"]
    assert all(UNCOVERED_REASONS.get(cid) for cid in uncovered)


def test_matrix_verdict_follows_severity(cmap: ComplianceMap) -> None:
    high = build_matrix(cmap, [finding("ssh_brute_force", Severity.HIGH)])
    assert high.row("8.1.4.1").verdict == "不符合"

    medium = build_matrix(cmap, [finding("ssh_root_login", Severity.MEDIUM)])
    assert medium.row("8.1.4.1").verdict == "部分符合"

    low = build_matrix(cmap, [finding("sudo_failure", Severity.LOW)])
    assert low.row("8.1.4.3").verdict == "未发现问题"  # low 不计入判定


def test_disabled_rules_do_not_count_as_coverage(cmap: ComplianceMap) -> None:
    """Web 三条默认未启用，报告不能把它们算成"已覆盖"。"""
    matrix = build_matrix(cmap, enabled_rule_ids=["ssh_brute_force"])
    assert "web_scan_detect" not in matrix.row("8.1.4.4").rules
    # ssh_brute_force 挂了 .1/.3/.4 三条，所以覆盖 3 个控制点；未启用的 web 三条不算
    assert matrix.covered_count == 3
