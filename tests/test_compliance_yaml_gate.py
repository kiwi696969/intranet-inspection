"""`rules/compliance.yaml` 的防回退校验（闸门，不是功能测试）。

**为什么单独一个文件**：2026-11-14 合并 B 的集成分支时，他包里那份 `compliance.yaml`
是更早的副本（8 条映射），而 main 在那个文件上没有新提交 —— git 判定「只有一侧变了」，
把**删除当成意图**，静默回退了 4 条映射（3 条 Web 规则 + 1 条登录爆破）。
同一次合并还回退了 9 处别的文件，全是因为这个机制。事后没有任何用例变红：
映射少 4 条，矩阵只是"覆盖变少"，而"覆盖变少"和"本来就没覆盖"在报告上完全同形。

所以这里守的不是"代码对不对"，是**这份数据文件有没有被人换回旧版本**：

1. 11 个控制点、标题逐字对齐标准（一条不齐就是换了份文件）
2. 12 条映射整份点名（多一条少一条都得先改这里）
3. 每条映射的依据（``note``）非空 —— 空依据等于"我说它对应这条"，验收时无法追问
4. 引用到的条款必须存在（拼错 ``8.1.4.11`` 不会被静默忽略）
5. 未启用的 Web 规则：映射可以有，但**不许**被算成已覆盖

用例故意写得"死板"：这里宁可每次改映射都来改一次清单，也不要它悄悄跟着文件走。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from intranet_inspection.compliance import build_matrix, load_compliance, load_rule_ids

ROOT = Path(__file__).resolve().parents[1]
COMPLIANCE = ROOT / "rules" / "compliance.yaml"
BUILTIN = ROOT / "rules" / "builtin.yaml"

#: GB/T 22239-2019 第三级「安全计算环境」的 11 个控制点，逐字抄自标准原文。
#: 顺序即标准顺序，不要按字母序改。
EXPECTED_TITLES: dict[str, str] = {
    "8.1.4.1": "身份鉴别",
    "8.1.4.2": "访问控制",
    "8.1.4.3": "安全审计",
    "8.1.4.4": "入侵防范",
    "8.1.4.5": "恶意代码防范",
    "8.1.4.6": "可信验证",
    "8.1.4.7": "数据完整性",
    "8.1.4.8": "数据保密性",
    "8.1.4.9": "数据备份恢复",
    "8.1.4.10": "剩余信息保护",
    "8.1.4.11": "个人信息保护",
}

#: 12 条映射整份点名。前 9 条对应已启用的内置规则，后 3 条是 M6 联调用的 Web 规则
#: （`builtin.yaml` 里 `enabled: false`，映射先落好，规则上线不用再改本文件）。
EXPECTED_RULES: frozenset[str] = frozenset(
    {
        "ssh_brute_force",
        "ssh_root_login",
        "sudo_failure",
        "suid_unexpected",
        "file_integrity",
        "world_writable_sensitive",
        "uid_zero_account",
        "sshd_weak_config",
        "cron_suspicious",
        "web_scan_detect",
        "web_injection",
        "web_login_bruteforce",
    }
)

#: 未启用的 Web 规则：映射存在 ≠ 已覆盖。少这条区分，报告会把"没在跑的规则"算成"已达标"。
WEB_RULES: frozenset[str] = frozenset({"web_scan_detect", "web_injection", "web_login_bruteforce"})


@pytest.fixture(scope="module")
def cmap():  # noqa: ANN201
    return load_compliance(COMPLIANCE)


def test_clause_titles_are_verbatim_from_the_standard(cmap) -> None:  # noqa: ANN001
    """11 个控制点的编号与标题**逐字**对上标准原文。

    只核 3 条（原来只核了 8.1.4.1/3/4）挡不住"换了份旧文件"：旧副本的条款元数据
    是全的，缺的是映射。反过来，换一份别人抄的模板则可能标题带"（三级）"之类的后缀。
    逐字比对是唯一能同时挡住这两种的写法。
    """
    actual = {cid: clause.title for cid, clause in cmap.clauses.items()}
    assert actual == EXPECTED_TITLES, "条款标题与标准原文不一致（或数量不对）"


def test_mapping_is_exactly_the_expected_twelve(cmap) -> None:  # noqa: ANN001
    """映射整份点名：少一条就是被旧副本覆盖了，多一条要先改这张清单。"""
    actual = set(cmap.mapping)
    missing = sorted(EXPECTED_RULES - actual)
    extra = sorted(actual - EXPECTED_RULES)
    assert not missing, f"映射被回退了，缺：{missing}"
    assert not extra, f"多出未登记的映射：{extra}（先更新 EXPECTED_RULES）"


def test_every_mapping_has_clauses_and_a_reason(cmap) -> None:  # noqa: ANN001
    """每条映射都要有条款号**和依据**。

    ``note`` 为空意味着"我说它对应这条"没有任何可追问的内容 —— 等保验收看的就是依据，
    报告里那栏空着比挂错更难看。
    """
    problems: list[str] = []
    for rule_id, entry in cmap.mapping.items():
        if not entry.clauses:
            problems.append(f"{rule_id}: 缺条款号")
        if not entry.note.strip():
            problems.append(f"{rule_id}: 缺依据（note 为空）")
    assert not problems, problems


def test_mapping_only_references_existing_clauses(cmap) -> None:  # noqa: ANN001
    """映射里引用的条款号必须真的存在。

    拼成 ``8.1.4.12``（超出 8.1.4 的 11 个控制点）不会报错，只会让这条规则**静默丢掉一整条归属** ——
    矩阵少一格，而"少一格"和"本来没覆盖"同形。
    """
    known = set(cmap.clauses)
    dangling = {
        rule_id: [cid for cid in entry.clauses if cid not in known]
        for rule_id, entry in cmap.mapping.items()
    }
    dangling = {rid: bad for rid, bad in dangling.items() if bad}
    assert not dangling, f"映射引用了不存在的条款：{dangling}"


def test_mapping_keys_match_builtin_rule_ids(cmap) -> None:  # noqa: ANN001
    """映射键必须与 `builtin.yaml` 的 ``rules[].id`` 逐字一致（双向）。"""
    assert cmap.validate(load_rule_ids(BUILTIN)) == []


def test_disabled_web_rules_do_not_count_as_coverage(cmap) -> None:  # noqa: ANN001
    """3 条 Web 规则默认未启用 → 不许出现在覆盖矩阵的"已覆盖"里。

    ``build_matrix(..., enabled_rule_ids=...)`` 是唯一口径：映射里有它，
    但它没在跑，就不算覆盖。把没跑的规则算成达标，是最容易被追问的那种虚高。
    """
    all_rules = set(load_rule_ids(BUILTIN))
    enabled = sorted(all_rules - WEB_RULES)
    matrix = build_matrix(cmap, enabled_rule_ids=enabled)

    covered_rules = {rid for row in matrix.rows for rid in row.rules if rid in WEB_RULES}
    assert not covered_rules, f"未启用的 Web 规则被算成覆盖了：{sorted(covered_rules)}"

    # 反向：把这 3 条打开，它们该立刻在矩阵里出现 —— 证明"没算"是因为没启用，
    # 不是因为映射被吃掉了（那才是上面那条用例要抓的）。
    full = build_matrix(cmap, enabled_rule_ids=sorted(all_rules))
    now_covered = {rid for row in full.rows for rid in row.rules}
    assert WEB_RULES & now_covered, "启用后仍不进矩阵：映射真的丢了"


def test_file_is_not_the_stale_copy() -> None:
    """兜底体量校验：正确版本 12 条映射约 10 KB，旧副本 8 条约 6 KB。

    这条看着像"魔法数字"，但它挡的是**真实发生过**的事：一份更早的副本被合进来，
    而所有语义断言都还能过（因为旧副本本身是合法的）。体量差 40% 是它唯一的破绽。
    """
    size = COMPLIANCE.stat().st_size
    assert size > 9_000, f"compliance.yaml 只有 {size} B，疑似旧副本（11 个控制点的正确版本约 11.7 KB）"
