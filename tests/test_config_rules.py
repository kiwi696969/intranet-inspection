"""规则加载：同 id 覆盖、overrides 合并、开关名单、等保映射注入。

这一层的风险集中在"改了没生效"：
- 两个规则文件写了同一个 id → 后者默默覆盖前者
- overrides 里键名拼错 → 阈值没改，但没人知道
- enabled/disabled 写了不存在的规则 → 名单看着生效了，其实没这条规则

所以每个用例都断言"**既**得到正确结果，**又**留下一条能看见的提示"。
"""

from __future__ import annotations

import pytest

from intranet_inspection.config.errors import ConfigError
from intranet_inspection.config.rules import RuleSet, load_rules

BUILTIN_TWO = """
schema: rule.v1
rules:
  - id: ssh_brute_force
    name: SSH 暴力破解
    level: high
    checker: ssh_brute_force
    params:
      source: auth
      failed_attempts: 10
      window_minutes: 5
  - id: ssh_root_login
    name: root 登录
    level: medium
    checker: log_pattern
    params:
      source: auth
      pattern: 'Accepted .* for root'
    enabled: false
"""

SECOND_FILE = """
schema: rule.v1
rules:
  - id: ssh_brute_force
    name: SSH 暴力破解（现场调优版）
    level: high
    checker: ssh_brute_force
    params:
      failed_attempts: 5
"""

COMPLIANCE = """
schema: compliance.v1
standard: GB/T 22239-2019
level: 第三级
clauses:
  "8.1.4.1":
    title: 身份鉴别
  "8.1.4.3":
    title: 安全审计
  "8.1.4.9":
    title: 数据备份恢复
mapping:
  ssh_brute_force:
    clauses: ["8.1.4.1", "8.1.4.3"]
    note: 登录失败处理 + 审计记录
"""


def _load(config_factory, files, **kwargs) -> RuleSet:
    """在同一个临时目录里造若干规则文件并按序加载。"""
    paths: list[str] = []
    base = None
    for name, text in files.items():
        base = config_factory(text, name=name).parent
        paths.append(name)
    if base is None:
        base = config_factory("", name="_base.yaml").parent
    return load_rules(paths, base_dir=base, **kwargs)


# ---------------------------------------------------------------- 基本加载
def test_loads_rules_and_skips_disabled(config_factory):
    rules = _load(config_factory, {"builtin.yaml": BUILTIN_TWO})
    assert set(rules.rules) == {"ssh_brute_force", "ssh_root_login"}
    assert [r.id for r in rules.active] == ["ssh_brute_force"]
    assert rules.excluded["ssh_root_login"] == "规则文件里 enabled: false"


def test_rule_keeps_source_file_and_line(config_factory):
    rules = _load(config_factory, {"builtin.yaml": BUILTIN_TWO})
    rule = rules.get("ssh_brute_force")
    assert rule is not None
    assert rule.source_file.endswith("builtin.yaml")
    assert rule.source_line == 3


# ---------------------------------------------------------------- 同 id 覆盖
def test_same_id_later_wins_and_warns(config_factory):
    """静默覆盖是最难查的一类：改了没生效，找不到原因。"""
    rules = _load(
        config_factory,
        {"builtin.yaml": BUILTIN_TWO, "site.yaml": SECOND_FILE},
    )
    assert rules.get("ssh_brute_force").params["failed_attempts"] == 5
    assert rules.get("ssh_brute_force").name == "SSH 暴力破解（现场调优版）"
    assert any("重复" in w and "覆盖" in w for w in rules.warnings)


# ---------------------------------------------------------------- overrides
def test_overrides_merge_only_named_keys(config_factory):
    base = config_factory(BUILTIN_TWO, name="builtin.yaml")
    rules = load_rules(
        ["builtin.yaml"],
        base_dir=base.parent,
        overrides={"ssh_brute_force": {"params": {"failed_attempts": 3}}},
    )
    params = rules.get("ssh_brute_force").params
    assert params["failed_attempts"] == 3
    assert params["window_minutes"] == 5     # 未提及的键必须沿用规则文件
    assert params["source"] == "auth"


def test_overrides_nested_dict_is_merged(config_factory):
    text = """
    schema: rule.v1
    rules:
      - id: sshd_weak_config
        name: SSH 危险配置
        level: medium
        checker: config_audit
        params:
          deny:
            PermitRootLogin: ["yes"]
            PermitEmptyPasswords: ["yes"]
    """
    base = config_factory(text, name="builtin.yaml")
    rules = load_rules(
        ["builtin.yaml"],
        base_dir=base.parent,
        overrides={"sshd_weak_config": {"params": {"deny": {"PermitRootLogin": []}}}},
    )
    deny = rules.get("sshd_weak_config").params["deny"]
    assert deny["PermitRootLogin"] == []
    assert deny["PermitEmptyPasswords"] == ["yes"]


def test_overrides_can_change_level(config_factory):
    base = config_factory(BUILTIN_TWO, name="builtin.yaml")
    rules = load_rules(
        ["builtin.yaml"], base_dir=base.parent, overrides={"ssh_root_login": {"level": "high"}}
    )
    assert rules.get("ssh_root_login").level == "high"


def test_overrides_unknown_key_is_error(config_factory):
    base = config_factory(BUILTIN_TWO, name="builtin.yaml")
    with pytest.raises(ConfigError) as exc:
        load_rules(
            ["builtin.yaml"],
            base_dir=base.parent,
            overrides={"ssh_brute_force": {"param": {"failed_attempts": 3}}},
        )
    assert "param" in exc.value.to_text()


def test_overrides_unknown_rule_warns(config_factory):
    base = config_factory(BUILTIN_TWO, name="builtin.yaml")
    rules = load_rules(
        ["builtin.yaml"],
        base_dir=base.parent,
        overrides={"ssh_bruteforce": {"params": {"failed_attempts": 3}}},
    )
    assert any("不存在" in w for w in rules.warnings)


def test_overrides_new_param_key_warns(config_factory):
    """新增键通常是拼写错误（failed_attempt 少了 s），必须提醒。"""
    base = config_factory(BUILTIN_TWO, name="builtin.yaml")
    rules = load_rules(
        ["builtin.yaml"],
        base_dir=base.parent,
        overrides={"ssh_brute_force": {"params": {"failed_attempt": 3}}},
    )
    assert any("failed_attempt" in w and "拼写" in w for w in rules.warnings)


# ---------------------------------------------------------------- 开关名单
def test_disabled_beats_enabled(config_factory):
    base = config_factory(BUILTIN_TWO, name="builtin.yaml")
    rules = load_rules(
        ["builtin.yaml"],
        base_dir=base.parent,
        enabled=["ssh_brute_force", "ssh_root_login"],
        disabled=["ssh_brute_force"],
    )
    assert rules.excluded["ssh_brute_force"] == "主配置 rules.disabled"
    assert rules.active == []
    assert any("同时出现在" in w for w in rules.warnings)


def test_enabled_list_limits_active_rules(config_factory):
    base = config_factory(BUILTIN_TWO, name="builtin.yaml")
    rules = load_rules(["builtin.yaml"], base_dir=base.parent, enabled=["ssh_root_login"])
    # 名单外的不跑；名单内的仍受规则文件 enabled: false 约束
    assert rules.excluded["ssh_brute_force"] == "不在主配置 rules.enabled 名单内"


def test_unknown_id_in_switches_warns(config_factory):
    base = config_factory(BUILTIN_TWO, name="builtin.yaml")
    rules = load_rules(["builtin.yaml"], base_dir=base.parent, disabled=["nope_rule"])
    assert any("nope_rule" in w for w in rules.warnings)


# ---------------------------------------------------------------- 等保映射
def test_compliance_schema_is_loaded_from_same_file_list(config_factory):
    rules = _load(
        config_factory, {"builtin.yaml": BUILTIN_TWO, "compliance.yaml": COMPLIANCE}
    )
    assert rules.clauses["8.1.4.1"]["title"] == "身份鉴别"
    assert rules.compliance_for("ssh_brute_force") == ["8.1.4.1", "8.1.4.3"]
    assert rules.get("ssh_brute_force").compliance == ("8.1.4.1", "8.1.4.3")


def test_uncovered_clauses_are_reported(config_factory):
    """答辩时要说清"本期没覆盖哪些条款"，这个清单就是依据。"""
    rules = _load(
        config_factory, {"builtin.yaml": BUILTIN_TWO, "compliance.yaml": COMPLIANCE}
    )
    assert rules.uncovered_clauses() == ["8.1.4.9"]


def test_rule_without_mapping_has_empty_compliance(config_factory):
    rules = _load(
        config_factory, {"builtin.yaml": BUILTIN_TWO, "compliance.yaml": COMPLIANCE}
    )
    assert rules.compliance_for("ssh_root_login") == []


# ---------------------------------------------------------------- 报错
def test_unknown_schema_is_error(config_factory):
    base = config_factory("schema: rule.v2\nrules: []\n", name="bad.yaml")
    with pytest.raises(ConfigError) as exc:
        load_rules(["bad.yaml"], base_dir=base.parent)
    text = exc.value.to_text()
    assert "rule.v2" in text
    assert "rule.v1" in text


def test_missing_rules_file_is_error(config_factory):
    base = config_factory("", name="_base.yaml")
    with pytest.raises(ConfigError) as exc:
        load_rules(["nope.yaml"], base_dir=base.parent)
    assert "不存在" in exc.value.to_text()


def test_rule_unknown_key_is_error(config_factory):
    base = config_factory(
        """
        schema: rule.v1
        rules:
          - id: r1
            name: 规则
            level: low
            checker: demo
            threshhold: 5
        """,
        name="bad.yaml",
    )
    with pytest.raises(ConfigError) as exc:
        load_rules(["bad.yaml"], base_dir=base.parent)
    assert "threshhold" in exc.value.to_text()


def test_rule_bad_level_is_error(config_factory):
    base = config_factory(
        """
        schema: rule.v1
        rules:
          - id: r1
            name: 规则
            level: critical
            checker: demo
        """,
        name="bad.yaml",
    )
    with pytest.raises(ConfigError) as exc:
        load_rules(["bad.yaml"], base_dir=base.parent)
    assert "critical" in exc.value.to_text()


def test_missing_rules_list_is_error(config_factory):
    base = config_factory("schema: rule.v1\n", name="bad.yaml")
    with pytest.raises(ConfigError) as exc:
        load_rules(["bad.yaml"], base_dir=base.parent)
    assert "rules 列表" in exc.value.to_text()


def test_empty_rule_set_warns(config_factory):
    rules = load_rules([], base_dir=config_factory("", name="_base.yaml").parent)
    assert rules.rules == {}
    assert any("不会产出任何告警" in w for w in rules.warnings)


def test_statistics_shape(config_factory):
    rules = _load(config_factory, {"builtin.yaml": BUILTIN_TWO})
    stats = rules.statistics()
    assert stats["total"] == 2
    assert stats["active"] == 1
    assert stats["excluded"] == 1


#: 注意：这里**故意用一个不存在于代码里的 checker 名**。
#: 早先用的是 `suid_scan` —— 它在 M6 已实现，于是这条用例变成了"已实现的 checker
#: 必须被报未实现"，属于测试自身过期。要测"未实现要出声"，就得用真不存在的名字。
UNIMPLEMENTED_CHECKER = """
schema: rule.v1
rules:
  - id: not_implemented_rule
    name: 尚未实现的检查项
    level: high
    checker: not_implemented_checker
    params: {}
"""


def test_unimplemented_checker_warns(config_factory):
    """规则引用了没实现的 checker 必须出声。

    静默不执行的表现是"报告里没有这一项"，运维会读成"没问题" ——
    与"配置写错键名静默失效"是同一类危险。
    """
    rules = _load(config_factory, {"builtin.yaml": UNIMPLEMENTED_CHECKER})
    hit = [w for w in rules.warnings if "not_implemented_checker" in w]
    assert hit, rules.warnings
    assert "尚未实现" in hit[0]
    assert "not_implemented_rule" in hit[0]


def test_unimplemented_checker_silent_when_disabled(config_factory):
    """规则被关掉时不提醒：它本来就不执行，提醒只是噪音。"""
    rules = _load(
        config_factory,
        {"builtin.yaml": UNIMPLEMENTED_CHECKER},
        disabled=["suid_unexpected"],
    )
    assert not [w for w in rules.warnings if "suid_scan" in w]


def test_implemented_checker_does_not_warn(config_factory):
    """反例：已实现的 checker 不能误报，否则提示会被刷成噪音。"""
    rules = _load(config_factory, {"builtin.yaml": BUILTIN_TWO})
    assert not [w for w in rules.warnings if "尚未实现" in w]


# ---------------------------------------------------------------- expect_hits
EXPECT_HITS = """
schema: rule.v1
rules:
  - id: sudo_failure
    name: sudo 鉴权失败
    level: low
    checker: log_pattern
    expect_hits: 0
    params:
      source: auth
      threshold: 5
  - id: ssh_brute_force
    name: SSH 暴力破解
    level: high
    checker: ssh_brute_force
    params: {}
"""


def test_expect_hits_is_loaded(config_factory):
    """期望条数要能被读出来并序列化。

    自检工具只能证明「checker 跑起来了」，证明不了「结论对」：
    `sudo_failure` 阈值 5、样本里 3 次失败，错误的实现照样打印「命中 1 条」。
    带上期望值，才有东西去卡这种"看起来跑通了"。
    """
    rules = _load(config_factory, {"builtin.yaml": EXPECT_HITS})
    assert rules.get("sudo_failure").expect_hits == 0
    assert rules.get("sudo_failure").to_dict()["expect_hits"] == 0


def test_expect_hits_absent_means_no_assertion(config_factory):
    """不填 = 不校验，不能默认成 0 —— 那等于替所有规则断言"应该没结果"。"""
    rules = _load(config_factory, {"builtin.yaml": EXPECT_HITS})
    assert rules.get("ssh_brute_force").expect_hits is None


@pytest.mark.parametrize("bad", ["-1", "true", "1.5", "many"])
def test_expect_hits_must_be_non_negative_int(config_factory, bad):
    """`true` 会被 Python 当成 1，自检从此永远通过 —— 宁可不填也不猜。"""
    base = config_factory(
        f"""
        schema: rule.v1
        rules:
          - id: r1
            name: 规则
            level: low
            checker: demo
            expect_hits: {bad}
        """,
        name="bad.yaml",
    )
    with pytest.raises(ConfigError) as exc:
        load_rules(["bad.yaml"], base_dir=base.parent)
    assert "expect_hits" in exc.value.to_text()


# ---------------------------------------------------------------- 重建不丢字段
def test_overrides_keep_expect_hits_and_declared_flag(config_factory):
    """overrides 走的是"重建 RuleDef"，手抄字段时会静默丢数据。

    `expect_hits` 丢了 → 自检从"有断言"退回"没断言"；`level_declared` 丢了 →
    引擎那边不再提示"你配的 level 不生效"。两个都是看起来一切正常的丢失。
    """
    text = """
    schema: rule.v1
    rules:
      - id: sudo_failure
        name: sudo 鉴权失败
        level: low
        checker: log_pattern
        expect_hits: 0
        params:
          source: auth
          threshold: 5
    """
    rules = _load(
        config_factory,
        {"builtin.yaml": text},
        overrides={"sudo_failure": {"params": {"threshold": 3}}},
    )
    rule = rules.get("sudo_failure")
    assert rule.params["threshold"] == 3
    assert rule.expect_hits == 0
    assert rule.level_declared is True


def test_compliance_injection_keeps_expect_hits(config_factory):
    """等保映射那一步也会重建 RuleDef，且对每条映射过的规则都走一遍。"""
    text = """
    schema: rule.v1
    rules:
      - id: ssh_brute_force
        name: SSH 暴力破解
        level: high
        checker: ssh_brute_force
        expect_hits: 1
        params:
          source: auth
    """
    rules = _load(config_factory, {"builtin.yaml": text, "compliance.yaml": COMPLIANCE})
    rule = rules.get("ssh_brute_force")
    assert rule.compliance == ("8.1.4.1", "8.1.4.3")
    assert rule.expect_hits == 1


def test_overrides_level_marks_it_declared(config_factory):
    """主配置里调了 level 也算"显式配置过"：checker 吃不到时要出声。"""
    rules = _load(
        config_factory,
        {"builtin.yaml": BUILTIN_TWO},
        overrides={"ssh_brute_force": {"level": "low"}},
    )
    rule = rules.get("ssh_brute_force")
    assert rule.level == "low"
    assert rule.level_declared is True


def test_builtin_yaml_really_has_expect_hits():
    """内置规则文件必须真的带期望值 —— 这条防的是"字段有了但一个也没填"。"""
    from pathlib import Path

    rules_path = Path(__file__).resolve().parent.parent / "rules"
    rules = load_rules(["builtin.yaml", "compliance.yaml"], base_dir=rules_path)
    pinned = {rid: r.expect_hits for rid, r in rules.rules.items() if r.expect_hits is not None}
    assert pinned, "builtin.yaml 里一条 expect_hits 都没有，自检形同虚设"
    # 日志类 6 条输入是逐字节固定的 fixture，必须全部钉死
    for rid in (
        "ssh_brute_force",
        "ssh_root_login",
        "sudo_failure",
        "web_scan_detect",
        "web_injection",
        "web_login_bruteforce",
    ):
        assert rid in pinned, f"{rid} 没填 expect_hits"
