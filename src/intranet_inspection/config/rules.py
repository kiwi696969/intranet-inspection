"""规则加载 —— 契约 §5.1 的实现。

三条硬约定都在这里落地：

1. **加载顺序即优先级**：同 ``id`` 的规则后者覆盖前者，**且必须记一条 warning**。
   规则被静默覆盖后排查极痛苦：改了没生效，找不到原因，最后怀疑框架有 bug。
2. **相对路径基准是配置文件所在目录**，不是进程 CWD。
3. ``rules/`` 本身要纳入哈希基线 —— 这条由 engine 层负责，本模块只保证路径可复现。

另外顺手做一件契约没写但绕不开的事：``compliance.yaml`` 与 ``builtin.yaml``
混在同一个 ``rules.files`` 清单里（示例配置就是这么配的），两者的顶层 schema
完全不同。所以这里按 ``schema:`` 字段分流，而不是"给每个文件配一个类型"——
后者会让现场多一个必填字段，且写错了才发现。
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Mapping, Sequence

from .errors import ConfigError, ConfigIssue, warning_text
from .yamlio import YamlDocument, load_yaml_document, merge_dict

RULE_SCHEMA = "rule.v1"
COMPLIANCE_SCHEMA = "compliance.v1"

#: Finding.level 的取值（与 models.Severity 保持一致，这里用字符串避免跨层依赖）
LEVELS: tuple[str, ...] = ("high", "medium", "low", "info")

#: 一条规则允许出现的键。多写一个键就报错：规则文件是检测逻辑，写错的键
#: （``threshhold``）被静默忽略，症状是"阈值怎么调都没用"。
RULE_KEYS: frozenset[str] = frozenset(
    {"id", "name", "enabled", "level", "checker", "params", "description", "expect_hits"}
)

#: overrides 一项允许覆盖的键。契约只要求 params；level / enabled 是放宽项 ——
#: 现场临时调级（把某条从 high 降成 low）比改规则文件安全得多。
OVERRIDE_KEYS: frozenset[str] = frozenset({"params", "level", "enabled"})


@dataclass(frozen=True)
class RuleDef:
    """一条检测规则。由规则文件定义，主配置只能覆盖不能新增。"""

    id: str
    name: str
    level: str
    checker: str
    params: dict[str, Any] = field(default_factory=dict)
    enabled: bool = True
    description: str = ""
    #: 该规则在**标准样本**上应该产出几条结论。``None`` = 不校验。
    #:
    #: 存在的理由：自检工具只能证明「checker 跑起来了」，证明不了「结论对」。
    #: ``sudo_failure`` 阈值是 5、样本里只有 3 次失败，错误的实现照样打印
    #: 「命中 1 条」，看起来一切正常。填了期望值才能把"该报的报"和"该静默的
    #: 静默"一起守住 —— 反过来，多数规则的期望值是 0，正好卡住误报。
    #: 只在样本固定的自检里生效，运行时不参与判断（生产数据不该有期望条数）。
    expect_hits: int | None = None
    #: ``level`` 是不是**有人显式写过**（规则文件里写了，或主配置 overrides 改过）。
    #:
    #: 引擎注入 ``level`` 时按 checker 的 params 字段过滤，6 个文件/配置类 checker
    #: 的等级由代码决定、没有这个字段 —— 于是"站点把 level 改成 low"会被静默丢弃。
    #: 光看 ``level`` 分不清"默认 medium"和"用户特意写成 medium"，所以单独记一笔，
    #: 只在**显式配置过**时才发告警，不制造噪音。
    level_declared: bool = False
    source_file: str = ""
    source_line: int | None = None
    #: 等保条款 ID，来自 compliance.yaml 的 mapping（C 独占维护）
    compliance: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "level": self.level,
            "checker": self.checker,
            "params": self.params,
            "enabled": self.enabled,
            "description": self.description,
            "expect_hits": self.expect_hits,
            "level_declared": self.level_declared,
            "source_file": self.source_file,
            "compliance": list(self.compliance),
        }


@dataclass
class RuleSet:
    """全部规则 + 等保映射 + 加载过程中的告警。"""

    rules: dict[str, RuleDef] = field(default_factory=dict)
    clauses: dict[str, dict[str, Any]] = field(default_factory=dict)
    mapping: dict[str, dict[str, Any]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    #: 未启用的规则 → 原因。报告里要能解释"为什么这条没跑"。
    excluded: dict[str, str] = field(default_factory=dict)

    # ---------------------------------------------------------------- 查询
    def get(self, rule_id: str) -> RuleDef | None:
        return self.rules.get(rule_id)

    @property
    def active(self) -> list[RuleDef]:
        return [
            rule
            for rule_id, rule in self.rules.items()
            if rule_id not in self.excluded and rule.enabled
        ]

    def active_ids(self) -> list[str]:
        return [rule.id for rule in self.active]

    def compliance_for(self, rule_id: str) -> list[str]:
        """规则 → 等保条款 ID。找不到映射返回空列表（未覆盖，不是错误）。"""
        entry = self.mapping.get(rule_id) or {}
        clauses = entry.get("clauses") or []
        return [str(c) for c in clauses]

    def uncovered_clauses(self) -> list[str]:
        """一条规则都没映射到的条款。答辩时要能说清"本期没覆盖哪些"。"""
        covered = {c for entry in self.mapping.values() for c in (entry.get("clauses") or [])}
        return sorted(set(self.clauses) - covered)

    def statistics(self) -> dict[str, Any]:
        return {
            "files": len(self.files),
            "total": len(self.rules),
            "active": len(self.active),
            "excluded": len(self.excluded),
            "clauses": len(self.clauses),
            "uncovered_clauses": self.uncovered_clauses(),
            "warnings": len(self.warnings),
        }


# ---------------------------------------------------------------- 内部：分节校验
def _check_mapping(
    doc: YamlDocument, value: Any, loc: Sequence[Any], *, what: str
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(
            [
                doc.issue(
                    f"{what} 必须是映射（key: value），收到 {type(value).__name__}",
                    loc=loc,
                    expected=f"{what} 形如 - id: ... 的映射",
                )
            ],
            title="规则文件格式错误",
        )
    return value


def _parse_rule(doc: YamlDocument, item: Any, index: int) -> RuleDef:
    loc = ("rules", index)
    data = _check_mapping(doc, item, loc, what="规则项")

    issues: list[ConfigIssue] = []
    unknown = set(data) - RULE_KEYS
    for key in sorted(unknown):
        issues.append(
            doc.issue(
                f"规则里出现未知键 {key!r}",
                loc=loc + (key,),
                expected=" / ".join(sorted(RULE_KEYS)),
                hint="未知键会被静默忽略，症状是「这个参数怎么调都没用」",
            )
        )

    rule_id = data.get("id")
    if not isinstance(rule_id, str) or not rule_id.strip():
        issues.append(
            doc.issue(
                "规则缺少 id",
                loc=loc,
                expected="非空字符串，与主配置 rules.enabled / overrides 里的名字一致",
            )
        )
        rule_id = f"<第 {index} 项>"

    level = data.get("level", "medium")
    if level not in LEVELS:
        issues.append(
            doc.issue(
                f"规则 {rule_id} 的 level 取值非法：{level!r}",
                loc=loc + ("level",),
                expected=" / ".join(LEVELS),
            )
        )

    checker = data.get("checker")
    if not isinstance(checker, str) or not checker.strip():
        issues.append(
            doc.issue(
                f"规则 {rule_id} 缺少 checker",
                loc=loc + ("checker",),
                expected="已注册的 checker id（见 inspect checkers）",
            )
        )

    params = data.get("params", {})
    if params is None:
        params = {}
    if not isinstance(params, dict):
        issues.append(
            doc.issue(
                f"规则 {rule_id} 的 params 必须是映射",
                loc=loc + ("params",),
                expected="params: {键: 值}；缺参数时 checker 会在 run() 开头报缺哪个键",
            )
        )
        params = {}

    expect_hits = data.get("expect_hits")
    if expect_hits is not None and (
        isinstance(expect_hits, bool)  # bool 是 int 的子类，True 会被当成 1
        or not isinstance(expect_hits, int)
        or expect_hits < 0
    ):
        issues.append(
            doc.issue(
                f"规则 {rule_id} 的 expect_hits 必须是非负整数，收到 {expect_hits!r}",
                loc=loc + ("expect_hits",),
                expected="0 / 1 / 3 …（该规则在标准样本上应有的结论条数）；不需要校验就整条删掉",
                hint="写成 true/false 会被当成 1/0，自检从此永远通过 —— 宁可不填",
            )
        )
        expect_hits = None

    if issues:
        raise ConfigError(issues, title="规则定义校验失败")

    return RuleDef(
        id=rule_id.strip(),
        name=str(data.get("name") or rule_id),
        level=str(level),
        checker=str(checker),
        params=dict(params),
        enabled=bool(data.get("enabled", True)),
        description=str(data.get("description") or ""),
        expect_hits=expect_hits,
        level_declared="level" in data,
        source_file=doc.name,
        source_line=doc.line_of(loc + ("id",)),
    )


def _parse_compliance(doc: YamlDocument) -> tuple[dict[str, Any], dict[str, Any]]:
    data = doc.data
    clauses = data.get("clauses") or {}
    mapping = data.get("mapping") or {}
    if not isinstance(clauses, dict):
        raise ConfigError.single(
            "compliance 文件的 clauses 必须是映射（编号 → 条款元数据）",
            title="等保映射文件格式错误",
            file=doc.name,
            line=doc.line_of(("clauses",)),
            expected="clauses: {'8.1.4.1': {title: ..., summary: ...}}",
        )
    if not isinstance(mapping, dict):
        raise ConfigError.single(
            "compliance 文件的 mapping 必须是映射（规则 id → {clauses: [...]}）",
            title="等保映射文件格式错误",
            file=doc.name,
            line=doc.line_of(("mapping",)),
            expected="mapping: {ssh_brute_force: {clauses: ['8.1.4.1']}}",
        )
    return dict(clauses), dict(mapping)


# ---------------------------------------------------------------- 内部：覆盖与开关
def _apply_overrides(
    rules: dict[str, RuleDef],
    overrides: Mapping[str, Any],
    *,
    config_doc: YamlDocument | None,
    warnings: list[str],
) -> None:
    for rule_id, patch in overrides.items():
        base = ("rules", "overrides", rule_id)
        rule = rules.get(rule_id)
        if rule is None:
            warnings.append(
                warning_text(
                    f"rules.overrides 里的 {rule_id!r} 在规则文件中不存在，已忽略",
                    file=config_doc.name if config_doc else None,
                    line=config_doc.line_of(base) if config_doc else None,
                )
            )
            continue
        if not isinstance(patch, dict):
            raise ConfigError.single(
                f"rules.overrides.{rule_id} 必须是映射",
                file=config_doc.name if config_doc else None,
                line=config_doc.line_of(base) if config_doc else None,
                field_path=f"rules.overrides.{rule_id}",
                expected="params: {键: 值}，可选 level / enabled",
            )

        issues: list[ConfigIssue] = []
        for key in sorted(set(patch) - OVERRIDE_KEYS):
            issue = ConfigIssue(
                message=f"overrides.{rule_id} 里出现未知键 {key!r}",
                expected=" / ".join(sorted(OVERRIDE_KEYS)),
                hint="契约只允许覆盖 params；level / enabled 为放宽项。"
                     "其它键请改规则文件，改完走全员评审",
            )
            if config_doc:
                issue = config_doc.issue(
                    f"overrides.{rule_id} 里出现未知键 {key!r}",
                    loc=base + (key,),
                    expected=" / ".join(sorted(OVERRIDE_KEYS)),
                    hint="契约只允许覆盖 params；level / enabled 为放宽项。"
                         "其它键请改规则文件，改完走全员评审",
                )
            issues.append(issue)

        params_patch = patch.get("params")
        if params_patch is not None and not isinstance(params_patch, dict):
            issues.append(
                ConfigIssue(
                    message=f"overrides.{rule_id}.params 必须是映射",
                    expected="params: {键: 值}",
                    hint="只想改一个阈值也要写成 params: {failed_attempts: 5}",
                )
            )

        new_level = patch.get("level", rule.level)
        if new_level not in LEVELS:
            issues.append(
                ConfigIssue(
                    message=f"overrides.{rule_id}.level 取值非法：{new_level!r}",
                    expected=" / ".join(LEVELS),
                )
            )

        if issues:
            raise ConfigError(issues, title="规则覆盖配置错误")

        merged_params = merge_dict(rule.params, params_patch or {})
        for key in (params_patch or {}):
            if key not in rule.params:
                warnings.append(
                    warning_text(
                        f"overrides.{rule_id}.params.{key} 在规则里原本不存在（新增键），"
                        "若目标是改阈值请核对键名拼写",
                        file=config_doc.name if config_doc else None,
                        line=config_doc.line_of(base + ("params", key)) if config_doc else None,
                    )
                )

        # 用 replace 而不是手抄字段：手抄漏一个字段就是静默丢数据
        # （`expect_hits` 就这样被 override 抹成过 None，自检从"有断言"退回"没断言"）
        rules[rule_id] = replace(
            rule,
            level=str(new_level),
            params=merged_params,
            enabled=bool(patch.get("enabled", rule.enabled)),
            level_declared=rule.level_declared or "level" in patch,
        )


def _apply_switches(
    rules: dict[str, RuleDef],
    *,
    enabled: Sequence[str],
    disabled: Sequence[str],
    warnings: list[str],
) -> dict[str, str]:
    """主配置的 enabled / disabled 名单 → 未启用规则的原因。"""
    excluded: dict[str, str] = {}
    wanted = list(dict.fromkeys(enabled))
    blocked = list(dict.fromkeys(disabled))

    for rule_id in wanted:
        if rule_id not in rules:
            warnings.append(f"rules.enabled 里的 {rule_id!r} 在规则文件中不存在，已忽略")
    for rule_id in blocked:
        if rule_id not in rules:
            warnings.append(f"rules.disabled 里的 {rule_id!r} 在规则文件中不存在，已忽略")

    both = [rid for rid in wanted if rid in blocked]
    for rule_id in both:
        warnings.append(
            f"规则 {rule_id!r} 同时出现在 rules.enabled 与 rules.disabled，按 disabled 处理"
        )

    for rule_id, rule in rules.items():
        if rule_id in blocked:
            excluded[rule_id] = "主配置 rules.disabled"
        elif wanted and rule_id not in wanted:
            excluded[rule_id] = "不在主配置 rules.enabled 名单内"
        elif not rule.enabled:
            excluded[rule_id] = "规则文件里 enabled: false"
    return excluded


def _warn_unimplemented_checkers(
    rules: Mapping[str, RuleDef],
    excluded: Mapping[str, str],
    warnings: list[str],
) -> None:
    """规则引用的 checker 是否真的注册过（B 的交接口径第 8 条）。

    ``rules[].checker`` 写错、或写了还没实现的检查项时，不会有任何报错 ——
    只是这条规则永远不执行，报告上表现为"没发现问题"。**这比抛异常危险得多**：
    "0 条高危"会被读成"很安全"。所以这里出声。

    按 warning 而不是 error：M4/M5 期间规则清单先于实现落地是正常节奏
    （suid_scan / perm_scan / passwd_audit / config_audit / cron_scan 尚未实现），
    但必须让人看见"这 4 条现在跑不了"。未启用的规则不提醒，它们本来就不执行。
    """
    try:
        from .. import checks  # noqa: F401  导入即触发 @register 自动发现
        from .. import registry
    except Exception:  # pragma: no cover - 装了配置层但没装检查项时不能阻塞校验
        return

    known = set(registry.ids())
    missing: dict[str, list[str]] = {}
    for rule_id, rule in rules.items():
        if rule_id in excluded or rule.checker in known:
            continue
        missing.setdefault(rule.checker, []).append(rule_id)
    for checker, rule_ids in sorted(missing.items()):
        warnings.append(
            f"规则 {', '.join(sorted(rule_ids))} 引用的 checker {checker!r} 尚未实现，"
            f"本轮不会执行（这 {len(rule_ids)} 条规则的结论为空，不代表没有问题）"
        )


# ---------------------------------------------------------------- 对外入口
def load_rules(
    files: Sequence[str],
    *,
    base_dir: str | Path,
    overrides: Mapping[str, Any] | None = None,
    enabled: Sequence[str] = (),
    disabled: Sequence[str] = (),
    config_doc: YamlDocument | None = None,
) -> RuleSet:
    """按序加载规则文件并应用主配置的开关与覆盖。

    ``base_dir`` 是**主配置文件所在目录** —— 相对路径基准，不是 CWD（契约 §5.1）。
    """
    base = Path(base_dir)
    rule_set = RuleSet()

    for raw_path in files:
        path = Path(raw_path)
        if not path.is_absolute():
            path = (base / path).resolve()
        doc = load_yaml_document(path)
        rule_set.files.append(doc.name)

        schema = doc.data.get("schema")
        if schema == COMPLIANCE_SCHEMA:
            clauses, mapping = _parse_compliance(doc)
            for clause_id, meta in clauses.items():
                if clause_id in rule_set.clauses:
                    rule_set.warnings.append(
                        warning_text(
                            f"等保条款 {clause_id} 在多个 compliance 文件里重复定义，后者覆盖前者",
                            file=doc.name,
                            line=doc.line_of(("clauses", clause_id)),
                        )
                    )
                rule_set.clauses[str(clause_id)] = dict(meta) if isinstance(meta, dict) else {"title": str(meta)}
            for rule_id, entry in mapping.items():
                if rule_id in rule_set.mapping:
                    rule_set.warnings.append(
                        warning_text(
                            f"规则 {rule_id!r} 的等保映射重复定义，后者覆盖前者",
                            file=doc.name,
                            line=doc.line_of(("mapping", rule_id)),
                        )
                    )
                rule_set.mapping[str(rule_id)] = dict(entry) if isinstance(entry, dict) else {}
            continue

        if schema != RULE_SCHEMA:
            raise ConfigError.single(
                f"规则文件的 schema 取值非法：{schema!r}",
                title="规则文件格式错误",
                file=doc.name,
                line=doc.line_of(("schema",)),
                expected=f"{RULE_SCHEMA}（检测规则）或 {COMPLIANCE_SCHEMA}（等保映射）",
                hint="rules.files 里的每个文件都必须声明 schema，否则无法判断该按哪种结构解析",
            )

        items = doc.data.get("rules")
        if not isinstance(items, list):
            raise ConfigError.single(
                "规则文件缺少 rules 列表",
                title="规则文件格式错误",
                file=doc.name,
                line=doc.line_of(("rules",)),
                expected="rules: [ {id: ..., checker: ..., params: {...}}, ... ]",
            )

        parsed: list[RuleDef] = []
        for index, item in enumerate(items):
            parsed.append(_parse_rule(doc, item, index))

        for rule in parsed:
            previous = rule_set.rules.get(rule.id)
            if previous is not None:
                rule_set.warnings.append(
                    warning_text(
                        f"规则 id {rule.id!r} 重复，后加载的覆盖前者（原定义见 {previous.source_file}"
                        f":{previous.source_line}）",
                        file=rule.source_file,
                        line=rule.source_line,
                    )
                )
            rule_set.rules[rule.id] = rule

    # 等保映射在覆盖之后注入：overrides 改的是参数与级别，不影响条款归属
    if rule_set.mapping:
        for rule_id, rule in list(rule_set.rules.items()):
            clause_ids = tuple(rule_set.compliance_for(rule_id))
            if clause_ids:
                # 同样用 replace：这条路径对每条有映射的规则都会走一遍，
                # 手抄字段漏掉的那个字段，等于对"所有映射过的规则"静默清零
                rule_set.rules[rule_id] = replace(rule, compliance=clause_ids)

    _apply_overrides(rule_set.rules, overrides or {}, config_doc=config_doc, warnings=rule_set.warnings)
    rule_set.excluded = _apply_switches(
        rule_set.rules, enabled=enabled, disabled=disabled, warnings=rule_set.warnings
    )
    _warn_unimplemented_checkers(rule_set.rules, rule_set.excluded, rule_set.warnings)

    if not rule_set.rules:
        rule_set.warnings.append(
            "没有加载到任何检测规则：本轮不会产出任何告警。"
            "这不等价于「系统很安全」，请检查 rules.files 配置"
        )
    return rule_set


__all__ = [
    "COMPLIANCE_SCHEMA",
    "LEVELS",
    "OVERRIDE_KEYS",
    "RULE_KEYS",
    "RULE_SCHEMA",
    "RuleDef",
    "RuleSet",
    "load_rules",
]
