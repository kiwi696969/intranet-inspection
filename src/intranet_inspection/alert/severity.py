"""告警分级策略（M3 交付项「分级」）。

**级别定义不在本模块** —— 枚举是契约层的 ``models.Severity``（``high/medium/low/info``）。
这里只做一件事：在规则声明的 ``base level`` 之上，按固定顺序应用升降级因子，
并给出**可解释**的理由串（``severity_reason``）。

三条约束（违反任一条，分级就不可复现）：

1. **纯函数**：无 IO、无全局状态、不看当前时间 —— 同一输入永远同一输出，可穷举测试；
2. **不认具体规则**：代码里不许出现 ``if rule_id == "ssh_brute_force"``。级别由
   ``rules/builtin.yaml`` 的 ``level`` 声明，"哪些规则不许降级"是策略参数，不是 if 分支；
3. **顺序固定**：降级 → 升级 → 净变化截断 → 硬底线。顺序一换，结果就变。

与 ``docs/告警分级标准_v0.1.md`` 的差异（已同步到 v0.2）：原文档设计了 P0~P3 四级，
其中 P0「紧急」在契约的 4 级枚举里没有对应值。A 于 2026-11-08 裁定**不给枚举加 critical**
（理由：等级是报告分级、通道路由、冷静期、等保映射四处的公共输入，加一级要同时改四处）。
所以 P0 的语义并入 ``high``，靠"不可降级清单"（``no_downgrade_rules``）保留其"降不下去"的性质。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

from ..models import Severity

#: rank 与枚举的双向映射。用 rank 运算而不是直接加减枚举值，避免有人手滑写出越界值。
_RANK_TO_SEVERITY: Final[dict[int, Severity]] = {
    Severity.INFO.rank: Severity.INFO,
    Severity.LOW.rank: Severity.LOW,
    Severity.MEDIUM.rank: Severity.MEDIUM,
    Severity.HIGH.rank: Severity.HIGH,
}
_MIN_RANK: Final = min(_RANK_TO_SEVERITY)
_MAX_RANK: Final = max(_RANK_TO_SEVERITY)

# 因子名同时是 ``severity_reason`` 的稳定标识 —— 报告里靠它解释"为什么升了一级"，
# 所以这些字符串是给人看的、也是给测试断言的，不许随手改名。
FACTOR_WHITELISTED: Final = "whitelisted"
FACTOR_MAINTENANCE: Final = "maintenance_window"
FACTOR_KNOWN_EXCEPTION: Final = "known_exception"
FACTOR_EVIDENCE_INCOMPLETE: Final = "evidence_incomplete"
FACTOR_ASSET_CRITICAL: Final = "asset_critical"
FACTOR_PERSISTENT: Final = "persistent"
FACTOR_SPREAD: Final = "spread"
FACTOR_COMPLIANCE_MANDATORY: Final = "compliance_mandatory"

SUPPRESS_WHITELIST: Final = "whitelist"
SUPPRESS_MAINTENANCE: Final = "maintenance"


@dataclass(frozen=True)
class SeverityPolicy:
    """分级策略。所有阈值可配置，且全部有默认值。"""

    #: 命中这些规则的告警不得被降到 ``no_downgrade_floor`` 以下。
    #: 对应 v0.1 文档"P0 八条"里本期有规则可落地的 4 条（其余 4 条本期没有对应规则）。
    no_downgrade_rules: tuple[str, ...] = (
        "uid_zero_account",   # 空口令 / 第二个 UID 0 账号 —— 等于已有可直接利用的入口
        "file_integrity",     # 关键配置被篡改（含基线自身）
        "cron_suspicious",    # 后门持久化
        "sshd_weak_config",   # 鉴别配置失效
    )
    #: 不可降级规则的硬底线
    no_downgrade_floor: Severity = Severity.HIGH
    #: 升级因子 persistent：观察窗口内重复出现次数阈值
    persistence_threshold: int = 3
    #: 升级因子 persistent：窗口天数
    persistence_window_days: int = 7
    #: 升级因子 spread：同一规则命中资产数阈值
    spread_threshold: int = 5
    #: 参与"资产重要"判定的资产重要性取值
    critical_asset_levels: tuple[str, ...] = ("critical",)
    #: 净变化上限（级）。0 = 完全不调级，1 = 最多升降一级
    max_shift: int = 1

    def is_no_downgrade_rule(self, rule_id: str) -> bool:
        return rule_id in self.no_downgrade_rules


@dataclass(frozen=True)
class FindingContext:
    """一条 Finding 的定级输入。由告警流水线 + 运行期状态拼装。"""

    rule_id: str
    base_severity: Severity
    asset_criticality: str = "normal"  # critical | high | normal | low
    occurrences: int = 1
    window_days: int = 7
    affected_assets: int = 1
    compliance_mandatory: bool = False
    needs_review: bool = False
    whitelisted: bool = False
    in_maintenance: bool = False
    known_exception: bool = False


@dataclass(frozen=True)
class SeverityResult:
    severity: Severity
    reasons: tuple[str, ...] = field(default_factory=tuple)
    suppressed_reason: str | None = None

    @property
    def is_suppressed(self) -> bool:
        return self.suppressed_reason is not None


def evaluate_severity(
    ctx: FindingContext, policy: SeverityPolicy | None = None
) -> SeverityResult:
    """计算最终级别。执行顺序：起算 → 降级 → 升级 → 截断 → 硬底线。"""
    policy = policy or SeverityPolicy()
    reasons: list[str] = [f"base={ctx.base_severity.value}"]

    base_rank = ctx.base_severity.rank
    rank = base_rank

    # ① 降级因子（每条 -1，顺序固定）
    if ctx.whitelisted:
        rank -= 1
        reasons.append(f"-1 {FACTOR_WHITELISTED}")
    if ctx.in_maintenance:
        rank -= 1
        reasons.append(f"-1 {FACTOR_MAINTENANCE}")
    if ctx.known_exception:
        rank -= 1
        reasons.append(f"-1 {FACTOR_KNOWN_EXCEPTION}")
    if ctx.needs_review:
        rank -= 1
        reasons.append(f"-1 {FACTOR_EVIDENCE_INCOMPLETE}")

    # ② 升级因子
    if ctx.asset_criticality in policy.critical_asset_levels:
        rank += 1
        reasons.append(f"+1 {FACTOR_ASSET_CRITICAL}")
    if (
        ctx.occurrences >= policy.persistence_threshold
        and ctx.window_days <= policy.persistence_window_days
    ):
        rank += 1
        reasons.append(f"+1 {FACTOR_PERSISTENT}")
    if ctx.affected_assets >= policy.spread_threshold:
        rank += 1
        reasons.append(f"+1 {FACTOR_SPREAD}")
    if ctx.compliance_mandatory:
        rank += 1
        reasons.append(f"+1 {FACTOR_COMPLIANCE_MANDATORY}")

    # ③ 净变化截断：与 base 相比最多 ±max_shift，防止多因子叠加飞出
    lower, upper = base_rank - policy.max_shift, base_rank + policy.max_shift
    if rank < lower:
        rank = lower
        reasons.append(f"clamp=±{policy.max_shift}")
    elif rank > upper:
        rank = upper
        reasons.append(f"clamp=±{policy.max_shift}")

    # ④ 硬底线：不可降级规则不得低于 floor。
    #
    # 注意 floor 只"托底"，不"抬升"：``floor_rank = min(floor, base_rank)``。
    # 早前版本直接拿 floor 兜底，结果 ``file_integrity`` 的"基线外新增文件"（base=medium）
    # 也被抬成 high —— "不可降级"被误读成"必须升级"，同一份规则在不同变更类型上
    # 级别不一致，报告里没法自圆其说。降级因子把它压下去时才托底，才是这条策略的本意。
    if policy.is_no_downgrade_rule(ctx.rule_id):
        floor = min(policy.no_downgrade_floor.rank, base_rank)
        if rank < floor:
            rank = floor
            reasons.append(f"floor={_RANK_TO_SEVERITY[floor].value}")

    # ⑤ 触顶/触底：high 已经是最严重，再升级没有去处；这类情况必须记一笔，
    # 否则 reason 里写着 "+1 asset_critical" 而级别没变，看报告的人会以为算错了。
    bounded = max(_MIN_RANK, min(_MAX_RANK, rank))
    if bounded != rank:
        reasons.append(f"cap={_RANK_TO_SEVERITY[bounded].value}")
        rank = bounded

    return SeverityResult(
        severity=_RANK_TO_SEVERITY[rank],
        reasons=tuple(reasons),
        suppressed_reason=_suppressed_reason(ctx),
    )


def _suppressed_reason(ctx: FindingContext) -> str | None:
    """抑制原因，优先级：白名单 > 维护窗口。

    抑制 ≠ 丢弃：命中抑制的告警仍然入库，报告里单列"本周期被抑制 N 条"。
    """
    if ctx.whitelisted:
        return SUPPRESS_WHITELIST
    if ctx.in_maintenance:
        return SUPPRESS_MAINTENANCE
    return None
