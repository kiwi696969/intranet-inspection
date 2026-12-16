"""告警流水线：``Finding`` 进 → 可解释告警 + 归档文件出。

一次 ``run`` 的固定顺序（顺序即语义，不许调换）：

1. **条款注入** —— 按 ``rules/compliance.yaml`` 给每条 Finding 填 ``compliance``（契约 §二）
2. **数据源缺失对齐** —— 引擎已经产出 ``data_source_missing``，这里**不重复生成**，
   只把 ``unreadable`` 的部分从 info 提到 medium 并按轮聚合成一条
3. **分级** —— ``severity.evaluate_severity``：base + 升降级因子 + 截断 + 硬底线
4. **去重/冷静期** —— ``dedupe.decide``：指纹相同的问题在窗口内不重复通知，但**照样入库**
5. **落盘** —— 通道写文件；``dry_run=True`` 时不发（影子模式），只记录

注意第 4 步和第 5 步的边界：**抑制不等于丢弃**。被冷静期压住的告警进 ``bundle.suppressed``，
报告固定输出"本周期被抑制 N 条"。悄悄丢掉的告警等于这个功能不存在（等保 8.1.4.3 c 的
"审计记录不可被未预期覆盖"是同一个道理）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from ..compliance.loader import ComplianceMap
from ..models import Evidence, Finding, Severity
from .channels.base import Channel
from .dedupe import (
    ACTION_NEW,
    DedupePolicy,
    JsonStateStore,
    apply_decision,
    decide,
)
from .models import (
    STATUS_OPEN,
    STATUS_SUPPRESSED,
    Alert,
    AlertBundle,
    running_platform,
)
from .severity import FindingContext, SeverityPolicy, evaluate_severity

#: 数据源缺失的"伪规则" id。**与引擎侧 ``engine.coverage.MISSING_RULE_ID`` 必须一字不差**。
#: 这里刻意写成字面量而不是 ``import``：``alert`` 层被 ``report`` / CLI / 验收脚本共用，
#: 反向依赖 ``engine`` 会把层次倒过来（engine 已经依赖 reader/preprocess，迟早成环）。
RULE_ID_DATA_SOURCE_MISSING = "data_source_missing"

#: 聚合后的 `unreadable` 告警对象名。**不能拼源名** —— 拼了以后源集合一变指纹就变，
#: 冷静期失效、同一件事每轮重报一次。
UNREADABLE_SUBJECT = "log_source:unreadable"


def coverage_findings(
    coverages: Iterable[Any], sources: Sequence[Any] = ()
) -> list[Finding]:
    """把读取层的覆盖状态转成 Finding（契约 §5.3）。**仅在引擎没产出时使用**。

    引擎（``engine.coverage.missing_finding``）已经会为每个缺失/不可读的源产出一条
    info，所以正常链路上直接调用本函数会**重复**。 :meth:`AlertPipeline.run` 里先检测
    ``findings`` 中是否已有 ``data_source_missing``，有就不调用本函数。

    保留它的理由：验收脚本、离线回放、单元测试会直接拿 ``coverage`` 喂流水线，
    那些场景没有引擎。
    """
    candidates_by_name: dict[str, tuple[str, ...]] = {}
    for source in sources:
        name = getattr(source, "name", None)
        candidates = getattr(source, "candidates", None)
        if name and candidates:
            candidates_by_name[str(name)] = tuple(str(c) for c in candidates)

    findings: list[Finding] = []
    for coverage in coverages:
        if not getattr(coverage, "triggers_missing_finding", False):
            continue
        name = str(getattr(coverage, "name", "unknown"))
        status = str(getattr(coverage, "status", ""))
        candidates = candidates_by_name.get(name) or ()
        reason = str(getattr(coverage, "reason", "") or "")
        unreadable = status == "unreadable"

        locator = candidates[0] if candidates else f"<log_source:{name}>"
        reproduce = (
            f"ls -l {' '.join(candidates)}" if candidates else f"# 检查 log_sources 中 name={name} 的配置"
        )
        findings.append(
            Finding(
                rule_id=RULE_ID_DATA_SOURCE_MISSING,
                level=Severity.MEDIUM if unreadable else Severity.INFO,
                title=(
                    f"日志源 {name} 存在但无法读取（权限不足）"
                    if unreadable
                    else f"日志源 {name} 未找到，本轮未产生该类结论"
                ),
                subject=f"log_source:{name}",
                evidence=Evidence(
                    locations=[locator],
                    reproduce=reproduce,
                    config_ref=f"targets.log_sources[{name}]",
                ),
                detail=(
                    f"状态={status}；{reason}。请注意：本条不代表目标机没有问题，"
                    "只代表本工具这一轮拿不到证据。"
                ),
            )
        )
    return findings


def _aggregate_unreadable(unreadable: dict[str, Any]) -> Finding:
    """把 N 个「读不到」的日志源合成一条 medium。

    **为什么不逐条报**：逐条会把 8 个源的无权限刷成 8 条同级告警，真正该看的那条被淹掉；
    而它们本来就是同一个根因（巡检账号权限），处置动作也一样。契约 v1.1 因此定：
    ``unreadable`` 按轮聚合为一条，``missing`` 保持逐条（每个缺失的源处置动作不同）。
    """
    names = sorted(unreadable)
    locations: list[str] = []
    for name in names:
        path = getattr(unreadable[name], "path", None)
        locations.append(str(path) if path else f"<log_source:{name}>")
    return Finding(
        rule_id=RULE_ID_DATA_SOURCE_MISSING,
        level=Severity.MEDIUM,
        title=f"{len(names)} 个日志源存在但无法读取（权限不足）",
        subject=UNREADABLE_SUBJECT,
        evidence=Evidence(
            locations=locations[:5],
            reproduce="ls -l " + " ".join(locations),
            config_ref="targets.log_sources[*].candidates",
        ),
        detail=(
            "涉及日志源：" + "、".join(names) + "。"
            "文件在、但读不到 —— 这与「没装该服务」是两件事：要么巡检账号权限配错，"
            "要么有人在收紧访问。依赖这些源的规则本轮结论为空。"
        ),
    )


def escalate_unreadable(
    findings: Sequence[Finding], coverage: Sequence[Any]
) -> list[Finding]:
    """把引擎产出的 ``data_source_missing`` 里属于 ``unreadable`` 的部分升级并聚合。

    引擎对 missing 与 unreadable 一视同仁地出 info（``missing_finding``）。这在
    "日志没装"上是对的，在"日志在但读不到"上不对 —— 后者往往意味着权限配错甚至有
    人在挡，与"站点没部署 nginx"不是一个风险等级（B 2026-11-08、A 2026-11-12 同口径：
    缺日志 info、无权限 medium）。
    """
    unreadable = {
        str(getattr(item, "name", "")): item
        for item in coverage
        if str(getattr(item, "status", "")) == "unreadable"
    }
    if not unreadable:
        return list(findings)

    kept: list[Finding] = []
    for finding in findings:
        if finding.rule_id == RULE_ID_DATA_SOURCE_MISSING:
            name = finding.subject.split(":", 1)[-1]
            if name in unreadable:
                continue
        kept.append(finding)

    # 无论原来的结论在不在，都必须有一条 aggregate —— 那条源确实读不到，
    # 「没结论」和「没问题」不能混。subject 固定，指纹才能跨轮稳定。
    kept.append(_aggregate_unreadable(unreadable))
    return kept


@dataclass
class AlertPipeline:
    """告警流水线。默认参数即可跑通，所有策略都可注入替换。"""

    policy: SeverityPolicy = field(default_factory=SeverityPolicy)
    dedupe_policy: DedupePolicy = field(default_factory=DedupePolicy)
    store: JsonStateStore | None = None
    channels: Sequence[Channel] = ()
    compliance: ComplianceMap | None = None
    #: 资产重要性：critical 会让告警升一级（配置层给的，不在这里推断）
    asset_criticality: str = "normal"
    #: 本次巡检的规则集（用于合规矩阵只统计真的跑过的规则）
    enabled_rule_ids: Sequence[str] | None = None

    def run(
        self,
        findings: Iterable[Finding],
        *,
        coverage: Sequence[Any] = (),
        sources: Sequence[Any] = (),
        now: datetime | None = None,
        dry_run: bool = True,
        checkpoints: Sequence[dict[str, Any]] = (),
        unimplemented: Sequence[str] = (),
        platform: str | None = None,
        permission_inspectable: bool | None = None,
        host: str | None = None,
        rule_runs: Sequence[dict[str, Any]] = (),
        pre_suppressed: Sequence[Finding] = (),
        pre_suppressed_reason: str = "engine_cooldown",
        run_id: str = "",
        replay: bool = False,
    ) -> AlertBundle:
        now = now or datetime.now(timezone.utc)
        items = list(findings)
        inherited_items = list(pre_suppressed)

        # ① 条款注入（配置是唯一事实来源）
        mapped = 0
        if self.compliance is not None:
            self.compliance.attach(items)
            mapped = sum(1 for f in items if f.compliance)

        # ② 数据源缺失：引擎有产出就不重复生成，只做升级 + 聚合
        has_source_findings = any(f.rule_id == RULE_ID_DATA_SOURCE_MISSING for f in items)
        source_items: list[Finding] = []
        if not has_source_findings:
            source_items = coverage_findings(coverage, sources)
            if self.compliance is not None:
                self.compliance.attach(source_items)
            items.extend(source_items)
        items = escalate_unreadable(items, coverage)

        # 跨资产扩散 —— ``+1 spread`` 因子的输入。
        #
        # ``Finding.host`` 从契约 v1.1 起就进了指纹（多主机归集时同一规则在同一台机
        # 不算两次），但定级输入一直没接上它：``FindingContext.affected_assets``
        # 默认 1，于是 ``severity.py`` 里 ``affected_assets >= spread_threshold``
        # 那条分支**永远不触发** —— 定级函数写了、单测也直接喂了 9，流水线从不喂。
        # 这种行为（判据存在但没有输入）和"配置存在但从没生效"是同一类问题：
        # 单测全绿，集成路径是死的。
        #
        # 口径：**同一 rule_id 命中的不同主机数**。
        #  - 不是 finding 条数：一台机上同一规则命中 12 次仍是 1 个资产，那是
        #    ``occurrences``（持续出现）该管的事，混在一起会把"打一个点很凶"
        #    说成"打了很多点"；
        #  - 也不是全部 finding 的主机数：两条不相干的规则不该互相抬级。
        #
        # 单机巡检所有 host 都是默认值 ``localhost``，每个 rule 的计数恒 1，
        # 既有判定一条都不变 —— 这个因子只在真正多主机归集时才有值。
        hosts_by_rule: dict[str, set[str]] = {}
        for item in (*items, *inherited_items):
            hosts_by_rule.setdefault(item.rule_id, set()).add(item.host)

        states = self.store.load() if self.store is not None else {}

        alerts: list[Alert] = []
        suppressed: list[Alert] = []
        for finding in items:
            previous = states.get(finding.fingerprint)
            ctx = FindingContext(
                rule_id=finding.rule_id,
                base_severity=finding.level,
                asset_criticality=self.asset_criticality,
                occurrences=(previous.occurrences + 1) if previous else 1,
                affected_assets=len(hosts_by_rule.get(finding.rule_id, ())) or 1,
            )
            result = evaluate_severity(ctx, self.policy)
            decision = decide(
                previous,
                fingerprint=finding.fingerprint,
                level=result.severity,
                now=now,
                policy=self.dedupe_policy,
            )

            quiet = decision.is_quiet
            suppressed_reason = result.suppressed_reason
            if suppressed_reason is None and quiet:
                suppressed_reason = f"cooldown({decision.window_minutes}m)"
            status = STATUS_SUPPRESSED if suppressed_reason else STATUS_OPEN
            # 只有"要通知且没被抑制"才算真正发出
            notified = (not quiet) and result.suppressed_reason is None

            state = apply_decision(
                states,
                decision,
                fingerprint=finding.fingerprint,
                rule_id=finding.rule_id,
                subject=finding.subject,
                level=result.severity,
                now=now,
                notified=notified,
            )

            alert = Alert(
                finding=finding,
                severity=result.severity,
                severity_reason=result.reasons,
                occurrences=decision.occurrences,
                status=status,
                suppressed_reason=suppressed_reason,
                first_seen=_as_dt(state.first_seen, now),
                last_seen=now,
                notified=notified,
            )
            (suppressed if status == STATUS_SUPPRESSED else alerts).append(alert)

        alerts.sort(key=lambda a: (-a.severity.rank, a.rule_id, a.subject))

        # ③′ 引擎侧已抑制的结论：**只归档，不重新判定、不写状态库**。
        #
        # 引擎（``engine.runner``）在 ``_collect_findings()`` 之后也跑了一次冷静期
        # （状态在 ``inspect.db``），被压住的结论放在 ``RunResult.suppressed``，
        # **不进 ``RunResult.findings``**。报告层若只读 ``findings``，守护模式从
        # 第二轮起会出现「告警 0 条、抑制 0 条」—— 而实际上 13 个问题一个没少。
        # 那种报告比不写更危险：它把「本轮没重复通知」读成了「风险消失」。
        #
        # 这些条目不参与 C 侧的状态计算：引擎已经写过一次，重复 apply_decision 会把
        # ``occurrences`` 翻倍，也会让冷静期窗口被自己续期。
        for finding in inherited_items:
            if self.compliance is not None:
                self.compliance.attach([finding])
            ctx = FindingContext(
                rule_id=finding.rule_id,
                base_severity=finding.level,
                asset_criticality=self.asset_criticality,
                occurrences=1,
                affected_assets=len(hosts_by_rule.get(finding.rule_id, ())) or 1,
            )
            graded = evaluate_severity(ctx, self.policy)
            suppressed.append(
                Alert(
                    finding=finding,
                    severity=graded.severity,
                    severity_reason=graded.reasons,
                    occurrences=1,
                    status=STATUS_SUPPRESSED,
                    suppressed_reason=pre_suppressed_reason,
                    first_seen=now,
                    last_seen=now,
                    notified=False,
                )
            )

        suppressed.sort(key=lambda a: (-a.severity.rank, a.rule_id, a.subject))

        platform_label = platform
        inspectable = permission_inspectable
        if platform_label is None or inspectable is None:
            detected_label, detected_ok = running_platform()
            platform_label = platform_label or detected_label
            inspectable = detected_ok if inspectable is None else inspectable

        bundle = AlertBundle(
            alerts=alerts,
            suppressed=suppressed,
            generated_at=now,
            dry_run=dry_run,
            coverage=tuple(coverage),
            stats={
                "findings_in": len(items) - len(source_items),
                "data_source_findings": len(source_items),
                "mapped": mapped,
                "alerts": len(alerts),
                "undetermined": sum(1 for a in alerts if a.is_undetermined),
                "suppressed": len([a for a in suppressed if not a.is_undetermined]),
                "engine_suppressed": len(inherited_items),
                "repeated": sum(1 for a in alerts if a.occurrences > 1),
            },
            platform=platform_label,
            permission_inspectable=inspectable,
            checkpoints=tuple(checkpoints),
            unimplemented=tuple(unimplemented),
            rule_runs=tuple(rule_runs),
            # 报告头要印这一轮的 run_id。由调用方带下来，这一层不生成 ——
            # 自己生成一个的话，终端和报告就是两个 id 了。
            run_id=run_id,
            # 回放态：本层没有历史状态，``suppressed`` 不代表"没有抑制"而是"没判"，
            # 报告必须能把这两件事分开写。
            replay=replay,
            # 显式传入优先；否则取第一条结论的 host。两者都空就留空串，
            # 由 ``AlertBundle.host_label`` 回落 —— 不在这一层编主机名。
            host=host or next(
                (
                    str(getattr(f, "host", "") or "")
                    for f in (*items, *inherited_items)
                    if getattr(f, "host", "")
                ),
                "",
            ),
        )

        if self.store is not None:
            self.store.save(states)

        # ⑤ 落盘。影子模式不发送；通道故障只记录不吞告警
        if not dry_run:
            for channel in self.channels:
                try:
                    channel.emit(bundle)
                except Exception as exc:  # noqa: BLE001
                    # 捕 Exception 而不是只捕 OSError：通道是外部依赖，除了网络错误，
                    # 还会抛 ValueError（配置漏了收件人）、smtplib 的认证异常、
                    # 甚至第三方 SDK 的自定义异常。**任何一个通道的毛病都不该让
                    # 整轮巡检作废** —— 前面已经把告警算完、状态存完、其他通道落完盘，
                    # 这里崩掉等于把已经拿到的结论一起丢掉。
                    # （KeyboardInterrupt / SystemExit 是 BaseException，不会被吞。）
                    bundle.delivery_errors.append(f"{channel.name}: {exc}")

        return bundle


def bundle_from_result(
    result: Any,
    *,
    pipeline: AlertPipeline | None = None,
    dry_run: bool | None = None,
    replay: bool = False,
) -> AlertBundle:
    """把引擎的 ``RunResult`` 直接变成报告可用的 ``AlertBundle``。

    用鸭子类型而不是 ``from ..engine.runner import RunResult`` —— 理由同
    ``RULE_ID_DATA_SOURCE_MISSING`` 那一段：层次不能倒。``RunResult`` 只需要提供
    ``findings`` / ``suppressed`` / ``coverage`` / ``checkpoints`` /
    ``unimplemented_tasks`` / ``finished_at`` / ``dry_run`` 几样东西，缺哪个都按"没有"处理。

    ``suppressed`` 这一项不能漏：``RunResult.findings`` 是**引擎去重后**的
    ``emitted`` 列表，被引擎冷静期压住的结论在 ``RunResult.suppressed`` 里。
    只读 ``findings`` 的后果是守护模式第二轮报告显示「告警 0 条、抑制 0 条」——
    而 13 个问题一个没少，只是不重复通知。那种报告会把"没重报"读成"风险消失"。

    ``unimplemented`` 特别重要：它和 ``coverage`` 里的 ``missing`` 是同一类东西 ——
    **看起来干净，实际是没查**。A 2026-11-12 明确要求报告不能把这种轮次写成"无问题"。
    """
    pipeline = pipeline or AlertPipeline()
    # 每条规则跑了没有、产出几条、依赖哪个日志源 —— 报告 §1「检查项覆盖」要用。
    # 取 ``TaskResult.findings`` 而不是 ``result.findings``：后者已被冷静期筛过，
    # 用它统计会把「被抑制」误读成「没命中」。
    rule_runs = [
        {
            "rule_id": str(getattr(task, "rule_id", "") or ""),
            "status": str(getattr(task, "status", "") or ""),
            "count": len(getattr(task, "findings", ()) or ()),
            "source": str(getattr(task, "source", "") or ""),
            "message": str(getattr(task, "message", "") or ""),
        }
        for task in (getattr(result, "tasks", ()) or ())
    ]
    return pipeline.run(
        result.findings,
        coverage=getattr(result, "coverage", ()) or (),
        checkpoints=getattr(result, "checkpoints", ()) or (),
        unimplemented=tuple(
            getattr(item, "rule_id", "") for item in getattr(result, "unimplemented_tasks", ())
        ),
        pre_suppressed=tuple(getattr(result, "suppressed", ()) or ()),
        rule_runs=rule_runs,
        now=getattr(result, "finished_at", None),
        dry_run=getattr(result, "dry_run", True) if dry_run is None else dry_run,
        run_id=str(getattr(result, "run_id", "") or ""),
        replay=replay,
    )


def _as_dt(value: str, fallback: datetime) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return fallback
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
