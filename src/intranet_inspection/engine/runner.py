"""巡检引擎主流程（FR-1.1 / 1.3 / 1.4 / 1.5 / 1.6 / 1.7，FR-9.1 / 9.4）。

一次巡检的完整链路：

```
探测日志源 ──► 预处理成 Event ──► 并发跑各条规则 ──► 去重 ──► 汇总
     │              │                    │              │
  覆盖情况      按源分片缓存        超时/异常隔离    冷静期
```

四个决定值得写下来：

1. **预处理只做一次，checker 共享。** 三条规则都要读 auth.log，各读各的就是三倍
   IO（NFR-1 要求 10 万行 ≤ 60s，翻三倍直接不达标）。所以引擎先批量解析，再通过
   ``ctx.extras["events_by_source"]`` 发给 checker（B 的 ``_common.load_events``
   优先吃这份预置数据）。

2. **增量复用按日志源分片。** 只有变了的那条源重跑，其它源的结论直接从上轮拿。
   整体复用（整轮命中才复用）在日志天天增长的真实环境里几乎从不命中，等于没做增量。

3. **"依赖的日志源没读到"要单独记，不能混进"没问题"。** 这类规则本轮结论为空，
   但它和"读了 12 万行没发现异常"是两件完全不同的事。前者进失败清单。

4. **去重在汇总阶段做，不在每个 checker 里做。** 冷静期是跨规则的公共策略
   （同一指纹可能由不同规则产出），放在引擎一处才不会各算一套。
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from itertools import islice
from typing import Any, Callable, Sequence

from ..config.loader import LoadedConfig
from ..config.rules import RuleDef
from ..context import Context
from ..models import FINGERPRINT_ALGO_VERSION, Finding, Severity, undetermined_reason
from ..preprocess import Preprocessor
from ..reader import STATUS_OK, LogSource, SourceCoverage
from ..reader.file_reader import FileReader
from ..reader.sources import format_coverage
from . import task as task_mod
from .checkpoint import HashCheckpoint, session_key
from .coverage import READ_ERRORS, MISSING_RULE_ID, mark_unreadable, missing_finding, probe
from .errors import EngineError
from .snapshot import result_to_payload
from .state import StateStore, finding_from_dict

MODE_AUTO = "auto"
MODE_FULL = "full"
MODE_INCREMENTAL = "incremental"

BASELINE_CANDIDATES = (
    "var/baseline/baseline.json",
    "../var/baseline/baseline.json",
)



def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class RunResult:
    """一轮巡检的完整结论。报告层与 CLI 都只读这个对象。"""

    run_id: str
    started_at: datetime
    finished_at: datetime
    mode: str
    tasks: list[task_mod.TaskResult] = field(default_factory=list)
    #: 通过冷静期、需要真正发出去的发现
    findings: list[Finding] = field(default_factory=list)
    #: 被冷静期拦下的发现 → 原因
    suppressed: list[Finding] = field(default_factory=list)
    coverage: list[SourceCoverage] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    #: 日志源 → 本轮是否复用上轮结论
    reused_sources: dict[str, bool] = field(default_factory=dict)
    dry_run: bool = True
    config_digest: str = ""
    #: 断点续检统计（FR-9.3）：每条用上进度的规则一项，含 total/done/复用数量
    checkpoints: list[dict[str, Any]] = field(default_factory=list)

    # ---------------------------------------------------------------- 派生视图
    @property
    def duration_ms(self) -> float:
        return (self.finished_at - self.started_at).total_seconds() * 1000

    @property
    def counts(self) -> dict[str, int]:
        """按等级统计**要发出去**的发现。被冷静期拦下的单独算。"""
        result = {level.value: 0 for level in Severity}
        for finding in self.findings:
            result[finding.level.value] += 1
        return result

    @property
    def high_count(self) -> int:
        return self.counts[Severity.HIGH.value]

    @property
    def outstanding_high(self) -> list[Finding]:
        """本轮**存在**的高危，含被冷静期拦下的。

        退出码按这个算，不按"本轮新发出去的"算（FR-10.4）。理由：
        被冷静期拦下只说明"一小时前已经通知过了"，不代表问题消失了。
        若按新发的算，一份每 5 分钟跑一次的定时任务会在第二次运行后返回 0，
        监控面板立刻显示"恢复正常"——这是安全事故级的误报。
        """
        return [
            finding
            for finding in (*self.findings, *self.suppressed)
            if finding.level is Severity.HIGH
        ]

    @property
    def suppressed_alerts(self) -> list[Finding]:
        """被冷静期拦下、但**真做出了结论**的发现（报告里的「抑制 N 条」）。"""
        return [f for f in self.suppressed if undetermined_reason(f) is None]

    @property
    def suppressed_undetermined(self) -> list[Finding]:
        """被拦下但本来就「没查成」的条目（报告里的「N 项未判定」）。"""
        return [f for f in self.suppressed if undetermined_reason(f) is not None]

    @property
    def failed_tasks(self) -> list[task_mod.TaskResult]:
        return [t for t in self.tasks if t.failed]

    @property
    def unimplemented_tasks(self) -> list[task_mod.TaskResult]:
        return [t for t in self.tasks if t.status == task_mod.STATUS_UNIMPLEMENTED]

    @property
    def blocked_tasks(self) -> list[task_mod.TaskResult]:
        """依赖的日志源本轮没有数据的规则。不是失败，但结论为空。"""
        return [t for t in self.tasks if t.status == task_mod.STATUS_BLOCKED]

    @property
    def exit_code(self) -> int:
        """FR-10.4：0 = 无高危；1 = 存在高危（含被冷静期拦下的），脚本可直接判定。"""
        return 1 if self.outstanding_high else 0

    @property
    def missing_sources(self) -> list[SourceCoverage]:
        return [c for c in self.coverage if c.triggers_missing_finding]

    def summary(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "started_at": self.started_at.isoformat(),
            "duration_ms": round(self.duration_ms, 1),
            "config_digest": self.config_digest,
            "dry_run": self.dry_run,
            #: 指纹算法版本。报告/冷静期库把它一起存档，换算法时才知道要不要清旧指纹
            "fingerprint_algo": FINGERPRINT_ALGO_VERSION,
            "tasks": len(self.tasks),
            "failed": len(self.failed_tasks),
            "unimplemented": len(self.unimplemented_tasks),
            "counts": self.counts,
            "findings": len(self.findings),
            "suppressed": len(self.suppressed),
            #: 冷静期拦下的两部分分开给。只给总数会让消费方（报告、看板）
            #: 把「没查成」当成「查了有问题」，两者差一个数量级的处置优先级。
            "suppressed_alerts": len(self.suppressed_alerts),
            "suppressed_undetermined": len(self.suppressed_undetermined),
            "coverage": [c.format_line() for c in self.coverage],
            "reused_sources": [n for n, reused in self.reused_sources.items() if reused],
            "checkpoints": list(self.checkpoints),
            #: FR-1.7：每类检查项的耗时。**复用上轮的规则耗时是 0**，所以状态一起给 ——
            #: 只看 ms 会把"根本没跑"读成"最快"。
            "timing": [
                {"rule_id": t.rule_id, "status": t.status, "duration_ms": round(t.duration_ms, 1)}
                for t in self.ranked_tasks()
            ],
        }

    def ranked_tasks(self) -> list[task_mod.TaskResult]:
        """按耗时降序。``tasks`` 本身保持执行顺序（报告里要按配置顺序读）。"""
        return sorted(self.tasks, key=lambda t: t.duration_ms, reverse=True)

    def timing_lines(self, limit: int = 8) -> list[str]:
        """FR-1.7：每类检查项的耗时统计。

        两个刻意的处理：

        1. **复用上轮的规则不计入合计、也不算 0ms。** 它们的 ``duration_ms`` 是 0，
           直接排序会沉到最底，看起来像"最快的一条"；而它其实是"没跑"。
        2. **只列前 ``limit`` 条，但一定报总数与剩余合计。** 否则读完这 8 行
           会以为"就这些"，而真正吃时间的往往是排在后面的那几条。
        """
        if not self.tasks:
            return []
        reused = [t for t in self.tasks if t.status == task_mod.STATUS_REUSED]
        measured = [t for t in self.tasks if t.status != task_mod.STATUS_REUSED]
        total_ms = sum(t.duration_ms for t in measured)
        head = f"耗时（{len(self.tasks)} 条规则，合计 {total_ms / 1000:.2f}s"
        if reused:
            head += f"，复用 {len(reused)} 条不计时"
        out = [head + "）："]

        ranked = sorted(measured, key=lambda t: t.duration_ms, reverse=True)
        for task in ranked[:limit]:
            out.append(f"  - {task.rule_id}  {task.duration_ms:.0f}ms（{task.status}）")
        rest = ranked[limit:]
        if rest:
            out.append(
                f"  - 其余 {len(rest)} 条合计 {sum(t.duration_ms for t in rest):.0f}ms"
            )
        return out

    def resume_lines(self) -> list[str]:
        """断点续检的可读结论（FR-9.3）。

        三种情况各给一句话，因为它们的含义完全不同：

        - **续上了**：复用 X 个旧哈希、本轮只算 Y 个 —— 这是"省了多久"的证据；
        - **被打断**：进度已存，下次自动续 —— 要让人知道本轮结论不完整；
        - **正常算完**：只报文件数，没有复用 —— 明细已清，下轮会全部重算。
        """
        out: list[str] = []
        for item in self.checkpoints:
            rule_id = item.get("rule_id", "?")
            total = int(item.get("total") or 0)
            done = int(item.get("done") or 0)
            reused = int(item.get("reused_hashes") or 0)
            fresh = int(item.get("new_hashes") or 0)
            if item.get("status") == "completed":
                if reused:
                    out.append(
                        f"断点续检 {rule_id}：复用上次已算的 {reused} 个哈希，"
                        f"本轮只算 {fresh} 个（共 {total or done} 个文件）"
                    )
                elif done:
                    out.append(f"哈希校验 {rule_id}：算完 {done} 个文件")
            else:
                # 结论不完整这件事必须说出来，否则"0 条高危"会被读成"没问题"
                out.append(
                    f"断点已保存 {rule_id}：本轮算到 {done}/{total or '?'} 个文件，"
                    f"下次自动从断点继续（结论不完整，不代表没有风险）"
                )
        return out

    def lines(self) -> list[str]:
        """给人看的文本结论。CLI 直接打印，报告模板也能复用。"""
        out: list[str] = []
        out.append(
            f"巡检完成 {self.run_id}（{self.mode} 模式，"
            f"{self.duration_ms / 1000:.1f}s，{len(self.tasks)} 条规则）"
        )
        counts = self.counts
        # 冷静期拦截必须拆成两部分报。只写总数会和 `inspect report` 对不上：
        # 报告里的「抑制 N 条」只算真有结论的告警，未判定项单列在 0.5 节。
        # 2026-11-18 之前这里直接写 len(self.suppressed)，实测第二轮报 16、报告报 14 ——
        # 两个数各自都对，但评审只会认为其中一个错了。
        blocked = len(self.suppressed)
        if self.suppressed_undetermined:
            blocked_text = (
                f"冷静期拦截 {blocked} 条"
                f"（告警 {len(self.suppressed_alerts)} / 未判定 {len(self.suppressed_undetermined)}）"
            )
        else:
            blocked_text = f"冷静期拦截 {blocked} 条"
        out.append(
            f"发现：high {counts['high']} / medium {counts['medium']} / "
            f"low {counts['low']} / info {counts['info']}；"
            f"{blocked_text}"
        )

        if self.reused_sources:
            reused = [n for n, flag in self.reused_sources.items() if flag]
            if reused:
                out.append(f"增量：复用上轮结论的日志源 {', '.join(reused)}")

        out.extend(self.resume_lines())

        if self.suppressed and self.outstanding_high:
            out.append(
                f"其中 {len(self.outstanding_high)} 条高危处于冷静期内：本轮未重复发送，"
                "但问题仍在（退出码按「存在高危」算）"
            )

        # 契约 §5.4：这一节必须始终出现。**"未配置任何日志源"尤其要出现** ——
        # 它和"读了 12 万行没问题"在报告上长得一样，但含义完全相反
        out.append(format_coverage(self.coverage))

        failed = self.failed_tasks
        if failed:
            out.append(f"失败清单（{len(failed)} 条，不影响其它规则）：")
            for item in failed:
                out.append(f"  - {item.describe()}")

        blocked = self.blocked_tasks
        if blocked:
            out.append(f"无结论清单（{len(blocked)} 条，依赖的日志源本轮没有数据）：")
            for item in blocked:
                out.append(f"  - {item.describe()}")

        if self.warnings:
            out.append("提示：")
            for warning in self.warnings:
                out.append(f"  - {warning}")

        if self.dry_run:
            out.append("影子模式（dry_run=true）：只记录，不发送告警")

        # data_source_missing 本身就是"读不到日志"的告警，不能算进"有发现"
        real_findings = [f for f in self.findings if f.rule_id != MISSING_RULE_ID]
        if self.missing_sources and not real_findings:
            out.append(
                "注意：除数据源缺失外本轮无其他告警 —— "
                "这不等于「系统安全」，先解决数据源问题"
            )
        return out


class InspectionEngine:
    """一次巡检的执行器。可重复调用 ``run()``（守护模式复用同一实例）。"""

    def __init__(
        self,
        loaded: LoadedConfig,
        *,
        reader: Any | None = None,
        state: StateStore | None = None,
        logger: Any | None = None,
        max_workers: int | None = None,
        task_timeout: float | None = None,
        incremental: bool | None = None,
        resume: bool | None = None,
        engine_factory: Callable[[int], ThreadPoolExecutor] | None = None,
        resolver: Callable[[str], type] | None = None,
    ) -> None:
        self.loaded = loaded
        self.app = loaded.app
        self.reader = reader or FileReader()
        self.logger = logger
        self.max_workers = max_workers or self.app.engine.max_workers
        self.task_timeout = (
            task_timeout if task_timeout is not None else self.app.engine.task_timeout
        )
        self.incremental = (
            incremental if incremental is not None else self.app.engine.incremental
        )
        #: 断点续检开关（FR-9.3）。关掉就是"中断后从头重算"，行为与 M4 一致。
        self.resume = (
            resume if resume is not None else bool(getattr(self.app.engine, "resume", True))
        )
        #: 目标主机标识。进断点会话键，避免多目标时进度串台。
        self._host = str(getattr(self.app.targets, "host", "") or "localhost")
        self._engine_factory = engine_factory or (
            lambda workers: ThreadPoolExecutor(
                max_workers=workers, thread_name_prefix="inspect"
            )
        )
        #: checker 查表方式。默认走全局注册表，测试可注入假实现
        if resolver is not None:
            self._resolver = resolver
        else:
            from .. import registry as _registry
            from .. import checks as _checks  # noqa: F401  导入即触发自动发现

            self._resolver = _registry.get
        self._owns_state = state is None
        self._external_state = state
        self.warnings: list[str] = []
        #: 日志源 → 多行合并窗口（秒）。``LogSource`` 里没有这个字段（那是 B 的
        #: 契约层），所以引擎自己存一份，按名字取
        self._merge_windows: dict[str, float | None] = {}

    # ---------------------------------------------------------------- 状态库
    def _open_state(self) -> StateStore:
        if self._external_state is not None:
            return self._external_state
        try:
            store = StateStore(self.app.cache.db_path)
        except EngineError as exc:
            # 状态库不可用不能让巡检停摆：没有记忆只是"每次都会重发告警"，
            # 比"完全不巡检"轻得多
            self.warnings.append(f"状态库不可用（{exc}），本轮降级为内存模式：去重与增量失效")
            return StateStore(":memory:")
        if getattr(store, "fingerprint_algo_changed", False):
            # 升级后"告警全又报了一遍"最容易被误判成回归，先把原因说出来
            self.warnings.append(
                "状态库里的旧指纹来自另一版指纹算法：本轮起现存问题会全部重新通知一遍，"
                "之后恢复正常（这是算法升级的正常现象，不是回归）"
            )
        return store

    # ---------------------------------------------------------------- 主流程
    def run(self, *, mode: str | None = None, now: datetime | None = None) -> RunResult:
        started = (now or _utcnow()).astimezone(timezone.utc)
        run_id = f"{started.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
        chosen_mode = self._resolve_mode(mode)

        self.warnings = []
        state = self._open_state()
        try:
            return self._run_once(
                run_id=run_id, started=started, mode=chosen_mode, state=state
            )
        finally:
            if self._owns_state and self._external_state is None:
                state.close()

    def _resolve_mode(self, mode: str | None) -> str:
        if mode in (MODE_FULL, MODE_INCREMENTAL):
            return mode
        return MODE_INCREMENTAL if self.incremental else MODE_FULL

    def _run_once(
        self, *, run_id: str, started: datetime, mode: str, state: StateStore
    ) -> RunResult:
        sources = self._log_sources()
        coverages = probe(self.reader, sources)
        rules = list(self.loaded.rules.active)
        rules_sig = _rules_signature(rules)

        if not sources:
            self.warnings.append(
                "未配置任何日志源（targets.log_sources 为空）：日志类规则全部无结论，"
                "本轮结果不能代表系统状态"
            )

        # ---- 1. 逐源判断增量：签名一致就复用上轮结论
        events_by_source: dict[str, list] = {}
        signatures: dict[str, str] = {}
        reused: dict[str, bool] = {}
        cached_findings: dict[str, list[Finding]] = {}

        for source, coverage in zip(sources, coverages):
            reused[source.name] = False
            if coverage.status != STATUS_OK or not coverage.path:
                continue
            try:
                stat = self.reader.stat(coverage.path)
            except READ_ERRORS as exc:
                mark_unreadable(coverage, f"无法取得文件状态：{exc}")
                continue

            signature = (
                f"{self.loaded.digest}|{rules_sig}|{coverage.path}|"
                f"{stat.inode}|{stat.size}|{stat.mtime}"
            )
            signatures[source.name] = signature

            if mode != MODE_INCREMENTAL:
                continue
            # 快照回放**不得复用上一轮的结论**：清单里原样存着采集时的 inode/size/mtime，
            # 所以"先真机跑一轮、再回放同一份快照"的签名会完全一致 —— 复用就变成
            # `reused=True` + `iter_lines` 调用 0 次，报告上写着"复现成功"，实际一个字没读。
            # 回放态主动放弃增量，宁可慢，也不能把"没读"说成"没变"。
            if getattr(self.reader, "is_replay", False):
                continue
            cached = state.load_source(source.name)
            if cached is None or cached.get("signature") != signature:
                continue
            reused[source.name] = True
            coverage.lines = int(cached.get("lines") or 0)
            cached_findings[source.name] = [
                finding_from_dict(item) for item in cached.get("findings") or []
            ]

        # ---- 2. 只解析需要重跑的源
        for source, coverage in zip(sources, coverages):
            if coverage.status != STATUS_OK or reused.get(source.name):
                continue
            preprocessor = Preprocessor(
                now=started,
                # 契约 v1.1 第 9 条：merge_window_seconds 默认 None = 不合并。
                # 这个开关会改变"5 分钟内失败 N 次"的计数结果，不能有隐含默认值。
                merge_multiline=self._merge_windows.get(source.name) is not None,
                window_seconds=self._merge_windows.get(source.name),
                host_default=source.host or "localhost",
            )
            try:
                limit = self.app.targets.max_events
                stream = preprocessor.iter_events(self.reader, source)
                truncated = False
                if limit > 0:
                    # 多取一条只为判断"是否还有更多"，截断前内存严格 O(limit)
                    events = list(islice(stream, limit + 1))
                    if len(events) > limit:
                        events = events[:limit]
                        truncated = True
                else:
                    events = list(stream)
                close = getattr(stream, "close", None)
                if close is not None:
                    close()
                events_by_source[source.name] = events
                if truncated:
                    self.warnings.append(
                        f"日志源 {source.name} 的事件数超过 targets.max_events={limit}，"
                        f"已截断为前 {limit} 条：依赖它的规则结论只覆盖前 {limit} 条日志"
                    )
            except Exception as exc:  # noqa: BLE001 - 单源读失败不该中断整轮
                mark_unreadable(coverage, f"解析失败：{type(exc).__name__}: {exc}")
                events_by_source[source.name] = []
                self.warnings.append(
                    f"日志源 {source.name} 解析失败（{type(exc).__name__}: {exc}），"
                    "依赖它的规则本轮无结论"
                )
                continue
            coverage.lines = preprocessor.stats.lines

        # ---- 3. 组装 Context 并并发执行
        ctx = Context(
            reader=self.reader,
            config=self.app,
            cache=state,
            logger=self.logger,
            dry_run=self.app.tool.dry_run,
            extras={
                "events_by_source": events_by_source,
                "events": [e for evs in events_by_source.values() for e in evs],
                "log_sources": sources,
                "reused_sources": [name for name, flag in reused.items() if flag],
                "run_id": run_id,
                "config_digest": self.loaded.digest,
                # 完整性检查的目标清单与豁免清单来自站点配置，不属于规则定义。
                # 早前没注入，内置 file_integrity 规则一直空转（见 docs/a-delivery-m3.md）
                "baseline_paths": list(self.app.targets.baseline_paths),
                # 落盘基线：找不到时 `_resolve_baseline_path` 已写过 warning，这里不重复。
                # 不注入的后果是 `file_integrity` 退化成"现场自比"、恒 0 条 —— 与"没有差异"同形。
                "baseline_path": self._resolve_baseline_path(),
                "whitelist": list(self.app.targets.whitelist),
            },
        )

        available = {
            source.name
            for source, coverage in zip(sources, coverages)
            if coverage.status == STATUS_OK
        }
        tasks, checkpoint_stats = self._run_tasks(
            rules,
            ctx,
            available,
            reused,
            cached_findings,
            configured=set(reused),
            state=state,
        )

        # ---- 4. 去重 + 汇总
        window = int(self.app.alert.dedup_window_minutes)
        emitted: list[Finding] = []
        suppressed: list[Finding] = []
        for finding in self._collect_findings(tasks, coverages, sources):
            try:
                send, _reason = state.should_emit(
                    finding.fingerprint,
                    rule_id=finding.rule_id,
                    level=finding.level,
                    host=finding.host,
                    subject=finding.subject,
                    window_minutes=window,
                    now=started,
                    run_id=run_id,
                )
            except Exception as exc:  # noqa: BLE001 - 状态库写失败不能丢结论
                self.warnings.append(f"去重状态写入失败（{exc}），本条按新发现处理")
                send = True
            (emitted if send else suppressed).append(finding)

        finished = _utcnow()
        result = RunResult(
            run_id=run_id,
            started_at=started,
            finished_at=finished,
            mode=mode,
            tasks=tasks,
            findings=emitted,
            suppressed=suppressed,
            coverage=coverages,
            warnings=list(self.warnings),
            reused_sources=reused,
            dry_run=self.app.tool.dry_run,
            config_digest=self.loaded.digest,
            checkpoints=checkpoint_stats,
        )

        self._persist(state, result, signatures, reused, tasks)
        return result

    # ---------------------------------------------------------------- 规则执行
    def _run_tasks(
        self,
        rules: Sequence[RuleDef],
        ctx: Context,
        available: set[str],
        reused: dict[str, bool],
        cached_findings: dict[str, list[Finding]],
        *,
        configured: set[str],
        state: StateStore | None = None,
    ) -> tuple[list[task_mod.TaskResult], list[dict[str, Any]]]:
        results: dict[str, task_mod.TaskResult] = {}
        pending: list[RuleDef] = []

        for rule in rules:
            source = str(rule.params.get("source") or "")
            if source and reused.get(source):
                cached = [
                    f for f in cached_findings.get(source, []) if f.rule_id == rule.id
                ]
                results[rule.id] = task_mod.TaskResult(
                    rule_id=rule.id,
                    checker_id=rule.checker,
                    status=task_mod.STATUS_REUSED,
                    findings=cached,
                    source=source,
                )
                continue
            if source and source not in available:
                # 依赖的日志源没有数据：结论为空，但**必须**与"读了没问题"区分开。
                # 这里刻意分成两种话术，因为修法完全不同：
                #   未配置 → 改配置；未读到 → 查目标机上的路径/权限
                is_configured = source in configured
                results[rule.id] = task_mod.TaskResult(
                    rule_id=rule.id,
                    checker_id=rule.checker,
                    status=task_mod.STATUS_BLOCKED,
                    source=source,
                    message=(
                        f"日志源 {source!r} 未读到（候选路径都不存在），本条无结论"
                        if is_configured
                        else f"规则引用的日志源 {source!r} 未在 targets.log_sources 中配置，"
                        "本条无结论（配置不一致）"
                    ),
                )
                if not is_configured:
                    self.warnings.append(
                        f"规则 {rule.id!r} 的 params.source={source!r} "
                        "没有对应的 log_sources 条目，这条规则永远不会产出结论"
                    )
                continue
            pending.append(rule)

        if not pending:
            return [results[rule.id] for rule in rules], []

        # 完整性规则没有目标清单时，结论为空且与"文件都没变"长得一样。
        # 与"日志源未配置"同一条原则：无结论必须出声。
        for rule in pending:
            if rule.checker != "file_integrity":
                continue
            if rule.params.get("roots") or self.app.targets.baseline_paths:
                continue
            self.warnings.append(
                f"规则 {rule.id!r} 没有巡检目标（params.roots 与 targets.baseline_paths "
                "都为空），本条不产出任何结论 —— 这不代表文件没有被篡改"
            )

        workers = max(1, min(self.max_workers, len(pending)))

        #: 断点续检：只有哈希校验类规则需要进度句柄，其余规则共用同一个 ctx
        checkpoints: dict[str, HashCheckpoint] = {}
        contexts: dict[str, Context] = {}
        for rule in pending:
            checkpoint = self._checkpoint_for(rule, state) if state is not None else None
            if checkpoint is None:
                contexts[rule.id] = ctx
                continue
            checkpoints[rule.id] = checkpoint
            contexts[rule.id] = replace(
                ctx, extras={**ctx.extras, "hash_progress": checkpoint}
            )

        checkpoint_stats: list[dict[str, Any]] = []
        try:
            with self._engine_factory(workers) as pool:
                futures = {
                    pool.submit(
                        task_mod.execute,
                        rule,
                        contexts[rule.id],
                        timeout=self.task_timeout,
                        resolver=self._resolver,
                    ): rule
                    for rule in pending
                }
                for future, rule in futures.items():
                    try:
                        results[rule.id] = future.result()
                    except Exception as exc:  # pragma: no cover - execute 内部已兜底
                        results[rule.id] = task_mod.TaskResult(
                            rule_id=rule.id,
                            checker_id=rule.checker,
                            status=task_mod.STATUS_ERROR,
                            message=f"调度失败：{type(exc).__name__}: {exc}",
                        )
        finally:
            # 这一段的语义比代码长，值得写清：
            #   任务成功 → finish()：清明细，下一轮全部重算（绝不能拿缓存当结果）
            #   失败/超时/进程被中断 → abort()：只落盘不清，下次从这里接着算
            for rule_id, checkpoint in checkpoints.items():
                stats = checkpoint.stats()
                stats["rule_id"] = rule_id
                outcome = results.get(rule_id)
                completed = outcome is not None and outcome.status == task_mod.STATUS_OK
                if completed:
                    checkpoint.finish()
                else:
                    checkpoint.abort()
                stats["status"] = "completed" if completed else "pending"
                checkpoint_stats.append(stats)

        return [results[rule.id] for rule in rules], checkpoint_stats

    def _checkpoint_for(
        self, rule: RuleDef, state: StateStore
    ) -> HashCheckpoint | None:
        """给需要断点的规则建进度句柄（FR-9.3）。

        只认 ``file_integrity``：它才是"几万个文件、每个都要算 SHA-256"的那个。
        目标清单与校验器同源：``params.roots`` → ``targets.baseline_paths``。
        两处都空时不做断点 —— 会话键要由目标清单算，没有清单就没有身份。
        """
        if not self.resume or rule.checker != "file_integrity":
            return None
        params = rule.params or {}
        roots = [str(item) for item in (params.get("roots") or [])]
        if not roots:
            roots = [str(item) for item in self.app.targets.baseline_paths]
        if not roots:
            return None
        algorithm = str(params.get("algorithm") or "sha256")
        return HashCheckpoint(
            state,
            session=session_key(roots=roots, algorithm=algorithm, host=self._host),
            algorithm=algorithm,
            roots=roots,
            host=self._host,
        )

    # ---------------------------------------------------------------- 汇总
    def _collect_findings(
        self,
        tasks: Sequence[task_mod.TaskResult],
        coverages: Sequence[SourceCoverage],
        sources: Sequence[LogSource],
    ) -> list[Finding]:
        collected: list[Finding] = []
        for item in tasks:
            if item.status in (task_mod.STATUS_OK, task_mod.STATUS_REUSED):
                collected.extend(item.findings)

        # 日志源缺失 → info 级 data_source_missing（契约 §5.3：不中断本轮）
        for coverage, source in zip(coverages, sources):
            finding = missing_finding(coverage, source)
            if finding is not None:
                collected.append(finding)

        # `Finding.host` 由**引擎**统一注入（契约 §二：checker 不填，填了就是越界）。
        # 不注入的后果不是报错，是每条结论都写 `localhost`：邮件主题、syslog 报文、
        # 报告"受检主机"列全印它，而 host 还进指纹 —— 多主机归集时同一问题会互相吞。
        # 无条件覆盖（而不是"仅当为 localhost 时覆盖"）是刻意的：契约说 checker 不填，
        # 填了任何值都属越界，统一改写比"猜哪个值可信"更可靠。
        if self._host and self._host != "localhost":
            collected = [replace(item, host=self._host) for item in collected]
        return collected

    def _resolve_baseline_path(self) -> str | None:
        """找到「落盘基线」文件就返回路径，都没有返回 ``None``。

        ## 为什么这件事必须在引擎里做

        ``file_integrity`` 有三种"0 条"：真没差异 / 没基线 / 基线路径没传进来。
        前两种在报告上完全同形。契约 §5.4 的口径是"读不到 ≠ 没问题"，
        所以引擎的职责是**把第三种消灭掉**：能找到就注入，找不到就在 ``warnings``
        里明确写一句。只做注入不做声明，等于把沉默从 checker 挪到引擎。

        ## 只注入"确实存在的文件"

        不注入一个不存在的路径：``Baseline.load`` 会抛 ``FileNotFoundError``，
        而 checker 侧拿到异常只能退化 —— 退化后又回到"自己跟自己比"。
        检查一次是否存在比让异常在 20 层调用之后被吞掉便宜得多。

        ## 用 ``os.path.isfile`` 而不是 ``self.reader.exists``

        基线是**执行机的数据文件**，不是被巡检主机的文件：
        `inspect baseline accept` 把它写在本地 ``var/baseline/`` 下，
        `Baseline.load()` 也是直接读本地路径（不走 reader）。
        用 ``reader.exists`` 判断的后果是两种 Reader 都不对 —— 带 ``root`` 的
        ``FileReader`` 会去靶场目录里找，``SnapshotReader`` 会去清单里找，
        而回放恰恰要用真机上建的那份基线来对照。
        """
        base = getattr(self.loaded, "base_dir", None)
        explicit = str(getattr(self.app.targets, "baseline_file", "") or "")
        if explicit:
            # 显式配置优先，且**不去猜别的候选**：配了就按配的来。
            # 找不到就明说，不静默回落到 var/baseline —— 那会让"配错了"看起来像"没配"。
            if os.path.isfile(explicit):
                return explicit
            tried = [explicit]
        else:
            tried = []
            for relative in BASELINE_CANDIDATES:
                if base is None:
                    break
                # normpath：候选里有 `../`，不归一化的话注入的字符串是
                # `config/../var/baseline/baseline.json`，与 `accept` 打印的路径不同形 ——
                # 排查时两个人对不上同一个文件，比路径错更难查。
                candidate = os.path.normpath(str(base / relative))
                tried.append(candidate)
                if os.path.isfile(candidate):
                    return candidate

        if self.app.targets.baseline_paths:
            if explicit:
                hint = (
                    f"`targets.baseline_file` 指向的 {explicit!r} 不存在；"
                    "配了就不再回落到默认位置 —— 请修正路径或删掉该项改用默认探测"
                )
            else:
                hint = (
                    "先执行 `inspect baseline accept --roots ... --reason 初始化`，"
                    "或在 `targets.baseline_file` 里显式指定基线文件"
                )
            self.warnings.append(
                "未找到落盘基线（已试：{}）；file_integrity 退化为「现场自比」，"
                "本轮对「文件是否被修改」**没有结论** —— 0 条不等于文件没被动过。"
                "{}。".format("、".join(tried) or "（无候选路径）", hint)
            )
        return None


    # ---------------------------------------------------------------- 落盘
    def _persist(
        self,
        state: StateStore,
        result: RunResult,
        signatures: dict[str, str],
        reused: dict[str, bool],
        tasks: Sequence[task_mod.TaskResult],
    ) -> None:
        """把本轮的源签名与该源产出的结论写回状态库（供下轮增量复用）。"""
        by_source: dict[str, list[Finding]] = {}
        for item in tasks:
            if item.source and item.status in (task_mod.STATUS_OK, task_mod.STATUS_REUSED):
                by_source.setdefault(item.source, []).extend(item.findings)

        for source_name, signature in signatures.items():
            coverage = next(
                (c for c in result.coverage if c.name == source_name), None
            )
            path = coverage.path if coverage else None
            try:
                stat = self.reader.stat(path) if path else None
            except READ_ERRORS:
                stat = None
            try:
                state.save_source(
                    source_name,
                    signature=signature,
                    path=path,
                    inode=getattr(stat, "inode", 0),
                    size=getattr(stat, "size", 0),
                    mtime=getattr(stat, "mtime", 0.0),
                    lines=coverage.lines if coverage else 0,
                    findings=by_source.get(source_name, []),
                    now=result.finished_at,
                )
            except Exception as exc:  # noqa: BLE001
                result.warnings.append(f"增量状态写入失败（{source_name}）：{exc}")

        try:
            state.record_run(
                result.run_id,
                started_at=result.started_at,
                finished_at=result.finished_at,
                config_digest=result.config_digest,
                mode=result.mode,
                findings=len(result.findings),
                suppressed=len(result.suppressed),
                failed=len(result.failed_tasks),
                summary=result.summary(),
            )
        except Exception as exc:  # noqa: BLE001
            result.warnings.append(f"巡检记录写入失败：{exc}")

        # M5 快照：整轮结论（含证据行）落库，``inspect report`` 才有东西可回放。
        # 写失败**不能**让巡检失败 —— 拿不到快照只是"这一轮没法事后出报告"，
        # 而中断巡检是"这一轮白跑了"。所以只记警告。
        try:
            state.save_snapshot(
                result.run_id,
                result_to_payload(result),
                created_at=result.finished_at,
                config_digest=result.config_digest,
                keep=int(getattr(self.app.cache, "snapshot_keep", 0) or 0),
            )
        except Exception as exc:  # noqa: BLE001
            result.warnings.append(
                f"巡检快照写入失败（这一轮将无法用 inspect report 回放）：{exc}"
            )

    # ---------------------------------------------------------------- 配置视图
    def _log_sources(self) -> list[LogSource]:
        sources: list[LogSource] = []
        self._merge_windows = {}
        for item in self.app.targets.log_sources:
            sources.append(LogSource.from_config(item.model_dump()))
            self._merge_windows[item.name] = item.merge_window_seconds
        return sources


def _rules_signature(rules: Sequence[RuleDef]) -> str:
    """生效规则集的指纹。

    配置指纹（``loaded.digest``）只覆盖配置文件与规则文件的**字节内容**，
    命令行 ``-s ssh_brute_force.params.failed_attempts=5`` 这种覆盖不在里面。
    增量缓存若只看 digest，现场调完阈值重跑会拿到旧结论 —— 这正是最需要它准的时候。
    """
    payload = []
    for rule in sorted(rules, key=lambda item: item.id):
        params = json.dumps(
            rule.params, sort_keys=True, ensure_ascii=False, default=str
        )
        payload.append(f"{rule.id}|{rule.checker}|{rule.level}|{params}")
    return hashlib.sha256("\n".join(payload).encode("utf-8")).hexdigest()[:16]


__all__ = [
    "InspectionEngine",
    "MODE_AUTO",
    "MODE_FULL",
    "MODE_INCREMENTAL",
    "RunResult",
]
