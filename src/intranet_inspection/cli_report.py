"""``inspect report`` —— 从**一轮已发生的巡检**生成 Markdown + HTML 报告（M5 入口）。

两条路，区别只有一句话：**报告要写的是"当时发生了什么"，不是"现在再跑一遍"**。

```
inspect report                 # 回放状态库里最近一轮快照（默认，不重跑）
inspect report --fresh         # 现场跑一轮，再出报告（会投递告警通道）
inspect report --run <run_id>  # 回放指定的一轮
```

为什么默认改成回放
------------------
以前这个命令是 ``run + 落盘`` 两步合一，注释里写着"findings 没有持久化，第二次进程
拿不回来"。这在**守护模式**下是致命的：``inspect daemon`` 每 5 分钟跑一轮，报告如果
每次都现场跑，等于多出来一整轮巡检；更糟的是重跑会拿到新的 ``run_id`` 与时间戳，
而冷静期会把大部分告警压下去 —— 报告最终写成「0 条告警」，读者以为**风险消失了**。

现在引擎每轮结束会写一份快照（``engine/snapshot.py``），报告从快照回放：
``run_id``、时间、证据行、失败清单全是当初那份。

回放**不投递告警**，这是刻意的
------------------------------
``--fresh`` 那一轮已经按配置投递过了（或者按影子模式没投）。回放再发一次就是
重复打扰，而且同一份报告看三次就发三封邮件。所以回放路径：
``pipeline.store = None``、``channels = ()`` —— 既不动 ``alert_state.json``，
也不碰任何通道。

代价（必须说清楚）：告警层（C 的 ``AlertPipeline``）**当时自己的冷静期判定**不在
快照里，回放时不再重现。所以回放出的「抑制 N 条」只有引擎层那一份。
报告末尾会显式标注"快照回放、未重新判定告警层冷静期"，不让人误以为是同一回事。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Optional

import typer
from rich.console import Console
from rich.table import Table

from .alert import (
    AlertPipeline,
    DedupePolicy,
    JsonStateStore,
    bundle_from_result,
    channels_from_config,
)
from .alert.models import SEVERITY_ORDER
from .compliance import build_matrix, load_compliance, load_rule_ids
from .compliance.loader import ComplianceMap
from .config.loader import LoadedConfig, load_config
from .engine import InspectionEngine
from .engine.errors import EngineError
from .engine.snapshot import payload_to_result
from .engine.state import StateStore
from .models import Severity
from .report import write_reports

console = Console()

MODE_CHOICES = ("auto", "full", "incremental")
ALERT_STATE_NAME = "alert_state.json"

#: 报告来源。``fresh`` = 现场跑了一轮；``replay`` = 从快照回放。
#: 终端与报告头部都按它改口径，不能混着写。
SOURCE_FRESH = "fresh"
SOURCE_REPLAY = "replay"


@dataclass
class ReportOutcome:
    """一次 ``inspect report`` 的全部结果。纯数据，便于测试断言。"""

    paths: dict[str, Path] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    total: int = 0
    suppressed: int = 0
    undetermined: int = 0
    covered: int = 0
    clauses: int = 0
    channels: list[str] = field(default_factory=list)
    delivery_errors: list[str] = field(default_factory=list)
    conclusion_complete: bool = True
    exit_code: int = 0
    #: ``fresh`` / ``replay`` —— 见模块常量。终端输出靠它决定"通道"那一行怎么写
    source: str = SOURCE_FRESH
    #: 这份报告写的是哪一轮
    run_id: str = ""
    finished_at: str = ""
    #: 这份报告是否做过脱敏导出（``--redact``）
    redacted: bool = False
    #: 这一轮的引擎结果（``RunResult``）。只给 ``inspect run --report`` 用：
    #: 它要在终端打印"本轮告警"明细，而明细只存在于 ``RunResult.findings`` 里。
    #: 不给这个字段，``run --report`` 就只能再跑一次引擎——那正是要消灭的事。
    result: Optional[object] = None


def _compliance_path(rules_files: list[str], fallback: Path) -> Path:
    """从 ``rules.files`` 里挑出等保映射那份。

    不按位置取（``files[1]``）：那份列表的先后是给人看的，改顺序不该让映射失效。
    按"文件名含 compliance"取，取不到再退回约定路径 —— 两个都找不到时
    :func:`load_compliance` 会抛带路径的错，比这里猜一个空对象强。
    """
    for item in rules_files:
        candidate = Path(item)
        if "compliance" in candidate.name.lower():
            return candidate
    return fallback


def _check_mode(mode: str) -> None:
    if mode not in MODE_CHOICES:
        raise ValueError(f"mode 只能是 {'/'.join(MODE_CHOICES)}，收到 {mode!r}")


# ------------------------------------------------------------------ 两条入口
def run_report(
    config: Optional[str] = None,
    *,
    out_dir: Optional[str] = None,
    mode: str = "auto",
    keep: Optional[int] = None,
    dry_run: Optional[bool] = None,
    cli_overrides: Optional[dict[str, object]] = None,
    fallback_compliance: Path = Path("rules/compliance.yaml"),
    host: Optional[str] = None,
    redact: bool = False,
) -> ReportOutcome:
    """**现场跑一轮**并写报告（``--fresh``）。不打印、不退出。"""
    _check_mode(mode)

    overrides = dict(cli_overrides or {})
    if dry_run is not None:
        overrides["tool.dry_run"] = dry_run
    loaded = load_config(config, cli_overrides=overrides)

    result = InspectionEngine(loaded).run(mode=mode)
    return _render(
        loaded,
        result,
        out_dir=out_dir,
        keep=keep,
        host=host,
        fallback_compliance=fallback_compliance,
        replay=False,
        redact=redact,
    )


def report_from_snapshot(
    config: Optional[str] = None,
    *,
    run_id: Optional[str] = None,
    out_dir: Optional[str] = None,
    keep: Optional[int] = None,
    cli_overrides: Optional[dict[str, object]] = None,
    fallback_compliance: Path = Path("rules/compliance.yaml"),
    host: Optional[str] = None,
    redact: bool = False,
) -> ReportOutcome:
    """从**快照回放**出报告（默认路径）。不重跑、不投递、不碰 ``alert_state.json``。"""
    loaded = load_config(config, cli_overrides=dict(cli_overrides or {}))
    payload = _load_payload(loaded, run_id)
    result = payload_to_result(payload)
    return _render(
        loaded,
        result,
        out_dir=out_dir,
        keep=keep,
        host=host,
        fallback_compliance=fallback_compliance,
        replay=True,
        redact=redact,
    )


def report_from_result(
    loaded: LoadedConfig,
    result: Any,
    *,
    out_dir: Optional[str] = None,
    keep: Optional[int] = None,
    host: Optional[str] = None,
    fallback_compliance: Path = Path("rules/compliance.yaml"),
    redact: bool = False,
) -> ReportOutcome:
    """用**已经跑完**的那一轮出报告（``inspect run --report``）。

    与 :func:`run_report` 的差别只有一处：不再构造 ``InspectionEngine``。
    进了 :func:`_render` 之后完全同路 —— 模板、通道、合规矩阵、保留策略
    都是同一份代码，所以"终端看到的那一轮"和"报告写的那一轮"必然是同一轮。

    为什么不能直接调 :func:`run_report`：那会**再跑一次引擎**。两次运行的
    ``run_id``、耗时、冷静期状态都不同，报告和终端就对不上了 —— 而"两个来源
    各说一套"正是这一层反复要消灭的东西。
    """
    return _render(
        loaded,
        result,
        out_dir=out_dir,
        keep=keep,
        host=host,
        fallback_compliance=fallback_compliance,
        replay=False,
        redact=redact,
    )


def _load_payload(loaded: LoadedConfig, run_id: Optional[str]) -> dict[str, Any]:
    """取出要回放的那份快照。找不到时给出**能照着做**的错误。"""
    with StateStore(loaded.app.cache.db_path) as store:
        payload = (
            store.load_snapshot(run_id) if run_id else store.latest_snapshot()
        )
        known = [str(row["run_id"]) for row in store.snapshot_runs(5)]

    if payload is not None:
        return payload
    if run_id:
        hint = f"；最近可回放的：{', '.join(known)}" if known else "；状态库里还没有任何快照"
        raise EngineError(f"找不到快照 {run_id}{hint}")
    raise EngineError(
        "状态库里还没有巡检快照：先跑一轮 inspect run，"
        "或直接 inspect report --fresh（现场跑一轮再出报告）"
    )


# ------------------------------------------------------------------ 共用尾部
def _prepare_bundle(loaded: LoadedConfig, result: Any, fallback_compliance: Path, replay: bool):
    """CLI 和只读看板共用回放口径，不在此处投递或生成报告文件。"""
    app = loaded.app

    cmap: ComplianceMap = load_compliance(
        _compliance_path(list(app.rules.files), fallback_compliance)
    )
    # 映射与规则不自洽时**照样出报告**，但要在报告里能看出来。
    # 这里不自作主张退出：报告本身是排查材料，配置错了更需要看到这一轮的结论。
    problems = cmap.validate(load_rule_ids(_fallback_builtin(app.rules.files, cmap)))

    enabled = [
        task.rule_id for task in getattr(result, "tasks", ()) if getattr(task, "ok", False)
    ]

    if replay:
        # ``store=None`` 是"不重新判定"的实现方式：没有历史状态，每条都是首次出现。
        # 用"窗口设 0"那种写法不行 —— 那会顺手改掉 Decision 里报给报告的数字。
        pipeline = AlertPipeline(
            dedupe_policy=DedupePolicy(
                windows={
                    level: timedelta(minutes=int(app.alert.dedup_window_minutes))
                    for level in Severity
                }
            ),
            store=None,
            channels=(),
            compliance=cmap,
            enabled_rule_ids=enabled or None,
        )
    else:
        # **channels 一律留空**，投递统一在下面显式做一次。
        # 早先这里把通道塞进 pipeline，``bundle_from_result`` 会先投一遍（流水线内部
        # 按 ``dry_run`` 决定投不投），本函数随后又投一遍 —— 每个通道收到两份。
        pipeline = AlertPipeline(
            dedupe_policy=DedupePolicy(
                windows={
                    level: timedelta(minutes=int(app.alert.dedup_window_minutes))
                    for level in Severity
                }
            ),
            store=JsonStateStore(Path(app.cache.db_path).parent / ALERT_STATE_NAME),
            channels=(),
            compliance=cmap,
            enabled_rule_ids=enabled or None,
        )
    bundle = bundle_from_result(result, pipeline=pipeline, replay=replay)
    return bundle, pipeline, cmap, problems


def _render(
    loaded: LoadedConfig,
    result: Any,
    *,
    out_dir: Optional[str],
    keep: Optional[int],
    host: Optional[str],
    fallback_compliance: Path,
    replay: bool,
    redact: bool = False,
) -> ReportOutcome:
    """把一份 ``RunResult`` 走完告警 → 合规矩阵 → 落盘。

    两种来源共用这一段，唯一的差别在**通道**与**流水线的去重状态**：
    现场跑要投递（且只投一次）、回放两样都不碰。
    """
    app = loaded.app
    bundle, pipeline, cmap, problems = _prepare_bundle(loaded, result, fallback_compliance, replay)

    finished_at = getattr(result, "finished_at", None)
    # 存"本地时间的人读格式"而不是 ISO：这个字段只用于展示（终端与报告头），
    # 存 ISO 会让两处各写一次 ``T`` 替换，两处早晚不一致
    outcome = ReportOutcome(
        source=SOURCE_REPLAY if replay else SOURCE_FRESH,
        redacted=redact,
        run_id=str(getattr(result, "run_id", "") or ""),
        finished_at=finished_at.astimezone().strftime("%Y-%m-%d %H:%M:%S")
        if finished_at
        else "",
    )

    # 通道投递放在报告之前：报告是"这一轮发生了什么"的记录，通道失败也必须先落盘，
    # 由报告里的 delivery_errors 交代，而不是因为发信失败就没有报告。
    if replay:
        # 回放**连通道都不枚举**：那一轮已经发过了，再发就是重复打扰；
        # 而枚举通道会去解析 smtp 凭据之类的东西 —— 回放和那些配置毫无关系，
        # 不该因为它而失败。也不写 delivery_errors：什么都没失败，
        # 写进去会让报告出现"通知投递失败"，而真相是"本次不投递"（见 extra）。
        pass
    elif app.tool.dry_run:
        outcome.channels = [channel.name for channel in channels_from_config(app.alert)]
        outcome.delivery_errors = ["dry_run：通道未投递"]
    else:
        for channel in channels_from_config(app.alert):
            try:
                channel.emit(bundle)
                outcome.channels.append(channel.name)
            except Exception as exc:  # noqa: BLE001  与流水线同口径：通道故障不吞告警
                outcome.channels.append(f"{channel.name}(失败)")
                outcome.delivery_errors.append(f"{channel.name}: {exc}")
                bundle.delivery_errors.append(f"{channel.name}: {exc}")

    hits = [alert.finding for alert in (*bundle.alerts, *bundle.suppressed)]
    matrix = build_matrix(cmap, hits, enabled_rule_ids=pipeline.enabled_rule_ids)

    target_dir = Path(out_dir or app.report.output_dir)
    effective_keep = app.report.keep if keep is None else keep
    extra: dict[str, object] = {"note": "由 inspect report 生成"}
    if replay:
        # 报告头必须自己说清"这不是现场跑的"，否则被当成实时结论。
        # 首行的"快照回放"由模板加，这里只补 run_id 与三件没做的事
        extra["snapshot_replay"] = (
            f"run_id={outcome.run_id}（{outcome.finished_at}）；"
            "未重新巡检、未重新判定告警层冷静期、未投递告警通道"
        )
    if problems:
        # 映射与规则不自洽时**照样出报告**，但把问题写进报告末尾：
        # 这份报告是排查材料，配置错了更需要看到这一轮的结论，而不是拿退出码挡住它。
        extra["compliance_problems"] = problems
    outcome.paths = write_reports(
        bundle,
        target_dir,
        matrix=matrix,
        cmap=cmap,
        host=host or app.targets.host or "localhost",
        extra=extra,
        # 8.1.4.7 的覆盖范围 = 配置里登记的路径。这个值必须由配置带进去，
        # 模板不许自己写一份 —— 写死的清单会跟实际配置走散（详见 generator 的注释）。
        baseline_paths=list(app.targets.baseline_paths or ()),
        keep=effective_keep,
        redact=redact,
    )

    outcome.counts = bundle.counts()
    outcome.total = bundle.total
    outcome.suppressed = bundle.suppressed_count
    outcome.undetermined = bundle.undetermined_total
    outcome.covered = matrix.covered_count
    outcome.clauses = matrix.total
    outcome.conclusion_complete = bundle.conclusion_complete
    outcome.exit_code = result.exit_code
    outcome.result = result
    return outcome


def _fallback_builtin(rules_files: list[str], cmap: ComplianceMap) -> Path:
    """找 ``builtin.yaml`` 做双向核对；找不到就返回一个不存在的路径（validate 会报空）。

    刻意不猜：``rules.files`` 里没有规则文件说明配置本身有问题，此时"跳过核对"
    比"猜一份别人的规则文件"安全 —— 后者会让覆盖数看着正常而实际对的是别的规则集。
    """
    for item in rules_files:
        candidate = Path(item)
        if "builtin" in candidate.name.lower() or "rule" == candidate.stem.lower():
            return candidate
    return Path("rules/builtin.yaml")


def print_outcome(outcome: ReportOutcome, *, title: str = "报告已生成") -> None:
    """终端输出。表格里只放"看报告前最该知道的三件事"：条数、覆盖、通道。"""
    table = Table(title=title, show_header=False, box=None)
    table.add_column("项", style="dim", no_wrap=True)
    table.add_column("值", overflow="fold")
    replay = outcome.source == SOURCE_REPLAY
    if replay:
        # 一行都不能省：把回放报告当成现场结论读，是最容易发生的误读
        when = outcome.finished_at or "时间未记录"
        table.add_row("来源", f"快照回放 {outcome.run_id}（{when}）")
    table.add_row("告警", f"{outcome.total} 条" + _by_severity(outcome.counts))
    if replay:
        # 回放不重判告警层冷静期，所以上面那个数字是"这一轮有几条结论"，
        # 不是"现在该发几条"。但 ``suppressed`` 里**引擎冷静期压住的那部分是真的**
        # （快照带着），两个数都要说，读者才知道少的是哪一块。
        table.add_row(
            "冷静期",
            f"引擎压住 {outcome.suppressed} 条；告警层冷静期未重判（回放不碰 alert_state）",
        )
    elif outcome.suppressed:
        # 「告警 0 条」在终端上会被读成「没问题」，而实际是「没重复通知」。
        # 这一行必须紧跟在告警数下面，不能只在报告文件里写。
        table.add_row("抑制", f"{outcome.suppressed} 条（冷静期内，问题仍在）")
    table.add_row(
        "结论完整",
        "是" if outcome.conclusion_complete else f"否（{outcome.undetermined} 项未判定）",
    )
    table.add_row("等保覆盖", f"{outcome.covered}/{outcome.clauses} 个控制点")
    if outcome.redacted:
        table.add_row("脱敏", "已脱敏（raw_lines 占位，IPv4 / 邮箱 / 家目录用户名遮盖）")
    if replay:
        table.add_row("通道", "快照回放，未投递（要投递用 --fresh）")
    else:
        table.add_row("通道", "、".join(outcome.channels) or "（未配置）")
    if outcome.delivery_errors and not replay:
        table.add_row("投递异常", "；".join(outcome.delivery_errors))
    console.print(table)
    for label, path in outcome.paths.items():
        console.print(f"  {label:<9} {path}", soft_wrap=True)


def _by_severity(counts: dict[str, int]) -> str:
    parts = [f"{level.value} {counts.get(level.value, 0)}" for level in SEVERITY_ORDER]
    return "（" + " / ".join(parts) + "）" if any(counts.values()) else ""


# --------------------------------------------------------------------- CLI


def report_command(
    config: Optional[str] = typer.Option(None, "--config", "-c", help="配置文件路径"),
    out_dir: Optional[str] = typer.Option(None, "--out", "-o", help="报告输出目录（默认取配置）"),
    fresh: bool = typer.Option(
        False,
        "--fresh",
        help="现场跑一轮再出报告（会投递告警通道）；不加则回放最近一轮快照",
    ),
    run_id: Optional[str] = typer.Option(
        None, "--run", help="回放指定 run_id（默认最近一轮；inspect state show 可查）"
    ),
    mode: str = typer.Option(
        "auto", "--mode", help="仅 --fresh 有效：auto / full / incremental"
    ),
    keep: Optional[int] = typer.Option(
        None, "--keep", help="只保留最近 N 轮报告（不填取配置里的 report.keep，0 = 不清理）"
    ),
    dry_run: Optional[bool] = typer.Option(
        None, "--dry-run/--no-dry-run", help="仅 --fresh 有效：影子模式，出报告但不投递"
    ),
    set_: Optional[list[str]] = typer.Option(
        None, "--set", "-s", help="命令行覆盖配置，如 -s engine.max_workers=4，可重复"
    ),
    fail_on_high: bool = typer.Option(
        True,
        "--fail-on-high/--no-fail-on-high",
        help="存在高危时退出码为 1，便于 cron 判定（与 run 同口径）",
    ),
    redact: bool = typer.Option(
        False,
        "--redact",
        help="脱敏导出：raw_lines 原文占位，IPv4 / 邮箱 / 家目录用户名遮盖（md/html/json 三份同步）",
    ),
) -> None:
    """生成 Markdown + HTML 报告。

    默认**回放最近一轮快照**（不重跑、不投递）；要现场跑一轮请加 ``--fresh``。
    """
    from .cli import _parse_sets  # 复用 A 的 ``-s key=value`` 解析，避免两份口径

    try:
        _check_mode(mode)
        overrides = _parse_sets(set_)
        if fresh:
            outcome = run_report(
                config,
                out_dir=out_dir,
                mode=mode,
                keep=keep,
                dry_run=dry_run,
                cli_overrides=overrides,
                redact=redact,
            )
        else:
            if run_id is not None or mode != "auto" or dry_run is not None:
                # 说清楚，而不是默默忽略 —— 用户以为自己在改行为，实际没生效
                console.print(
                    "提示：--run / --mode / --dry-run 只对 --fresh 有意义，本次为快照回放",
                    style="yellow",
                )
            outcome = report_from_snapshot(
                config,
                run_id=run_id,
                out_dir=out_dir,
                keep=keep,
                cli_overrides=overrides,
                redact=redact,
            )
    except Exception as exc:  # noqa: BLE001  配置/引擎错误都要给出可读原因
        console.print(f"报告生成失败：{exc}", style="red", markup=False, highlight=False)
        raise typer.Exit(code=2) from None

    print_outcome(outcome)
    code = outcome.exit_code if fail_on_high else 0
    raise typer.Exit(code=code)
