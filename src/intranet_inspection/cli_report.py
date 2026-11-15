"""``inspect report`` —— 跑一轮巡检并落盘报告（M5 的 CLI 入口）。

A 的 ``cli.py`` 里这个命令一直是骨架（``console.print("骨架阶段")``），
而报告层（模板、告警、合规矩阵）早就齐了 —— 也就是**交付物在，但没有一个能用命令行
触发的入口**。验收时"怎么生成报告"只能答"跑 ``tools/c_acceptance.py``"，那对交付方是
不可接受的。本模块把它补上，并刻意做成 ``run + 落盘`` 两步合一：

    配置 → 引擎（A）→ 告警流水线（C）→ 合规矩阵（C）→ 报告（C）

为什么不拆成"先 run 再 report 两次调用"：``RunResult`` 里的 findings 没有持久化
（引擎只把指纹与缓存写进状态库），第二次进程拿不回来。要拆的话得先做快照回放（FR-8，
B 的 M5），在它落地之前，``report`` 自己跑一轮才是诚实的做法。

用 ``--dry-run`` 可以让这一轮**只出报告、不发告警**（影子模式），适合先看报告再决定
要不要把通道接上。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Optional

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
from .config.loader import load_config
from .engine import InspectionEngine
from .models import Severity
from .report import write_reports

console = Console()

MODE_CHOICES = ("auto", "full", "incremental")
ALERT_STATE_NAME = "alert_state.json"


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
) -> ReportOutcome:
    """跑一轮并写报告。不打印、不退出 —— 打印与退出码交给调用方。"""
    if mode not in MODE_CHOICES:
        raise ValueError(f"mode 只能是 {'/'.join(MODE_CHOICES)}，收到 {mode!r}")

    overrides = dict(cli_overrides or {})
    if dry_run is not None:
        overrides["tool.dry_run"] = dry_run
    loaded = load_config(config, cli_overrides=overrides)
    app = loaded.app

    result = InspectionEngine(loaded).run(mode=mode)

    cmap: ComplianceMap = load_compliance(
        _compliance_path(list(app.rules.files), fallback_compliance)
    )
    # 映射与规则不自洽时**照样出报告**，但要在报告里能看出来。
    # 这里不自作主张退出：报告本身是排查材料，配置错了更需要看到这一轮的结论。
    problems = cmap.validate(load_rule_ids(_fallback_builtin(app.rules.files, cmap)))

    enabled = [task.rule_id for task in getattr(result, "tasks", ()) if getattr(task, "ok", False)]
    minutes = int(app.alert.dedup_window_minutes)
    pipeline = AlertPipeline(
        dedupe_policy=DedupePolicy(
            windows={level: timedelta(minutes=minutes) for level in Severity}
        ),
        store=JsonStateStore(Path(app.cache.db_path).parent / ALERT_STATE_NAME),
        channels=tuple(channels_from_config(app.alert)),
        compliance=cmap,
        enabled_rule_ids=enabled or None,
    )
    bundle = bundle_from_result(result, pipeline=pipeline)

    outcome = ReportOutcome()
    # 通道投递放在报告之前：报告是"这一轮发生了什么"的记录，通道失败也必须先落盘，
    # 由报告里的 delivery_errors 交代，而不是因为发信失败就没有报告。
    if app.tool.dry_run:
        outcome.channels = [channel.name for channel in pipeline.channels]
        outcome.delivery_errors = ["dry_run：通道未投递"]
    else:
        for channel in pipeline.channels:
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
        keep=effective_keep,
    )

    outcome.counts = bundle.counts()
    outcome.total = bundle.total
    outcome.suppressed = bundle.suppressed_count
    outcome.undetermined = bundle.undetermined_total
    outcome.covered = matrix.covered_count
    outcome.clauses = matrix.total
    outcome.conclusion_complete = bundle.conclusion_complete
    outcome.exit_code = result.exit_code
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
    table.add_row("告警", f"{outcome.total} 条" + _by_severity(outcome.counts))
    if outcome.suppressed:
        # 「告警 0 条」在终端上会被读成「没问题」，而实际是「没重复通知」。
        # 这一行必须紧跟在告警数下面，不能只在报告文件里写。
        table.add_row("抑制", f"{outcome.suppressed} 条（冷静期内，问题仍在）")
    table.add_row("结论完整", "是" if outcome.conclusion_complete else f"否（{outcome.undetermined} 项未判定）")
    table.add_row("等保覆盖", f"{outcome.covered}/{outcome.clauses} 个控制点")
    table.add_row("通道", "、".join(outcome.channels) or "（未配置）")
    if outcome.delivery_errors:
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
    mode: str = typer.Option(
        "auto", "--mode", help="auto（按配置）/ full（全量重跑）/ incremental（复用未变日志源）"
    ),
    keep: Optional[int] = typer.Option(
        None, "--keep", help="只保留最近 N 轮报告（不填取配置里的 report.keep，0 = 不清理）"
    ),
    dry_run: Optional[bool] = typer.Option(
        None, "--dry-run/--no-dry-run", help="影子模式：出报告但不投递告警通道"
    ),
    set_: Optional[list[str]] = typer.Option(
        None, "--set", "-s", help="命令行覆盖配置，如 -s engine.max_workers=4，可重复"
    ),
    fail_on_high: bool = typer.Option(
        True,
        "--fail-on-high/--no-fail-on-high",
        help="存在高危时退出码为 1，便于 cron 判定（与 run 同口径）",
    ),
) -> None:
    """跑一轮巡检并生成 Markdown + HTML 报告。

    等同于 ``inspect run`` 之后再落盘 —— 一次调用同时产出告警与报告。
    """
    from .cli import _parse_sets  # 复用 A 的 ``-s key=value`` 解析，避免两份口径

    try:
        outcome = run_report(
            config,
            out_dir=out_dir,
            mode=mode,
            keep=keep,
            dry_run=dry_run,
            cli_overrides=_parse_sets(set_),
        )
    except Exception as exc:  # noqa: BLE001  配置/引擎错误都要给出可读原因
        console.print(f"报告生成失败：{exc}", style="red", markup=False, highlight=False)
        raise typer.Exit(code=2) from None

    print_outcome(outcome)
    code = outcome.exit_code if fail_on_high else 0
    raise typer.Exit(code=code)
