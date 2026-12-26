"""CLI 入口。

第 1 周只保证命令骨架可运行；第 2 周（M2）把 ``run`` 接上了真实的配置解析，
并新增 ``inspect config validate / show`` —— 现场排障时第一个要跑的命令。

CLI 是组员唯一会直接接触的入口，所以这里的每一条输出都要能直接回答
"我的配置到底被理解成什么了"：
``config show`` 打印**合并之后**的生效配置（默认值 + 文件 + 环境变量 + 命令行），
而不是把用户写的 YAML 原样回显 —— 后者看不出默认值填了什么、相对路径解析到了哪。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from .cli_baseline import baseline_app
from .config.errors import ConfigError
from .config.loader import check_config, load_config, parse_scalar
from .config.reload import ConfigWatcher
from .daemon import run_daemon
from .engine import EngineError, InspectionEngine, StateStore

MODE_CHOICES = ("auto", "full", "incremental")

app = typer.Typer(
    name="inspect",
    help="内网安全巡检与日志告警系统",
    no_args_is_help=True,
    add_completion=False,
)
config_app = typer.Typer(
    name="config",
    help="配置校验与查看",
    no_args_is_help=True,
)
app.add_typer(config_app, name="config")
state_app = typer.Typer(
    name="state",
    help="状态库：去重记忆与增量缓存（删了它下一轮会把老问题当新问题重发）",
    no_args_is_help=True,
)
app.add_typer(state_app, name="state")
# `inspect baseline show/accept/paths`（B 维护，实现在 cli_baseline.py）
app.add_typer(baseline_app, name="baseline")
# `inspect compliance check`（C 维护，实现在 cli_compliance.py）
# 归属说明：这段逻辑要进 CI，所以不能留在 tools/ 当一次性脚本（A 2026-11-12 定）
from .cli_compliance import compliance_app  # noqa: E402  需在 app 建好之后注册

app.add_typer(compliance_app, name="compliance")
# `inspect report`（C 维护，实现在 cli_report.py）
# 归属说明：A 的骨架里写着"报告生成在 M5 由 C 接入"，本模块即该接入点。
# 放在这里只做注册，逻辑全在 cli_report.py，避免和 A 的命令表反复冲突。
from .cli_report import report_command  # noqa: E402  必须在 app 建好之后才能注册

app.command(name="report")(report_command)

# `inspect selfcheck`（装机自证：六项，无外网无 pytest 也能跑）
# 与 `scripts/acceptance.py` 的分工：那个是开发机上的验收自检（跑 pytest），
# 这个是目标机上的安装自证（只碰包内 API），两者都用但都不替代对方。
from .selfcheck import selfcheck_command  # noqa: E402

app.command(name="selfcheck")(selfcheck_command)

# `inspect diff` —— 两次快照的差异对比（FR-8.3）
# 只读 `run_snapshot`，不重跑；不可比时退出码 2（与 `report` 无快照同口径）。
from .cli_diff import diff_command  # noqa: E402

app.command(name="diff")(diff_command)

# `inspect trust` —— 工具自身配置/规则文件的完整性台账（FR-3.5）
from .cli_trust import trust_app  # noqa: E402

app.add_typer(trust_app, name="trust")

console = Console()

VERSION = "0.1.0"

_CONFIG_HELP = "配置文件路径（缺省取 INSPECT_CONFIG 或 config/example.yaml）"


def _parse_sets(pairs: Optional[list[str]]) -> dict[str, object]:
    """``--set engine.max_workers=4`` → ``{"engine.max_workers": 4}``"""
    out: dict[str, object] = {}
    for item in pairs or []:
        key, sep, value = item.partition("=")
        if not sep or not key.strip():
            raise typer.BadParameter(f"--set 需要 key=value 形式，收到 {item!r}")
        out[key.strip()] = parse_scalar(value)
    return out


def _print_summary(loaded) -> None:
    summary = loaded.summary()
    console.print(f"配置文件：{summary['config']}（指纹 {summary['digest']}）")
    console.print(f"dry_run={summary['dry_run']}")
    console.print(f"日志源：{', '.join(summary['log_sources']) or '（未配置）'}")
    console.print(
        f"规则：{summary['rules_total']} 条，启用 {summary['rules_active']} 条"
        f"（{summary['rule_files']} 个规则文件）"
    )
    console.print(f"告警通道：{', '.join(summary['alert_channels']) or '（未配置）'}")
    if summary["overridden"]:
        pairs = ", ".join(f"{k}←{v}" for k, v in summary["overridden"].items())
        console.print(f"外部覆盖：{pairs}")
    for warning in loaded.warnings:
        console.print(f"提示：{warning}")


@app.command()
def version() -> None:
    """显示版本。"""
    console.print(f"inspect {VERSION}")


@app.command()
def checkers() -> None:
    """列出已注册的检查项。"""
    from . import checks  # noqa: F401  导入即触发 @register 自动发现
    from . import registry

    ids = registry.ids()
    for cid in ids:
        console.print(cid)
    if not ids:
        console.print("（暂无已注册的检查项：M4 起由各 checker 提供）")
    else:
        console.print(f"[dim]共 {len(ids)} 个检查项[/dim]")


@app.command()
def run(
    config: Optional[str] = typer.Option(None, "--config", "-c", help=_CONFIG_HELP),
    dry_run: Optional[bool] = typer.Option(
        None,
        "--dry-run/--no-dry-run",
        help="影子模式：只记录不发送告警。不指定时沿用配置文件里的值",
    ),
    set_: Optional[list[str]] = typer.Option(
        None, "--set", "-s", help="命令行覆盖配置，如 -s engine.max_workers=4，可重复"
    ),
    mode: str = typer.Option(
        "auto", "--mode", help="auto（按配置）/ full（全量重跑）/ incremental（复用未变日志源）"
    ),
    fail_on_high: bool = typer.Option(
        True,
        "--fail-on-high/--no-fail-on-high",
        help="存在高危时退出码为 1，便于脚本判定（FR-10.4）",
    ),
    only: Optional[list[str]] = typer.Option(
        None, "--only", help="只跑这些规则（按 ID，可重复）—— FR-1.3 的临时开关"
    ),
    skip: Optional[list[str]] = typer.Option(
        None, "--skip", help="跳过这些规则（按 ID，可重复）—— 现场排查时最常用"
    ),
    timing: bool = typer.Option(
        True, "--timing/--no-timing", help="输出每条规则的耗时分布（FR-1.7）"
    ),
    report: bool = typer.Option(
        False,
        "--report/--no-report",
        help="跑完顺手出报告（md/html/json）。默认影子模式：记进报告，不投递通道",
    ),
    notify: bool = typer.Option(
        False,
        "--notify/--no-notify",
        help="配合 --report：本轮按正式模式投递告警通道（隐含 --report）",
    ),
    out_dir: Optional[str] = typer.Option(
        None, "--out", "-o", help="报告输出目录；缺省取配置里的 report.output_dir"
    ),
    keep: Optional[int] = typer.Option(
        None, "--keep", help="只保留最近 N 份报告（按 run_id 计）；缺省取配置值"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="不打印配置摘要，只输出结论"),
) -> None:
    """执行一次巡检：探测数据源 → 并发检查 → 冷静期去重 → 输出结论。

    加 ``--report`` 可以一轮出报告（M5 的接入点）：引擎**只跑一次**，
    终端里的结论与报告里的结论是同一次运行的两个视图。
    """
    if mode not in MODE_CHOICES:
        raise typer.BadParameter(f"--mode 只能是 {'/'.join(MODE_CHOICES)}，收到 {mode!r}")

    # ``--notify`` 要投递，``--dry-run`` 明说不投递 —— 两个都写就是没想清楚要哪个，
    # 与其猜一个，不如在解析阶段挡掉。挡在 here 而不是调用处，是为了让报错带上参数名。
    if notify and dry_run is True:
        raise typer.BadParameter(
            "--notify 与 --dry-run 冲突：前者要投递，后者只记录不发送",
            param_hint="--notify",
        )
    want_report = report or notify
    if want_report and dry_run is None:
        # 默认影子：``report`` 是"给我留一份记录"，``notify`` 才是"发出去"。
        # 报告是给人看的，投递是给值班手机响的 —— 这两件事不该由同一个默认值决定。
        dry_run = not notify

    cli_overrides = _parse_sets(set_)
    if dry_run is not None:
        cli_overrides["tool.dry_run"] = dry_run

    # FR-1.3：按 ID 启用/禁用。走的是与配置文件同一套开关（rules.enabled / disabled），
    # 不另造一条生效路径 —— 两条路径迟早不一致，而"命令行关了但配置里还开着"最难查。
    only_ids = list(dict.fromkeys(only or []))
    skip_ids = list(dict.fromkeys(skip or []))
    if only_ids and skip_ids:
        raise typer.BadParameter("--only 与 --skip 不能同时用：一个说「只跑谁」，一个说「别跑谁」")
    if only_ids:
        cli_overrides["rules.enabled"] = only_ids
    if skip_ids:
        cli_overrides["rules.disabled"] = skip_ids

    try:
        loaded = load_config(config, cli_overrides=cli_overrides)
    except ConfigError as exc:
        console.print(exc.to_text(), style="red")
        raise typer.Exit(code=1) from None

    if unknown := [rid for rid in (*only_ids, *skip_ids) if loaded.rules.get(rid) is None]:
        # 写错一个 ID 就静默少跑一条规则，是这套工具最难自证的一类错误
        known = ", ".join(sorted(loaded.rules.rules))
        console.print(f"规则 ID 不存在：{', '.join(unknown)}", style="red")
        console.print(f"可用规则：{known}", style="dim")
        raise typer.Exit(code=2) from None

    if not quiet:
        _print_summary(loaded)

    try:
        result = InspectionEngine(loaded).run(mode=mode)
    except EngineError as exc:
        # 引擎起不来（状态库/配置前置条件）与"巡检没发现问题"必须用不同退出码
        console.print(f"巡检无法开始：{exc}", style="red")
        raise typer.Exit(code=2) from None

    for line in result.lines():
        # soft_wrap：结论行不该按终端宽度硬折行，"未实现"折成两行会读岔
        console.print(line, markup=False, highlight=False, soft_wrap=True)

    if result.findings:
        console.print()
        _print_findings(result.findings)

    # FR-1.7：耗时放最后。它是排障信息，不该比结论先出现 ——
    # 但也不能只在 -v 下才有："为什么这轮跑了 3 分钟"是现场第一句话。
    if timing:
        timing_lines = result.timing_lines()
        if timing_lines:
            console.print()
            for line in timing_lines:
                console.print(line, markup=False, highlight=False, soft_wrap=True)

    if want_report:
        _emit_report(loaded, result, out_dir=out_dir, keep=keep)

    raise typer.Exit(code=result.exit_code if fail_on_high else 0)


def _emit_report(loaded, result, *, out_dir: Optional[str], keep: Optional[int]) -> None:
    """给 ``run`` 补出具报告。**本轮已经跑过，绝不在这里跑第二遍。**

    ``cli_report.report_from_result()`` 只是 ``_render`` 的一个薄入口，模板渲染、
    通道投递、合规矩阵、保留策略全部走那一份代码 —— 这里连一行报告逻辑都不该有。
    两份实现的下场是确定的：某天只改了一处，从此终端和报告各说一套。

    报告失败不吞结论：结论已经打在上面了，但"要了报告却没出"必须用退出码说出来，
    否则守护脚本会以为这一轮一切正常。
    """
    from .cli_report import print_outcome, report_from_result

    try:
        outcome = report_from_result(
            loaded,
            result,
            out_dir=out_dir,
            keep=keep,
            host=loaded.app.targets.host or None,
        )
    except ConfigError as exc:
        console.print(exc.to_text(), style="red")
        raise typer.Exit(code=1) from None
    except EngineError as exc:
        console.print(f"报告无法生成：{exc}", style="red")
        raise typer.Exit(code=2) from None
    except Exception as exc:  # noqa: BLE001  与 ``inspect report`` 同口径
        console.print(f"报告生成失败：{type(exc).__name__}: {exc}", style="red")
        raise typer.Exit(code=2) from None

    print_outcome(outcome)


def _print_findings(findings) -> None:
    """告警明细。指纹放最后一列：它是去重与工单关联的 key，排查时要能直接抄走。"""
    table = Table(title="本轮告警", show_lines=False, header_style="bold")
    table.add_column("等级", width=6)
    table.add_column("规则", max_width=20, no_wrap=True)
    table.add_column("对象", min_width=10, overflow="fold")
    table.add_column("主机", max_width=10, overflow="fold")
    table.add_column("等保", max_width=10, overflow="fold")
    table.add_column("指纹", width=16, no_wrap=True)
    for finding in sorted(findings, key=lambda f: (-f.level.rank, f.rule_id)):
        table.add_row(
            finding.level.value,
            finding.rule_id,
            finding.subject,
            finding.host,
            ",".join(finding.compliance) or "-",
            finding.fingerprint,
        )
    console.print(table)


_DURATION_UNITS = {"s": 1.0, "m": 60.0, "h": 3600.0}


def _parse_duration(text: str) -> float:
    """``"300"`` / ``"5m"`` / ``"2h"`` → 秒。

    支持后缀是因为现场口算 30 分钟＝1800 最容易错，而周期写错一个数量级
    （180 秒 vs 1800 秒）不会报错，只会"巡检怎么这么频繁/这么少"。
    """
    raw = (text or "").strip().lower()
    suffix = raw[-1:]
    if suffix in _DURATION_UNITS:
        unit = _DURATION_UNITS[suffix]
        body = raw[:-1].strip()
    else:
        unit = 1.0
        body = raw
    try:
        value = float(body)
    except ValueError:
        raise typer.BadParameter(f"周期写法应为 300 / 30s / 5m / 2h，收到 {text!r}") from None
    if value <= 0:
        raise typer.BadParameter(f"周期必须大于 0，收到 {text!r}")
    return value * unit


@app.command()
def daemon(
    config: Optional[str] = typer.Option(None, "--config", "-c", help=_CONFIG_HELP),
    interval: Optional[str] = typer.Option(
        None,
        "--interval",
        "-i",
        help="巡检周期，如 300 / 30s / 5m / 2h；缺省取配置里的 daemon.interval",
    ),
    set_: Optional[list[str]] = typer.Option(
        None, "--set", "-s", help="命令行覆盖配置，可重复"
    ),
    mode: str = typer.Option(
        "auto", "--mode", help="auto（按配置）/ full（每轮全量）/ incremental（复用未变源）"
    ),
    max_rounds: int = typer.Option(
        0, "--max-rounds", help="跑满 N 轮后退出（0=不限）；自检与演练用"
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="不打印启动摘要，只输出每轮结论"),
) -> None:
    """守护模式：按周期反复巡检（FR-1.2）。

    改配置不用重启：每轮开始前比对配置文件与规则文件的 mtime，变了就重载；
    **重载失败保留上一份可用配置继续跑**，错误只播一次 —— 凌晨改坏一个字母
    不该让巡检彻底停掉。

    退出码：0 正常停止，3 连续失败到上限（配置一直坏 / 磁盘满），130 被强制中断。
    "有高危"不进退出码 —— 守护进程按 1 退出会被 systemd 反复重启。
    """
    if mode not in MODE_CHOICES:
        raise typer.BadParameter(f"--mode 只能是 {'/'.join(MODE_CHOICES)}，收到 {mode!r}")
    if max_rounds < 0:
        raise typer.BadParameter("--max-rounds 不能为负（0 表示不限）")

    cli_overrides = _parse_sets(set_)
    if interval is not None:
        cli_overrides["daemon.interval"] = _parse_duration(interval)

    try:
        watcher = ConfigWatcher(config, cli_overrides=cli_overrides)
    except ConfigError as exc:
        console.print(exc.to_text(), style="red")
        raise typer.Exit(code=1) from None

    current = watcher.current
    if not quiet:
        _print_summary(current)
        console.print(
            f"守护周期：{current.app.daemon.interval:.0f}s"
            f"（连续失败 {current.app.daemon.max_failures} 轮后退出）"
        )
        console.print("按 Ctrl-C 停止：当前这轮跑完再退出，连按两次立即中断")

    def on_round(record, result) -> None:
        # markup=False：结论行以 "[时间]" 开头，交给 rich 解析会被当成标签吞掉
        console.print(record.line(), markup=False, highlight=False, soft_wrap=True)
        if result is not None and result.findings:
            console.print()
            _print_findings(result.findings)

    def out(line: str) -> None:
        console.print(line, markup=False, highlight=False, soft_wrap=True)

    try:
        code = run_daemon(
            watcher, mode=mode, max_rounds=max_rounds, on_round=on_round, out=out
        )
    except KeyboardInterrupt:
        console.print("已强制中断（当前轮未完成，下一轮会从断点续检）", style="yellow")
        raise typer.Exit(code=130) from None

    raise typer.Exit(code=code)


@config_app.command("validate")
def config_validate(
    config: Optional[str] = typer.Option(None, "--config", "-c", help=_CONFIG_HELP),
    set_: Optional[list[str]] = typer.Option(
        None, "--set", "-s", help="命令行覆盖配置，可重复"
    ),
) -> None:
    """校验配置：schema、format 白名单、规则文件、覆盖合并。"""
    loaded, error = check_config(config, cli_overrides=_parse_sets(set_))
    if error or loaded is None:
        console.print(error or "配置校验失败", style="red")
        raise typer.Exit(code=1)

    console.print(f"配置校验通过：{loaded.summary()['config']}", style="green")
    stats = loaded.rules.statistics()
    console.print(f"  指纹 {loaded.digest}（配置 + 规则文件内容）")
    console.print(
        f"  日志源 {len(loaded.app.targets.log_sources)} 项"
        f" / 基线路径 {len(loaded.app.targets.baseline_paths)} 项"
    )
    console.print(
        f"  规则 {stats['total']} 条，启用 {stats['active']} 条，"
        f"未启用 {stats['excluded']} 条"
    )
    if stats["clauses"]:
        uncovered = stats["uncovered_clauses"]
        console.print(
            f"  等保条款 {stats['clauses']} 条，未覆盖 "
            f"{len(uncovered)} 条{('：' + ', '.join(uncovered)) if uncovered else ''}"
        )
    for warning in loaded.warnings:
        console.print(f"提示：{warning}", style="yellow")


@config_app.command("show")
def config_show(
    config: Optional[str] = typer.Option(None, "--config", "-c", help=_CONFIG_HELP),
    set_: Optional[list[str]] = typer.Option(None, "--set", "-s", help="命令行覆盖配置，可重复"),
) -> None:
    """打印生效配置（默认值 + 文件 + 环境变量 + 命令行 合并之后）。"""
    loaded, error = check_config(config, cli_overrides=_parse_sets(set_))
    if error or loaded is None:
        console.print(error or "配置校验失败", style="red")
        raise typer.Exit(code=1)
    console.print(loaded.effective_yaml(), markup=False, highlight=False)


@state_app.command("show")
def state_show(
    config: Optional[str] = typer.Option(None, "--config", "-c", help=_CONFIG_HELP),
    runs: int = typer.Option(5, "--runs", help="显示最近几轮巡检记录"),
) -> None:
    """查看状态库：去重记了多少指纹、缓存了哪些日志源、最近跑过几轮。"""
    loaded, error = check_config(config)
    if error or loaded is None:
        console.print(error or "配置校验失败", style="red")
        raise typer.Exit(code=1)

    db_path = loaded.app.cache.db_path
    try:
        with StateStore(db_path) as store:
            stats = store.stats()
            history = store.recent_runs(runs)
            # 哪些轮次能回放：只有写了快照的才行（旧版本跑出来的那些没有）
            replayable = {row["run_id"] for row in store.snapshot_runs(runs)}
    except EngineError as exc:
        console.print(f"状态库无法打开：{exc}", style="red")
        raise typer.Exit(code=1) from None

    console.print(f"状态库：{stats['db']}（schema v{stats['schema_version']}）")
    console.print(f"  去重记忆 {stats['fingerprints']} 条指纹")
    console.print(f"  增量缓存 {stats['sources']} 个日志源")
    console.print(f"  巡检记录 {stats['runs']} 轮")
    console.print(
        f"  巡检快照 {stats['snapshots']} 份"
        "（报告回放用：inspect report --run <run_id>，重跑用 --fresh）"
    )
    unfinished = int(stats.get("unfinished_hash_sessions") or 0)
    if unfinished:
        # 有未完成断点意味着"上次哈希校验被打断过"，不是错误，但要看一眼
        console.print(
            f"  未完成断点 {unfinished} 个（inspect state progress 查看）",
            style="yellow",
        )

    if history:
        console.print()
        table = Table(title=f"最近 {len(history)} 轮", header_style="bold")
        for column in ("开始时间", "模式", "发现", "冷静期拦截", "失败", "可回放"):
            table.add_column(column)
        for row in history:
            table.add_row(
                str(row["started_at"])[:19].replace("T", " "),
                row["mode"],
                str(row["findings"]),
                str(row["suppressed"]),
                str(row["failed"]),
                "✓" if row["run_id"] in replayable else "—",
            )
        console.print(table)


@state_app.command("progress")
def state_progress(
    config: Optional[str] = typer.Option(None, "--config", "-c", help=_CONFIG_HELP),
    session: Optional[str] = typer.Option(None, "--session", "-s", help="只看指定会话"),
    clear: bool = typer.Option(False, "--clear", help="清掉该会话的断点明细（下次从头算）"),
    all_sessions: bool = typer.Option(False, "--all", help="配合 --clear：清掉全部会话"),
) -> None:
    """查看/清理哈希校验断点（FR-9.3）。

    断点是"上次没算完、下次接着算"的进度，**不是结果**。中断后保留是正常的；
    但若怀疑进度记错了（比如文件在中断窗口被改过而 mtime 没变），
    用 ``--clear`` 让下一轮从头重算 —— 代价只是多算一遍哈希。
    """
    loaded, error = check_config(config)
    if error or loaded is None:
        console.print(error or "配置校验失败", style="red")
        raise typer.Exit(code=1)
    if clear and not (session or all_sessions):
        console.print(
            "--clear 必须指定 --session <会话> 或 --all，"
            "避免误清一个正在被别的巡检使用的断点",
            style="yellow",
        )
        raise typer.Exit(code=1)

    try:
        with StateStore(loaded.app.cache.db_path) as store:
            rows = store.hash_sessions()
            if session:
                rows = [row for row in rows if row.get("session") == session]
            if clear:
                targets = [row["session"] for row in rows]
                removed = sum(store.hash_progress_clear(item) for item in targets)
                console.print(
                    f"已清掉 {len(targets)} 个会话的 {removed} 条断点进度，下一轮将从头重算"
                )
                return
            detail = {
                row["session"]: store.hash_progress_count(row["session"]) for row in rows
            }
    except EngineError as exc:
        console.print(f"状态库无法打开：{exc}", style="red")
        raise typer.Exit(code=1) from None

    if not rows:
        console.print("没有断点记录（从未跑过哈希校验，或每次都在超时前正常跑完）")
        return

    table = Table(title="哈希校验断点", header_style="bold")
    for column in ("会话", "目标主机", "算法", "范围", "进度", "更新于", "状态"):
        table.add_column(column)
    for row in rows:
        total = int(row.get("total") or 0)
        if row.get("finished_at"):
            # 已完成的会话明细已清，只剩统计值
            done = int(row.get("done") or 0)
        else:
            # 未完成的会话以明细条数为准 —— 那才是下次真正能复用的量
            done = detail[row["session"]]
        if total > 0:
            pct = f"{done}/{total}（{done * 100 // total}%）"
        else:
            pct = f"{done}/?"
        try:
            roots = json.loads(row.get("roots_json") or "[]")
        except ValueError:
            roots = []
        table.add_row(
            row["session"],
            row.get("host") or "-",
            row.get("algorithm") or "-",
            ", ".join(str(item) for item in roots) or "-",
            pct,
            (row.get("updated_at") or "")[:19],
            "已完成" if row.get("finished_at") else "[yellow]待续检[/yellow]",
        )
    console.print(table)
    pending = [row for row in rows if not row.get("finished_at")]
    if pending:
        console.print(
            f"\n{pending[0]['session']} 等 {len(pending)} 个会话下次会自动续检；"
            "要丢弃进度重算：inspect state progress --clear --session <会话>"
        )


@state_app.command("prune")
def state_prune(
    config: Optional[str] = typer.Option(None, "--config", "-c", help=_CONFIG_HELP),
    keep_days: int = typer.Option(7, "--days", help="保留最近几天已完成的会话记录"),
    snapshots: int = typer.Option(
        0,
        "--snapshots",
        help="只保留最近 N 份巡检快照（0 = 不动；日常由 cache.snapshot_keep 自动裁）",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="只统计会删掉多少，不真删"),
) -> None:
    """清理过期的**已完成**哈希会话与旧快照（状态库瘦身）。

    未完成的断点永不自动删 —— 那正是下次要接着算的东西。这条命令只动
    "已完成且超过保留期"的会话记录，删掉后不会影响任何正在续检的任务。

    定时任务里建议先 ``--dry-run`` 跑一周，确认数字合理再开真删：
    ``--days`` 配小了的后果是"上次什么时候检过"这类历史被抹掉，
    而这恰好是等保检查要看的东西。

    快照的日常裁剪由 ``cache.snapshot_keep`` 在每轮结束时自动完成（默认 50），
    ``--snapshots`` 只为"临时腾空间"准备：**删掉的快照不能再回放**，
    对应报告只能重跑一轮重新生成。
    """
    from .engine.checkpoint import prune_sessions

    if keep_days < 0:
        console.print("--days 不能为负（0 表示只保留本次运行产生的记录）", style="red")
        raise typer.Exit(code=1)
    if snapshots < 0:
        console.print("--snapshots 不能为负（0 表示不清理快照）", style="red")
        raise typer.Exit(code=1)

    loaded, error = check_config(config)
    if error or loaded is None:
        console.print(error or "配置校验失败", style="red")
        raise typer.Exit(code=1)

    try:
        with StateStore(loaded.app.cache.db_path) as store:
            total = len(store.hash_sessions())
            removed = prune_sessions(store, keep_days=keep_days, dry_run=dry_run)
            snapshot_total = store.snapshot_count()
            if snapshots <= 0:
                snapshot_removed = 0
            elif dry_run:
                # 预览要算得准：真删路径下 prune_snapshots 会返回删除条数，
                # 这里不能为了预览真删一遍
                snapshot_removed = max(0, snapshot_total - snapshots)
            else:
                snapshot_removed = store.prune_snapshots(snapshots)
    except EngineError as exc:
        console.print(f"状态库无法打开：{exc}", style="red")
        raise typer.Exit(code=1) from None

    if dry_run:
        console.print(
            f"预览：{total} 个会话里，{removed} 个已完成且超过 {keep_days} 天；"
            "去掉 --dry-run 才会真删"
        )
        if snapshots > 0:
            console.print(f"预览：{snapshot_total} 份快照里会删掉 {snapshot_removed} 份")
        return
    if removed:
        console.print(f"已清理 {removed} 个过期会话（保留最近 {keep_days} 天），共 {total} 个")
    else:
        console.print(f"没有超过 {keep_days} 天的已完成会话，无需清理")
    if snapshots <= 0:
        return
    if snapshot_removed:
        console.print(f"已清理 {snapshot_removed} 份旧快照（保留最近 {snapshots} 份）")
    else:
        console.print(f"快照只有 {snapshot_total} 份，无需清理")


@state_app.command("reset")
def state_reset(
    config: Optional[str] = typer.Option(None, "--config", "-c", help=_CONFIG_HELP),
    yes: bool = typer.Option(False, "--yes", "-y", help="确认清空（不交互，脚本里必须带）"),
) -> None:
    """清空状态库。

    演示"去重把告警吞了"要能一键复原。注意清空后下一轮会把所有现存问题
    当新问题重发一遍 —— 这不是 bug，是失去记忆后的必然结果。
    """
    loaded, error = check_config(config)
    if not yes:
        # 不做交互确认：本工具要能在 cron / CI 里跑，交互式提问会直接挂住
        console.print(
            "该操作会清空去重记忆与增量缓存，下一轮将重新发送全部现存问题。\n"
            + (error or "")
            + "\n确认请加 --yes：inspect state reset --yes",
            style="yellow",
        )
        raise typer.Exit(code=1)

    if error or loaded is None:
        console.print(error or "配置校验失败", style="red")
        raise typer.Exit(code=1)

    try:
        with StateStore(loaded.app.cache.db_path) as store:
            before = store.stats()
            store.reset()
    except EngineError as exc:
        console.print(f"状态库无法打开：{exc}", style="red")
        raise typer.Exit(code=1) from None

    console.print(
        f"已清空：{before['fingerprints']} 条指纹、{before['sources']} 个源缓存、"
        f"{before['runs']} 轮记录",
        style="green",
    )


@app.command()
def web(
    config: Optional[str] = typer.Option(None, "--config", "-c", help="巡检配置文件"),
    port: int = typer.Option(8000, "--port", min=1, max=65535, help="本机端口"),
    review: bool = typer.Option(False, "--review", help="允许写入独立的本机处置台账"),
    review_token: Optional[str] = typer.Option(
        None, "--review-token", envvar="INSPECT_REVIEW_TOKEN",
        help="允许写处置台账的访问令牌（也可用环境变量 INSPECT_REVIEW_TOKEN）；不设时仅保留本机同源保护",
    ),
    weights: Optional[str] = typer.Option(None, "--weights", help="评分权重 JSON 文件"),
) -> None:
    """打开本机看板，默认只读。"""
    try:
        import getpass
        import os

        import uvicorn
        from .web import create_app
        from .web.review import Weights
    except ImportError as exc:
        console.print(f"请安装 Web 依赖：python -m pip install '.[web]'（{exc}）", markup=False)
        raise typer.Exit(1) from None
    loaded, error = check_config(config)
    if error or loaded is None:
        console.print(error or "配置校验失败", markup=False)
        raise typer.Exit(1)
    try:
        if weights:
            with open(weights, encoding="utf-8-sig") as stream:
                policy = Weights.model_validate_json(stream.read())
        else:
            policy = Weights()
    except (ValueError, OSError):
        console.print("无法读取评分权重，请检查 JSON 文件及权重范围。")
        raise typer.Exit(1) from None
    try:
        operator = getpass.getuser()
    except Exception:  # noqa: BLE001 - 只是缺省署名，取不到就用环境变量/未署名
        operator = os.environ.get("USERNAME") or os.environ.get("USER") or ""
    uvicorn.run(
        create_app(loaded, review=review, weights=policy, operator=operator, review_token=review_token),
        host="127.0.0.1", port=port, proxy_headers=False,
    )


@app.command("evaluate")
def evaluate_command(
    dataset: Optional[Path] = typer.Option(
        None, "--dataset", help="外部标注样本 JSON（如授权的盲测集）；不传则运行内置合成样本"
    ),
) -> None:
    """运行离线样本验证，输出 JSON（含每例结果、分组指标与 95% 区间）。"""
    from .evaluation import evaluate
    try:
        result = evaluate(dataset)
    except (OSError, ValueError) as exc:
        typer.echo(f"无法读取标注样本：{exc}", err=True)
        raise typer.Exit(1) from None
    typer.echo(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    app()
