"""CLI 入口。

第 1 周只保证命令骨架可运行；第 2 周（M2）把 ``run`` 接上了真实的配置解析，
并新增 ``inspect config validate / show`` —— 现场排障时第一个要跑的命令。

CLI 是组员唯一会直接接触的入口，所以这里的每一条输出都要能直接回答
"我的配置到底被理解成什么了"：
``config show`` 打印**合并之后**的生效配置（默认值 + 文件 + 环境变量 + 命令行），
而不是把用户写的 YAML 原样回显 —— 后者看不出默认值填了什么、相对路径解析到了哪。
"""

from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console

from .cli_baseline import baseline_app
from .config.errors import ConfigError
from .config.loader import check_config, load_config, parse_scalar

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
# `inspect baseline show/accept/paths`（B 维护，实现在 cli_baseline.py）
app.add_typer(baseline_app, name="baseline")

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
) -> None:
    """执行一次巡检。

    M2 阶段完成：配置校验 → 规则加载 → 覆盖合并。巡检引擎本身在 M4 接入，
    届时这里才真正执行检查项。
    """
    cli_overrides = _parse_sets(set_)
    if dry_run is not None:
        cli_overrides["tool.dry_run"] = dry_run
    try:
        loaded = load_config(config, cli_overrides=cli_overrides)
    except ConfigError as exc:
        console.print(exc.to_text(), style="red")
        raise typer.Exit(code=1) from None

    _print_summary(loaded)
    console.print(
        "注意：巡检引擎尚未接入（M4），本轮未执行任何检查。这不等于「系统安全」。"
    )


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


@app.command()
def report(
    fmt: str = typer.Option("html", "--format", "-f", help="html / json / md"),
) -> None:
    """生成巡检报告。"""
    console.print(f"[yellow]骨架阶段[/yellow] format={fmt}")


if __name__ == "__main__":
    app()
