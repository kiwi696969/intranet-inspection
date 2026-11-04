"""CLI 入口。第 1 周只保证命令骨架可运行。"""

from __future__ import annotations

import typer
from rich.console import Console

app = typer.Typer(
    name="inspect",
    help="内网安全巡检与日志告警系统",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

VERSION = "0.1.0"


@app.command()
def version() -> None:
    """显示版本。"""
    console.print(f"inspect {VERSION}")


@app.command()
def checkers() -> None:
    """列出已注册的检查项。"""
    from . import registry

    for cid in registry.ids():
        console.print(cid)


@app.command()
def run(
    config: str = typer.Option("config/example.yaml", "--config", "-c", help="配置文件路径"),
    dry_run: bool = typer.Option(
        True, "--dry-run/--no-dry-run", help="影子模式：只记录不发送告警"
    ),
) -> None:
    """执行一次巡检。第 2 周起接入配置解析与读取模块。"""
    console.print(f"[yellow]骨架阶段[/yellow] config={config} dry_run={dry_run}")


@app.command()
def report(
    fmt: str = typer.Option("html", "--format", "-f", help="html / json / md"),
) -> None:
    """生成巡检报告。"""
    console.print(f"[yellow]骨架阶段[/yellow] format={fmt}")


if __name__ == "__main__":
    app()
