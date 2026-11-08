"""`inspect baseline` 命令组：查看基线 / 确认变更并重置基线。

为什么单独一个模块：这是**运维唯一的安全出口**。包管理器升级后 `/usr/bin` 下几十个
文件哈希全变，全量告警；没有"确认这批变更是合法的、把基线推到当前状态"的命令，
运维只会把规则关掉 —— 那就等于系统没做。所以它必须是个显式、可审计、带预览的动作。

命令：

```
inspect baseline show   --baseline var/baseline/baseline.json
inspect baseline accept --baseline var/baseline/baseline.json --roots /etc --roots /usr/bin \
                        --reason "apt upgrade openssh" --operator qfbsz
inspect baseline accept ... --dry-run     # 只看会接受哪些变更，不落盘
```

设计要点：

- **默认 dry-run 才安全**：不加 `--dry-run` 才真写，但写了完整审计（谁/何时/为什么/哪些文件）
- **路径不存在静默跳过**：Ubuntu 22.04 没有 `/etc/rc.local`、容器里没有 `/etc/crontab`，
  这是发行版差异不是故障，按"缺失即报错"实现工具在大部分机器上起不来
- **不改 `--roots` 之外的历史条目**：只确认范围内的变更，其它条目原样保留
"""

from __future__ import annotations

import os

import typer
from rich.console import Console
from rich.table import Table

from .checks.baseline import Baseline, accept_changes, build_baseline, collect_paths
from .reader import FileReader

baseline_app = typer.Typer(
    name="baseline",
    help="基线管理：查看当前基线、确认变更并重置",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

DEFAULT_BASELINE = "var/baseline/baseline.json"
DEFAULT_ROOTS = ["/etc", "/usr/bin", "/usr/sbin", "/bin", "/sbin"]


def _audit_path(baseline_path: str) -> str:
    """审计日志跟基线文件放同一目录：`baseline.json` → `baseline.accept.jsonl`。"""
    stem, _ = os.path.splitext(baseline_path)
    return f"{stem}.accept.jsonl"


def _print_diff(baseline: Baseline, reader: FileReader, roots: list[str], whitelist: list[str],
                reason: str, operator: str, audit_path: str, dry_run: bool) -> None:
    _fresh, report = accept_changes(
        baseline,
        reader,
        roots,
        whitelist=whitelist,
        reason=reason,
        operator=operator,
        audit_path=audit_path,
        dry_run=dry_run,
    )

    table = Table(title="待确认的基线变更" if dry_run else "已确认的基线变更", show_lines=False)
    table.add_column("类型", style="bold")
    table.add_column("路径")
    table.add_column("旧哈希", overflow="fold")
    table.add_column("新哈希", overflow="fold")

    for path, digest in report.added[:50]:
        table.add_row("[green]新增[/green]", path, "-", digest[:12])
    for path, old in report.deleted[:50]:
        table.add_row("[red]删除[/red]", path, old[:12], "-")
    for path, old, new in report.modified[:50]:
        table.add_row("[yellow]修改[/yellow]", path, old[:12], new[:12])

    if report.total:
        console.print(table)
    else:
        console.print("[green]当前状态与基线一致，无需确认。[/green]")

    if report.missing_roots:
        console.print(
            f"[dim]跳过 {len(report.missing_roots)} 个本机不存在的路径（发行版差异，不报警）："
            f"{', '.join(report.missing_roots[:5])}{' …' if len(report.missing_roots) > 5 else ''}[/dim]"
        )

    if dry_run:
        console.print(f"[yellow]预览模式[/yellow] 共 {report.total} 处变更，未写入任何文件。")
    else:
        console.print(f"[green]基线已重置[/green] 共接受 {report.total} 处变更；审计：{audit_path}")
    if operator:
        console.print(f"[dim]操作人：{operator}｜原因：{reason or '未填写'}[/dim]")


@baseline_app.command("show")
def show(
    baseline: str = typer.Option(DEFAULT_BASELINE, "--baseline", "-b", help="基线文件路径"),
    limit: int = typer.Option(30, "--limit", "-n", help="最多列出多少个文件"),
) -> None:
    """查看基线概况（文件数、创建时间、缺失路径）。"""
    data = Baseline.load(baseline)
    if not data.entries:
        console.print(f"[yellow]基线为空或不存在：{baseline}[/yellow]")
        console.print("首次使用请执行 `inspect baseline accept --roots /etc --reason 初始化`")
        return

    console.print(
        f"基线：{baseline}\n文件数：{len(data.entries)}｜算法：{data.algorithm}｜"
        f"建立时间：{data.created_at.isoformat()}"
    )
    table = Table(show_header=True)
    table.add_column("路径")
    table.add_column("SHA-256", overflow="fold")
    for path, entry in list(sorted(data.entries.items()))[:limit]:
        table.add_row(path, entry.digest[:16])
    console.print(table)
    if len(data.entries) > limit:
        console.print(f"[dim]仅显示前 {limit} 条，共 {len(data.entries)} 条[/dim]")
    if data.missing_roots:
        console.print(
            f"[dim]本机不存在的基线路径（已跳过）：{', '.join(data.missing_roots[:5])}[/dim]"
        )


@baseline_app.command("accept")
def accept(
    baseline: str = typer.Option(DEFAULT_BASELINE, "--baseline", "-b", help="基线文件路径"),
    roots: list[str] = typer.Option(None, "--roots", "-r", help="基线覆盖的路径，可重复"),
    whitelist: list[str] = typer.Option(None, "--whitelist", "-w", help="忽略的路径通配符，可重复"),
    reason: str = typer.Option("", "--reason", help="确认原因（会写进审计日志）"),
    operator: str = typer.Option("", "--operator", help="操作人（会写进审计日志）"),
    dry_run: bool = typer.Option(False, "--dry-run", help="只看会接受哪些变更，不写文件"),
) -> None:
    """确认当前状态为可信基线（包管理器升级后用它清掉全量告警）。"""
    reader = FileReader()
    data = Baseline.load(baseline)
    root_list = list(roots) if roots else (list(data.entries) or list(DEFAULT_ROOTS))

    if not dry_run:
        os.makedirs(os.path.dirname(baseline) or ".", exist_ok=True)

    _print_diff(
        data,
        reader,
        root_list,
        list(whitelist or []),
        reason,
        operator,
        _audit_path(baseline),
        dry_run,
    )

    if dry_run:
        return

    # 真正落盘：以"当前状态 + 历史条目"为准重建基线
    fresh = build_baseline(reader, root_list, algorithm=data.algorithm)
    for path, entry in data.entries.items():
        fresh.entries.setdefault(path, entry)
    fresh.save(baseline)


@baseline_app.command("paths")
def paths(
    roots: list[str] = typer.Option(None, "--roots", "-r", help="要展开的路径，可重复"),
) -> None:
    """预览一组路径会展开成哪些文件（排查"为什么某个文件没进基线"）。"""
    reader = FileReader()
    root_list = list(roots) if roots else list(DEFAULT_ROOTS)
    missing: list[str] = []
    found = collect_paths(reader, root_list, missing_out=missing)
    console.print(f"展开出 {len(found)} 个文件")
    for path in found[:50]:
        console.print(f"  {path}")
    if missing:
        console.print(f"[dim]本机不存在的路径（静默跳过）：{', '.join(missing)}[/dim]")
