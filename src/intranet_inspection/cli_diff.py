"""``inspect diff`` —— 两次快照的差异对比（FR-8.3，P2）。

```
inspect diff                        # 最近两轮
inspect diff --from <run_id> --to <run_id>
inspect diff --all                  # 连"不变"也列出来（核对"两轮到底有没有区别"时用）
inspect diff --json -o diff.json    # 机器读
```

三条设计约束，都是从"报告好看但结论不成立"的坑里反推出来的：

1. **不重跑**。只读 ``run_snapshot`` 表。重跑会拿到新 ``run_id``、新时间戳，还会被冷静期
   压掉大半 —— 那时"差异"反映的是两次运行的时间差，不是两次快照的事实差。
2. **不可比就直说**（指纹算法/结构版本变了），不输出"全消失 + 全新增"。
3. **"未判定"单列**，且不计入"消失"。判定逻辑在 ``engine/diff.py``，这里只负责取数、渲染、落盘。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer

from .config.errors import ConfigError
from .config.loader import check_config
from .engine import EngineError, StateStore
from .engine.diff import SnapshotDiff, diff_payloads, format_markdown, to_dict

_CONFIG_HELP = "配置文件路径（缺省取 INSPECT_CONFIG 或 config/example.yaml）"
MIN_SNAPSHOTS = 2


def _pick_two(store: StateStore, run_from: Optional[str], run_to: Optional[str]) -> tuple[dict, dict]:
    """取出"旧 / 新"两份 payload。顺序永远按时间：参数给反了也自动纠正。"""
    if run_from and run_to:
        first = store.load_snapshot(run_from)
        second = store.load_snapshot(run_to)
        for run_id, payload in ((run_from, first), (run_to, second)):
            if payload is None:
                raise typer.BadParameter(f"状态库里没有 run_id={run_id!r} 的快照")
        # 用快照里的 started_at 排序，不信调用方给的顺序
        key = lambda payload: str((payload.get("run") or {}).get("started_at") or "")  # noqa: E731
        return (first, second) if key(first) <= key(second) else (second, first)

    if run_from or run_to:
        # 只给了一头：另一头取"最近的一轮 / 它的上一轮"
        anchor = store.load_snapshot(run_from or run_to or "")
        if anchor is None:
            raise typer.BadParameter(f"状态库里没有 run_id={run_from or run_to!r} 的快照")
        raise typer.BadParameter(
            "只给一个 run_id 无法确定对比对象：请同时给 --from 与 --to，"
            "或都不给（默认对比最近两轮）"
        ) from None

    index = store.snapshot_runs(limit=MIN_SNAPSHOTS)
    if len(index) < MIN_SNAPSHOTS:
        # 少于两轮就没有"对比"这回事。不自动补跑一轮（见模块开头第 1 条）。
        raise typer.BadParameter(
            f"状态库里只有 {len(index)} 份快照，至少需要 {MIN_SNAPSHOTS} 份才能对比；"
            "先跑一轮 `inspect run` 或 `inspect report --fresh`"
        )
    newer_id = str(index[0]["run_id"])
    older_id = str(index[1]["run_id"])
    older = store.load_snapshot(older_id)
    newer = store.load_snapshot(newer_id)
    if older is None or newer is None:
        raise typer.BadParameter("快照索引与内容不一致（索引里有、读出来是空），状态库可能损坏")
    return older, newer


def diff_command(
    config: Optional[str] = typer.Option(None, "--config", "-c", help=_CONFIG_HELP),
    run_from: Optional[str] = typer.Option(None, "--from", help="旧的那一轮 run_id"),
    run_to: Optional[str] = typer.Option(None, "--to", help="新的那一轮 run_id"),
    show_all: bool = typer.Option(False, "--all", help="连「不变」也列出来"),
    as_json: bool = typer.Option(False, "--json", help="输出 JSON 而不是 Markdown"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="写到文件；不给则打印"),
) -> None:
    """对比两轮快照，给出「新增 / 消失 / 等级变化 / 未判定」四类差异。"""
    try:
        loaded, error = check_config(config)
    except ConfigError as exc:  # pragma: no cover - check_config 内部已转成字符串
        typer.echo(f"配置校验失败：{exc}", err=True)
        raise typer.Exit(code=2) from None
    if error or loaded is None:
        typer.echo(error or "配置校验失败", err=True)
        raise typer.Exit(code=2)

    try:
        with StateStore(loaded.app.cache.db_path) as store:
            old, new = _pick_two(store, run_from, run_to)
    except EngineError as exc:
        typer.echo(f"状态库无法打开：{exc}", err=True)
        raise typer.Exit(code=2) from None

    diff: SnapshotDiff = diff_payloads(old, new, include_unchanged=show_all)
    text = (
        json.dumps(to_dict(diff), ensure_ascii=False, indent=2)
        if as_json
        else format_markdown(diff, include_unchanged=show_all)
    )

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + ("\n" if not text.endswith("\n") else ""), encoding="utf-8")
        typer.echo(f"已写入 {output}")
    else:
        typer.echo(text)

    # 退出码：0 = 有可比结果（哪怕没差异）；2 = 不可比。CI 里能区分"没变化"与"没法比"。
    if not diff.comparable:
        raise typer.Exit(code=2)
