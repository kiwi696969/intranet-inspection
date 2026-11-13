"""检查项共用的取数工具：从 Context 拿到标准化 Event 流。

契约里 checker 只依赖 `ctx.reader`，但**解析**这一步不该让每个 checker 各写一遍。
所以统一走这里：

1. 引擎已经批量预处理好事件时，直接吃 `ctx.extras["events"]`（性能最优，M4 并发就是这么用的）
2. 没有预置事件时，按 `ctx.extras["log_sources"]` 找到逻辑源，现场跑一遍 `Preprocessor`

两种路径产出同一形状的 `Event`，checker 不用关心数据从哪来。
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from ..models import Event
from ..preprocess import Preprocessor
from ..reader import LogSource, ReaderError

#: 取数时"可预期"的失败：文件不存在 / 无权限 / 快照里没采到 / 快照清单查不到。
#:
#: ``ReaderError`` 不是 ``OSError`` 的旁支（它直接继承 ``Exception``），
#: 快照的 ``SnapshotFileMissing`` 又同时是 ``SnapshotError`` 与 ``FileNotFoundError``。
#: 这层关系不直观，所以统一在这里列一次，别让每个 checker 各写一套、各漏一个 ——
#: 漏掉的后果是一个缺失的扫描根把整轮巡检打断。
READ_ERRORS: tuple[type[BaseException], ...] = (ReaderError, OSError)


def resolve_source(ctx, source_name: str) -> LogSource | None:
    """按逻辑名找日志源配置。找不到返回 None（不抛异常 —— 缺日志源不该让检查项崩）。"""
    extras: dict[str, Any] = getattr(ctx, "extras", {}) or {}
    raw_sources = extras.get("log_sources") or []
    for item in raw_sources:
        if isinstance(item, LogSource):
            if item.name == source_name:
                return item
        elif isinstance(item, dict) and item.get("name") == source_name:
            return LogSource.from_config(item)
    return None


def load_events(ctx, source_name: str | None = None) -> list[Event]:
    """取事件流。``source_name`` 给了就只留该逻辑源的事件。"""
    extras: dict[str, Any] = getattr(ctx, "extras", {}) or {}

    # 引擎批量预处理后的**按源**索引（M4 增量巡检走这条）：
    # 增量模式下只有"变了的源"会被解析，没变的源不在里面 —— 此时
    # "查不到该源"是正常状态，返回空即可，不能按下面那样报错。
    by_source = extras.get("events_by_source")
    if by_source is not None:
        if not source_name:
            return [event for events in by_source.values() for event in events]
        return list(by_source.get(source_name, []))

    preset = extras.get("events")
    if preset is not None:
        all_events = list(preset)
        if not source_name:
            return all_events
        matched = [e for e in all_events if e.source == source_name]
        if not matched and all_events:
            # 有事件但一条都对不上 source：这是**配置写错了**（比如 rules 里写
            # `source: auth`，而 log_sources 里叫 `auth_log`）。
            # 静默返回空会让"巡检 0 条高危"变成假阴性 —— 必须当场报错。
            available = sorted({e.source for e in all_events})
            raise KeyError(
                f"没有 source={source_name!r} 的事件；当前可用：{available}。"
                "请检查 rules[].params.source 与 log_sources[].name 是否一致"
            )
        return matched

    if not source_name:
        return []
    source = resolve_source(ctx, source_name)
    if source is None:
        return []
    return list(Preprocessor().iter_events(ctx.reader, source))


def evidence_from_events(events: Sequence[Event], *, reproduce: str, limit: int = 5):
    """把命中事件转成证据链：原始行 + locator + 复现命令。

    行号会随日志增长而变，但证据本身每次巡检都该指向**当前**位置 ——
    指纹不包含行号（见 `Evidence.stable_token`），所以这里给最新的位置是正确的。

    ``limit`` 会截断证据行，所以同时记下**总数**（``raw_lines_total``）：
    报告写「显示 5/37 行」才有意义，只写「显示 5 行」读不出截掉了多少。
    """
    from ..models import Evidence

    picked = list(events[:limit])
    return Evidence(
        raw_lines=[e.raw for e in picked],
        locations=[e.locator for e in picked],
        reproduce=reproduce,
        raw_lines_total=len(events),
        raw_lines_shown=len(picked),
    )
