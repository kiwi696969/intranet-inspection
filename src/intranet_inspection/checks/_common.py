"""检查项共用的取数工具：从 Context 拿到标准化 Event 流。

契约里 checker 只依赖 `ctx.reader`，但**解析**这一步不该让每个 checker 各写一遍。
所以统一走这里：

1. 引擎已经批量预处理好事件时，直接吃 `ctx.extras["events"]`（性能最优，M4 并发就是这么用的）
2. 没有预置事件时，按 `ctx.extras["log_sources"]` 找到逻辑源，现场跑一遍 `Preprocessor`

两种路径产出同一形状的 `Event`，checker 不用关心数据从哪来。
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

from ..models import Event, Severity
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

    截断要说清截了多少：``raw_lines_total`` 是命中总数，``raw_lines_shown`` 是实际保留的条数。
    布尔说不出"截了 32 行还是 1 行"，而这两者对"会不会漏掉关键行"完全不同。
    **这两个数不进指纹**（见 `Evidence.stable_token`），否则同一问题会随命中行数换指纹。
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


# ---------------------------------------------------------------- 等级口径
#
# 引擎在装配时会把规则的 `level` 注入 params（`engine/params.py` 的 injected 键）。
# 日志/Web 类 checker 直接吃这个值即可；但**文件/配置类 6 个 checker 一个实例会出
# 两档结论**（SUID 高 / SGID 低一档、全局可写高 / 同组可写低一档、文件被改高 /
# 基线外新增低一档…）。只加一个 `level` 字段，会把"主等级"和"降级依据"压成同一个
# 值 —— 站点把 SUID 改成 low，SGID 那条也跟着变 low，内部梯度就没了。
#
# 所以口径是：`level` **只覆盖主等级**，次要等级由主等级相对推导（降一档）。
# 没配 level 时完全保持原有默认，行为不变。

LEVEL_ORDER: tuple[Severity, ...] = (Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)


def parse_level(value: object, *, default: Severity) -> Severity:
    """把配置里的字符串解析成 ``Severity``；无法识别时回落到 ``default``。"""
    if value in (None, ""):
        return default
    try:
        return Severity(str(value).strip().lower())
    except ValueError:
        return default


def downgrade(level: Severity, steps: int = 1) -> Severity:
    """按 ``high → medium → low → info`` 降档，到底就停在 ``info``。"""
    try:
        index = LEVEL_ORDER.index(level)
    except ValueError:  # pragma: no cover - 枚举里没有的其他值
        return level
    return LEVEL_ORDER[min(index + steps, len(LEVEL_ORDER) - 1)]


def resolve_levels(
    configured: object,
    *,
    main: Severity,
    secondary: Severity | None = None,
) -> tuple[Severity, Severity | None]:
    """返回 ``(主等级, 次要等级)``。

    - 没配 ``level``：原样返回调用方给的默认值（行为与加这个参数之前完全一致）
    - 配了：主等级取配置值，次要等级 = 主等级降一档（保持内部梯度）

    ``secondary is None`` 表示该 checker 只有一档结论（如 ``cron_scan``），
    此时不做推导。
    """
    if configured in (None, ""):
        return main, secondary
    resolved = parse_level(configured, default=main)
    return resolved, (downgrade(resolved) if secondary is not None else None)


def posix_path(path: object) -> str:
    """把路径统一成正斜杠，供 ``Finding.subject`` 与 ``evidence.locations`` 使用。

    为什么必须统一（2026-11-14 实测）：``FileReader`` 在 Windows 上返回原生分隔符
    （``C://...//cron.d//evil2``），而快照清单按可移植性要求存的是
    ``C:/.../cron.d/evil2``（见 ``reader/snapshot.py::_norm``）。同一台机器上
    "真机跑一轮 + 回放同一份快照"，主体字符串会差一个斜杠方向 —— 而 ``subject``
    进指纹（``sha256(rule_id|host|subject|stable_token)``），于是**回放出来的告警
    被当成新问题**，冷静期与跨环境去重同时失效。

    在 Linux 上这是 no-op（路径里本来就没有反斜杠），所以对真实部署零影响；
    它治的是"Windows 上开发/演示、Linux 上部署"这条链。副作用只有一个：
    Windows 上的历史告警在升级后会重报一次（指纹变了），可接受且只发生一次。
    """
    return str(path).replace("\\", "/")
