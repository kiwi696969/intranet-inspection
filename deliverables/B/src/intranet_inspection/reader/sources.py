"""逻辑日志源与候选路径解析（契约 v1 §5.3 / §5.4）。

契约把"日志在哪"和"日志怎么读"拆开了：

- **配置层**只写逻辑名 + 候选路径列表（不同发行版文件名不同）
- **读取层**（本模块）负责按顺序探测，挑出真实存在的那个，并把"到底读到了没有、
  读了多少行"如实回报给报告层

两条语义在这里定死：

1. 顺序取第一个 ``exists()`` 为真的候选，找到即停，**不再看后面的**
2. 全部不存在时分两种：``optional: false`` → 产出 ``missing``（报告层据此生成
   ``data_source_missing``，info 级，不中断本轮）；``optional: true`` → 静默跳过

第 2 条是安全要求，不是格式要求：**"读不到日志" 和 "读到了但没问题" 必须一眼可分**，
否则"本次 0 条高危"会被读成"系统很安全"，而真相可能是 auth.log 根本没读到。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Sequence

STATUS_OK = "ok"
STATUS_MISSING = "missing"
STATUS_SKIPPED = "skipped"
STATUS_UNREADABLE = "unreadable"


@dataclass(frozen=True)
class LogSource:
    """一条逻辑日志源。对应主配置里 ``log_sources`` 的一项。"""

    name: str
    candidates: tuple[str, ...]
    optional: bool = False
    fmt: str = "syslog"
    #: 该日志源所属主机。多主机归集（rsync 到本地目录）时用它补上主机维度：
    #: syslog 行内有 host，Web/auditd 日志没有，不配就会全落到 "localhost"，
    #: 多机结果混在一起分不清来源。取值优先级见 ``preprocess.pipeline``。
    host: str | None = None

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("LogSource.name 不可为空：规则通过 name 引用日志源")
        if not self.candidates:
            raise ValueError(f"LogSource[{self.name}].candidates 不可为空")

    @classmethod
    def from_config(cls, item: dict[str, Any]) -> "LogSource":
        """从主配置的一项构造。缺 ``name`` / ``candidates`` 时抛出可读异常。"""
        try:
            candidates = tuple(item["candidates"])
        except KeyError as exc:
            raise ValueError(f"log_sources 配置项缺少字段：{exc}（需要 name/candidates）") from exc
        return cls(
            name=item["name"],
            candidates=candidates,
            optional=bool(item.get("optional", False)),
            fmt=str(item.get("format", "syslog")),
            host=(item.get("host") or None),
        )


@dataclass
class SourceCoverage:
    """一条日志源的覆盖情况。报告里"数据源覆盖"那一节直接由它渲染。"""

    name: str
    path: str | None
    status: str
    lines: int = 0
    reason: str = ""

    @property
    def found(self) -> bool:
        return self.status == STATUS_OK

    @property
    def triggers_missing_finding(self) -> bool:
        """是否需要报告层产出 ``data_source_missing``（optional 的缺失属正常）。"""
        return self.status in (STATUS_MISSING, STATUS_UNREADABLE)

    def format_line(self) -> str:
        """契约 §5.4 的固定格式：``auth ✓ /var/log/auth.log 4412 行``。

        路径展示统一正斜杠：报告里一半 ``C:\\log\\a`` 一半 ``/var/log/a`` 会很难看，
        而且复制到别的机器复现时对不上（指纹层本来就不区分，展示层也不该区分）。
        """
        if self.status == STATUS_OK:
            shown = (self.path or "").replace("\\", "/")
            return f"{self.name} ✓ {shown} {self.lines} 行"
        if self.status == STATUS_SKIPPED:
            return f"{self.name} ✗ 未找到（optional，跳过）"
        return f"{self.name} ✗ {self.reason or '未找到'}"


def resolve_candidates(
    candidates: Sequence[str],
    exists: Callable[[str], bool],
) -> str | None:
    """按顺序返回第一个存在的候选路径，全部不存在返回 None。

    用 ``exists`` 回调而不是直接 ``os.path.exists``：这样快照回放时
    ``SnapshotReader.exists`` 也复用同一套解析逻辑（铁律 1）。
    """
    for candidate in candidates:
        try:
            if exists(candidate):
                return candidate
        except OSError:
            continue
    return None


def format_coverage(coverages: Iterable[SourceCoverage]) -> str:
    """渲染契约 §5.4 要求的"数据源覆盖"区块。"""
    lines = ["数据源覆盖："]
    coverages = list(coverages)
    if not coverages:
        lines.append("  （未配置任何日志源）")
        return "\n".join(lines)
    prefix = " " * len("数据源覆盖：")
    for index, coverage in enumerate(coverages):
        head = "" if index == 0 else prefix
        lines.append(f"{head}{coverage.format_line()}")
    return "\n".join(lines)
