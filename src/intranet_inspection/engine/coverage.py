"""数据源探测与"覆盖情况"（契约 §5.3 / §5.4）。

B 已经在 ``reader/sources.py`` 里定死了 ``candidates`` 的语义与渲染格式，
这里只做引擎侧的编排：**用 ``ctx.reader`` 去探测**（不是 ``os.path.exists``），
这样快照回放时覆盖情况也来自历史快照，而不是当下的真实文件系统。

为什么要专门为一个"能读到几行"写一个模块：契约 §5.4 把它定为安全要求。
报告里"auth ✓ 4412 行"和"auth ✗ 未找到"必须一眼可分，否则
**"本次 0 条高危"会被读成"系统很安全"**，而真相是 auth.log 根本没读到。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from ..models import Evidence, Finding, Severity
from ..reader.file_reader import ReaderError
from ..reader.sources import (
    STATUS_MISSING,
    STATUS_OK,
    STATUS_SKIPPED,
    STATUS_UNREADABLE,
    LogSource,
    SourceCoverage,
    resolve_candidates,
)

#: "读不到"的各种表现：文件不存在（OSError）、权限不足/被轮转（ReaderError）、
#: 测试替身直接抛 KeyError。三者对引擎是同一件事 —— 这条源本轮没有数据
READ_ERRORS = (OSError, ReaderError, KeyError)

#: 缺失日志源产出的规则 ID。报告层按这个名字归类，不依赖文案
MISSING_RULE_ID = "data_source_missing"


def probe(reader, sources: Sequence[LogSource]) -> list[SourceCoverage]:
    """按 ``candidates`` 顺序探测每条逻辑源。不做行数统计（那是 parses 之后的事）。"""
    coverages: list[SourceCoverage] = []
    for source in sources:
        try:
            path = resolve_candidates(source.candidates, reader.exists)
        except OSError as exc:  # pragma: no cover - resolve_candidates 已吞掉 OSError
            coverages.append(
                SourceCoverage(
                    name=source.name,
                    path=None,
                    status=STATUS_UNREADABLE,
                    reason=f"探测失败：{exc}",
                )
            )
            continue

        if path is not None:
            coverages.append(SourceCoverage(name=source.name, path=path, status=STATUS_OK))
        elif source.optional:
            coverages.append(
                SourceCoverage(name=source.name, path=None, status=STATUS_SKIPPED)
            )
        else:
            coverages.append(
                SourceCoverage(
                    name=source.name,
                    path=None,
                    status=STATUS_MISSING,
                    reason="未找到，候选：" + "、".join(source.candidates),
                )
            )
    return coverages


def count_lines(reader, path: str) -> int:
    """流式数行（FR-2.9：禁止全量载入内存）。

    读不动就返回 0 —— 调用方要配上 :func:`mark_unreadable`，
    否则"读不到"会伪装成"读到 0 行"。
    """
    try:
        return sum(1 for _ in reader.iter_lines(path))
    except READ_ERRORS:
        return 0


def mark_unreadable(coverage: SourceCoverage, reason: str) -> SourceCoverage:
    coverage.status = STATUS_UNREADABLE
    coverage.reason = reason
    coverage.lines = 0
    return coverage


def missing_finding(coverage: SourceCoverage, source: LogSource) -> Finding | None:
    """缺失/读不了日志源时产出的 info 级发现。

    ``optional: true`` 的来源返回 None —— 站点没装 nginx 不是问题。

    证据怎么给：这里没有"原始行"可引用，用**探测过的路径**当证据，
    ``config_ref`` 指向配置里那一项。契约要求 evidence 非空，而空 evidence 会让
    ``Finding.__post_init__`` 抛异常 —— 于是"日志没读到"这个结论根本无法上报，
    正好落在最需要它的场景里。
    """
    if not coverage.triggers_missing_finding:
        return None

    tried = list(source.candidates)
    return Finding(
        rule_id=MISSING_RULE_ID,
        level=Severity.INFO,
        title=f"日志源 {source.name} 未读到",
        subject=f"log_source:{source.name}",
        detail=(
            f"{coverage.reason or '未找到'}；依赖该日志源的规则本轮结论为空，"
            "不代表没有问题"
        ),
        evidence=Evidence(
            raw_lines=[],
            locations=tried[:1] or [f"targets.log_sources[{source.name}]"],
            reproduce="ls -l " + " ".join(tried) if tried else f"# 检查 log_sources[{source.name}]",
            config_ref=f"targets.log_sources[{source.name}].candidates",
        ),
    )


@dataclass
class SourceContext:
    """引擎内部使用：一条日志源 + 它的覆盖情况 + 是否走了增量复用。"""

    source: LogSource
    coverage: SourceCoverage
    signature: str = ""
    reused: bool = False


__all__ = [
    "MISSING_RULE_ID",
    "SourceContext",
    "count_lines",
    "mark_unreadable",
    "missing_finding",
    "probe",
]
