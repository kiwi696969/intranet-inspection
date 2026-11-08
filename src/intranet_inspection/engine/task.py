"""单个检查项的执行与隔离（FR-1.5 / FR-1.6 / FR-1.7 / NFR-2.1）。

一条规则崩了，整轮巡检不该跟着交白卷。所以每次执行都被包成一个
:class:`TaskResult`：成功、超时、异常、依赖的 checker 还没实现，四种状态各归各的，
最后汇总成"失败清单"（FR-1.6）。

**关于超时的诚实说法。** Python 杀不掉正在跑的线程：``future.result(timeout)``
到点后我们只是**不再等它**，那个线程还在后台跑（它可能正卡在一行巨大的正则上）。
所以这里做两件事：

1. 报告里把超时写成"已放弃等待"，不写"已终止" —— 后者是假话
2. 超时的检查项**不产出任何结论**（``findings`` 为空），避免"半截结果"被当成完整结论

另一个容易忽略的点：checker 可能返回 ``None`` 而不是空列表。若不拦，错误会推迟到
报告层变成 ``AttributeError: 'NoneType' object is not iterable``，排查时完全看不出
是哪条规则。
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeout
from dataclasses import dataclass, field
from typing import Any, Callable

from .. import registry
from ..config.rules import RuleDef
from ..models import Finding
from .errors import CheckerTimeout, ParamError
from .params import instantiate

STATUS_OK = "ok"
STATUS_TIMEOUT = "timeout"
STATUS_ERROR = "error"
STATUS_UNIMPLEMENTED = "unimplemented"
STATUS_REUSED = "reused"
#: 依赖的日志源本轮没有数据（未读到 / 未配置）。**不是失败**，但结论为空，
#: 必须与"读了 12 万行没发现异常"区分开
STATUS_BLOCKED = "blocked"

#: 需要在报告"失败清单"里出现的安全网
FAILED_STATUSES = frozenset({STATUS_TIMEOUT, STATUS_ERROR, STATUS_UNIMPLEMENTED})


@dataclass
class TaskResult:
    """一条规则的执行结果。"""

    rule_id: str
    checker_id: str
    status: str = STATUS_OK
    findings: list[Finding] = field(default_factory=list)
    duration_ms: float = 0.0
    message: str = ""
    #: 该规则依赖的日志源（来自 params.source）。增量复用按它判断
    source: str = ""

    @property
    def ok(self) -> bool:
        return self.status in (STATUS_OK, STATUS_REUSED)

    @property
    def failed(self) -> bool:
        return self.status in FAILED_STATUSES

    def describe(self) -> str:
        head = f"{self.rule_id}"
        if self.status == STATUS_ERROR:
            return f"{head} ✗ {self.message}"
        if self.status == STATUS_TIMEOUT:
            return f"{head} ⏱ {self.message}"
        if self.status == STATUS_UNIMPLEMENTED:
            return f"{head} – {self.message}"
        if self.status == STATUS_BLOCKED:
            return f"{head} ⊘ {self.message}"
        if self.status == STATUS_REUSED:
            return f"{head} ↔ 复用上轮结论（{len(self.findings)} 条）"
        return f"{head} ✓ {len(self.findings)} 条 {self.duration_ms:.0f}ms"


def _run_with_timeout(func: Callable[[], list[Finding]], timeout: float | None) -> list[Finding]:
    """在线程里跑，超时就放弃等待。"""
    if not timeout or timeout <= 0:
        return func()

    pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="inspect-task")
    future = pool.submit(func)
    try:
        return future.result(timeout=timeout)
    except FuturesTimeout:
        future.cancel()
        raise
    finally:
        # wait=False：超时的线程可能还在跑，等它就等于没有超时
        pool.shutdown(wait=False)


def execute(
    rule: RuleDef,
    ctx,
    *,
    timeout: float | None = None,
    checker_cls: type | None = None,
    resolver: Callable[[str], type] | None = None,
) -> TaskResult:
    """执行一条规则，绝不抛异常给调用方。

    ``checker_cls`` / ``resolver`` 是给测试用的注入点：测"超时/异常隔离"时不该往
    全局 ``registry`` 里塞假 checker（会和别的用例互相污染）。
    """
    checker_id = rule.checker
    source = str(rule.params.get("source") or "")

    if checker_cls is None:
        lookup = resolver or registry.get
        try:
            checker_cls = lookup(checker_id)
        except KeyError:
            return TaskResult(
                rule_id=rule.id,
                checker_id=checker_id,
                status=STATUS_UNIMPLEMENTED,
                source=source,
                message=(
                    f"checker {checker_id!r} 尚未实现，本条无结论"
                    "（这不代表没有问题）"
                ),
            )

    try:
        checker = instantiate(rule, checker_cls)
    except ParamError as exc:
        return TaskResult(
            rule_id=rule.id,
            checker_id=checker_id,
            status=STATUS_ERROR,
            source=source,
            message=str(exc),
        )

    started = time.perf_counter()
    try:
        raw = _run_with_timeout(lambda: checker.run(ctx), timeout)
    except FuturesTimeout:
        elapsed = (time.perf_counter() - started) * 1000
        exc_timeout = CheckerTimeout(checker_id, float(timeout or 0))
        return TaskResult(
            rule_id=rule.id,
            checker_id=checker_id,
            status=STATUS_TIMEOUT,
            duration_ms=elapsed,
            source=source,
            message=exc_timeout.args[0] + "；该检查项本轮无结论",
        )
    except Exception as exc:  # noqa: BLE001 - 隔离：任何异常都只影响本条规则
        elapsed = (time.perf_counter() - started) * 1000
        return TaskResult(
            rule_id=rule.id,
            checker_id=checker_id,
            status=STATUS_ERROR,
            duration_ms=elapsed,
            source=source,
            message=f"{type(exc).__name__}: {exc}",
        )

    elapsed = (time.perf_counter() - started) * 1000
    findings, note = _normalize_findings(rule, raw)
    return TaskResult(
        rule_id=rule.id,
        checker_id=checker_id,
        status=STATUS_OK,
        findings=findings,
        duration_ms=elapsed,
        source=source,
        message=note,
    )


def _normalize_findings(rule: RuleDef, raw: Any) -> tuple[list[Finding], str]:
    """校验 checker 的返回值。

    ``None`` / 非列表 → 当成"没有发现"但要出声：它几乎总是 ``return`` 写漏了，
    静默当成空结果就等于把"这条规则没跑完"伪装成"这条规则没问题"。
    """
    if raw is None:
        return [], "checker 返回 None（应为 list[Finding]），按空结果处理，请修实现"
    if not isinstance(raw, (list, tuple)):
        return [], (
            f"checker 返回 {type(raw).__name__}（应为 list[Finding]），按空结果处理，请修实现"
        )

    findings: list[Finding] = []
    foreign: list[str] = []
    for item in raw:
        if not isinstance(item, Finding):
            foreign.append(type(item).__name__)
            continue
        # 等保条款**由引擎注入**（契约 §二 Finding.compliance「产出方＝配置注入」）：
        # 条款归属写在 compliance.yaml 里，checker 只负责检测，不该知道等保编号。
        # 否则改一次条款要动 N 个 checker，而且必然有人漏改。
        if rule.compliance:
            item.compliance = list(rule.compliance)
        findings.append(item)

    note = ""
    if foreign:
        note = f"忽略 {len(foreign)} 条非 Finding 返回值（{', '.join(sorted(set(foreign)))}）"
    mismatched = sorted({f.rule_id for f in findings if f.rule_id != rule.id})
    if mismatched:
        extra = f"发现里的 rule_id 与规则不一致：{', '.join(mismatched)}（应为 {rule.id}）"
        note = f"{note}；{extra}" if note else extra
    return findings, note


__all__ = [
    "FAILED_STATUSES",
    "STATUS_BLOCKED",
    "STATUS_ERROR",
    "STATUS_OK",
    "STATUS_REUSED",
    "STATUS_TIMEOUT",
    "STATUS_UNIMPLEMENTED",
    "TaskResult",
    "execute",
]
