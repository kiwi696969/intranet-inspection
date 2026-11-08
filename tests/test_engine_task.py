"""单条规则的执行与隔离（FR-1.5 / FR-1.6 / NFR-2.1）。

这个文件的重点不是"能跑通",而是**跑不通的时候会怎样**：
超时、抛异常、返回 None、返回错类型、checker 根本没实现 —— 每一种都必须
只影响自己这一条，并且留下能看懂的记录。
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from tests.conftest import make_rule
from intranet_inspection.context import Context
from intranet_inspection.engine import task as task_mod
from intranet_inspection.models import Evidence, Finding, Severity


@dataclass
class StrictParams:
    """必须是模块级的：``from __future__ import annotations`` 让注解变成字符串，
    函数内定义的类无法被 ``get_type_hints`` 解析。"""

    depth: int = 3


def _ctx(make_reader):
    return Context(reader=make_reader({}), dry_run=True)


def _finding(rule_id: str = "r") -> Finding:
    return Finding(
        rule_id=rule_id,
        level=Severity.MEDIUM,
        title="t",
        subject="s",
        evidence=Evidence(raw_lines=["line"], locations=["/var/log/a.log:1"], reproduce="grep"),
    )


def _resolver(mapping):
    def _get(checker_id):
        if checker_id not in mapping:
            raise KeyError(checker_id)
        return mapping[checker_id]

    return _get


# ---------------------------------------------------------------- 正常
def test_ok_result(make_reader):
    class OkChecker:
        id = "ok"

        def run(self, ctx):
            return [_finding("r")]

    result = task_mod.execute(
        make_rule("r", "ok"), _ctx(make_reader), checker_cls=OkChecker
    )
    assert result.status == task_mod.STATUS_OK
    assert len(result.findings) == 1
    assert result.ok and not result.failed
    assert result.duration_ms >= 0


def test_empty_result_is_still_ok(make_reader):
    class Quiet:
        id = "quiet"

        def run(self, ctx):
            return []

    result = task_mod.execute(make_rule("r", "quiet"), _ctx(make_reader), checker_cls=Quiet)
    assert result.status == task_mod.STATUS_OK
    assert result.findings == []


# ---------------------------------------------------------------- 隔离
def test_exception_is_isolated(make_reader):
    class Boom:
        id = "boom"

        def run(self, ctx):
            raise RuntimeError("正则编译失败")

    result = task_mod.execute(make_rule("r", "boom"), _ctx(make_reader), checker_cls=Boom)
    assert result.status == task_mod.STATUS_ERROR
    assert "RuntimeError" in result.message
    assert "正则编译失败" in result.message
    assert result.failed


def test_timeout_abandons_and_reports_honestly(make_reader):
    class Slow:
        id = "slow"

        def run(self, ctx):
            time.sleep(0.6)
            return [_finding("r")]

    started = time.perf_counter()
    result = task_mod.execute(
        make_rule("r", "slow"), _ctx(make_reader), checker_cls=Slow, timeout=0.05
    )
    elapsed = time.perf_counter() - started

    assert result.status == task_mod.STATUS_TIMEOUT
    # 未超时返回：必须真的没等它
    assert elapsed < 0.5
    # 半截结果不能当结论用
    assert result.findings == []
    # 措辞：是"放弃等待"，不是"已终止"（Python 杀不掉线程）
    assert "已放弃等待" in result.message


def test_unimplemented_checker_is_listed_not_silent(make_reader):
    result = task_mod.execute(
        make_rule("suid_unexpected", "suid_scan"),
        _ctx(make_reader),
        resolver=_resolver({}),
    )
    assert result.status == task_mod.STATUS_UNIMPLEMENTED
    assert result.failed
    assert "suid_scan" in result.message
    assert "不代表没有问题" in result.message


def test_param_error_is_reported_as_failure(make_reader):
    """参数注入失败只废这一条规则，不中断整轮（FR-1.6）。"""

    class Strict:
        id = "strict"

        def __init__(self, params: StrictParams | None = None) -> None:
            self.params = params or StrictParams()

        def run(self, ctx):  # pragma: no cover - 参数错时不会跑到这里
            return []

    result = task_mod.execute(
        make_rule("r", "strict", params={"nope": 1}), _ctx(make_reader), checker_cls=Strict
    )
    assert result.status == task_mod.STATUS_ERROR
    assert "nope" in result.message
    assert result.failed


# ---------------------------------------------------------------- 返回值校验
def test_none_return_is_flagged(make_reader):
    """``return`` 写漏是最常见的实现错误，静默当空结果等于伪装成"没问题"。"""

    class Forgot:
        id = "forgot"

        def run(self, ctx):
            return None

    result = task_mod.execute(make_rule("r", "forgot"), _ctx(make_reader), checker_cls=Forgot)
    assert result.status == task_mod.STATUS_OK
    assert result.findings == []
    assert "None" in result.message


def test_wrong_type_return_is_flagged(make_reader):
    class Weird:
        id = "weird"

        def run(self, ctx):
            return {"not": "a list"}

    result = task_mod.execute(make_rule("r", "weird"), _ctx(make_reader), checker_cls=Weird)
    assert result.findings == []
    assert "dict" in result.message


def test_non_finding_items_are_dropped_with_note(make_reader):
    class Mixed:
        id = "mixed"

        def run(self, ctx):
            return [_finding("r"), {"dict": "instead of Finding"}]

    result = task_mod.execute(make_rule("r", "mixed"), _ctx(make_reader), checker_cls=Mixed)
    assert len(result.findings) == 1
    assert "非 Finding" in result.message


def test_rule_id_mismatch_is_noted(make_reader):
    """checker 没从 params 取 rule_id 时，告警会归到别的规则名下 —— 要出声。"""

    class Wrong:
        id = "wrong"

        def run(self, ctx):
            return [_finding("other_rule")]

    result = task_mod.execute(
        make_rule("expected_rule", "wrong"), _ctx(make_reader), checker_cls=Wrong
    )
    assert "other_rule" in result.message


# ---------------------------------------------------------------- 等保注入
def test_compliance_is_injected_from_rule(make_reader):
    """条款归属写在 compliance.yaml 里，checker 不该知道等保编号。"""

    class Plain:
        id = "plain"

        def run(self, ctx):
            return [_finding("r")]

    rule = make_rule("r", "plain", compliance=("8.1.4.1", "8.1.4.3"))
    result = task_mod.execute(rule, _ctx(make_reader), checker_cls=Plain)
    assert result.findings[0].compliance == ["8.1.4.1", "8.1.4.3"]


def test_describe_covers_every_status(make_reader):
    statuses = [
        task_mod.TaskResult("r", "c", status=task_mod.STATUS_OK),
        task_mod.TaskResult("r", "c", status=task_mod.STATUS_ERROR, message="boom"),
        task_mod.TaskResult("r", "c", status=task_mod.STATUS_TIMEOUT, message="超时"),
        task_mod.TaskResult("r", "c", status=task_mod.STATUS_UNIMPLEMENTED, message="未实现"),
        task_mod.TaskResult("r", "c", status=task_mod.STATUS_BLOCKED, message="无数据"),
        task_mod.TaskResult("r", "c", status=task_mod.STATUS_REUSED),
    ]
    for item in statuses:
        assert item.describe()
