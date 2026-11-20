"""守护模式（FR-1.2）的调度语义。

用假时钟 + 假等待测定时，不用真等：用真时间测只能测出"它跑了"，
测不出"周期是从本轮开始还是从结束算"。这两个差一分钟，现场就是
"配置 5 分钟、日志里 9 分钟一次"。
"""

from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from intranet_inspection.config.reload import ConfigWatcher
from intranet_inspection.config.schema import AppConfig
from intranet_inspection.daemon import (
    EXIT_TOO_MANY_FAILURES,
    STOP_MAX_FAILURES,
    STOP_MAX_ROUNDS,
    STOP_STOPPED,
    Daemon,
)
from intranet_inspection.engine import EngineError
from intranet_inspection.models import Severity


# ---------------------------------------------------------------- 替身
class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_config(*, interval: float = 60.0, max_failures: int = 3, run_on_start: bool = True):
    app = AppConfig.model_validate(
        {
            "daemon": {
                "interval": interval,
                "max_failures": max_failures,
                "run_on_start": run_on_start,
            }
        }
    )
    return SimpleNamespace(app=app)


class FakeWatcher:
    """按脚本返回重载结果。``script`` 里每项是 ``(config, reloaded, error)``。"""

    def __init__(self, config, script=None) -> None:
        self._config = config
        self.reload_count = 0
        self.reloaded_configs: list = []
        self._script = list(script or [])

    @property
    def current(self):
        return self._config

    def try_reload(self):
        if not self._script:
            return self._config, False, None
        config, reloaded, error = self._script.pop(0)
        if reloaded:
            self._config = config
            self.reload_count += 1
            self.reloaded_configs.append(config)
        return self._config, reloaded, error


def make_finding(*, level=Severity.INFO, title="假结论", detail="", config_ref=None):
    """最小可行的 Finding 替身。

    只带 ``models.undetermined_reason`` 会读的四个字段：daemon 用这个判据把
    「冷静期拦截」拆成「告警 / 未判定」，假对象缺字段会让守护线程直接炸。
    用真 ``Finding`` 又要凑一份完整 ``Evidence``，对调度类用例是噪音。
    """
    return SimpleNamespace(
        level=level,
        title=title,
        detail=detail,
        evidence=SimpleNamespace(config_ref=config_ref),
    )


def make_result(*, findings=0, high=0, suppressed=0, failed=0):
    return SimpleNamespace(
        run_id="run-x",
        findings=[make_finding() for _ in range(findings)],
        counts={"high": high} if high else {},
        suppressed=[make_finding() for _ in range(suppressed)],
        failed_tasks=[object() for _ in range(failed)],
    )


class FakeEngine:
    """每轮消耗 ``cost`` 秒；``fail_on`` 指定第几轮抛异常。"""

    def __init__(self, clock, *, cost=0.0, fail_on=(), error=None, result=None) -> None:
        self.clock = clock
        self.cost = cost
        self.fail_on = set(fail_on)
        self.error = error
        self.result = result
        self.calls = 0

    def run(self, mode="auto"):
        self.calls += 1
        self.clock.advance(self.cost)
        if self.calls in self.fail_on:
            raise self.error or EngineError("引擎起不来")
        return self.result or make_result(findings=2, high=1)


def build(config=None, *, engine=None, clock=None, sleeps=None, lines=None, **kwargs):
    clock = clock or FakeClock()
    sleeps = sleeps if sleeps is not None else []
    lines = lines if lines is not None else []
    log: list = []

    def wait(seconds):
        sleeps.append(seconds)
        clock.advance(seconds)

    def factory(loaded):
        log.append(loaded)
        return engine

    daemon = Daemon(
        FakeWatcher(config or make_config()),
        engine_factory=factory,
        wait=wait,
        clock=clock,
        out=lines.append,
        **kwargs,
    )
    daemon.engines_seen = log  # type: ignore[attr-defined]
    return daemon


# ---------------------------------------------------------------- 周期语义
def test_first_round_runs_immediately_then_waits_remaining_time():
    """第一轮不等；后续等待 = 周期 − 本轮已耗时（从开始计时）。"""
    clock = FakeClock()
    sleeps: list[float] = []
    daemon = build(
        make_config(interval=60),
        engine=FakeEngine(clock, cost=10),
        clock=clock,
        sleeps=sleeps,
    )
    daemon.max_rounds = 2

    assert daemon.run() == 0
    # 10s 跑完，还差 50s 到下一个整点周期 —— 不是再等满 60s
    assert sleeps == [50.0]


def test_wait_is_interval_minus_round_cost():
    clock = FakeClock()
    sleeps: list[float] = []
    daemon = build(
        make_config(interval=60),
        engine=FakeEngine(clock, cost=10),
        clock=clock,
        sleeps=sleeps,
    )
    daemon.max_rounds = 3
    daemon.run()
    assert sleeps == [50.0, 50.0]


def test_overrun_starts_next_round_without_sleeping_and_says_so():
    """一轮超过周期时不睡，直接下一轮 —— 并且必须明说，不能压着。"""
    clock = FakeClock()
    sleeps: list[float] = []
    lines: list[str] = []
    daemon = build(
        make_config(interval=60),
        engine=FakeEngine(clock, cost=90),
        clock=clock,
        sleeps=sleeps,
        lines=lines,
    )
    daemon.max_rounds = 2
    daemon.run()

    assert sleeps == []
    assert all(record.overran for record in daemon.records)
    warnings = [line for line in lines if "已超过周期" in line]
    assert len(warnings) == 2  # 每轮一条，不是只报第一次
    assert "90.0s" in warnings[0]


def test_run_on_start_false_waits_one_interval_first():
    """周期优先的部署（避免开机即跑）要能关掉立即执行。"""
    clock = FakeClock()
    sleeps: list[float] = []
    daemon = build(
        make_config(interval=30, run_on_start=False),
        engine=FakeEngine(clock),
        clock=clock,
        sleeps=sleeps,
    )
    daemon.max_rounds = 1
    daemon.run()
    assert sleeps == [30.0]


# ---------------------------------------------------------------- 失败隔离
def test_single_round_failure_does_not_break_loop():
    clock = FakeClock()
    daemon = build(
        make_config(interval=60, max_failures=3),
        engine=FakeEngine(clock, fail_on={2}),
        clock=clock,
    )
    daemon.max_rounds = 3

    assert daemon.run() == 0
    assert [record.ok for record in daemon.records] == [True, False, True]
    assert daemon.records[1].error.startswith("巡检无法开始")


def test_generic_exception_is_isolated_too():
    """配置重载、状态库打开、磁盘满会在引擎外面炸，一样不能让进程退出。"""
    clock = FakeClock()
    daemon = build(
        make_config(interval=60, max_failures=3),
        engine=FakeEngine(clock, fail_on={1}, error=ValueError("磁盘满")),
        clock=clock,
    )
    daemon.max_rounds = 2
    assert daemon.run() == 0
    assert "ValueError: 磁盘满" in (daemon.records[0].error or "")


def test_keyboard_interrupt_is_not_swallowed():
    """Ctrl-C 必须能穿透 —— 把 BaseException 一起吞掉，人就没法停掉进程了。"""
    clock = FakeClock()
    daemon = build(
        make_config(interval=60),
        engine=FakeEngine(clock, fail_on={1}, error=KeyboardInterrupt()),
        clock=clock,
    )
    daemon.max_rounds = 3
    with pytest.raises(KeyboardInterrupt):
        daemon.run()


def test_consecutive_failures_stop_with_distinct_exit_code():
    """永远失败的守护进程只会静默，必须在 N 轮后退出让人看见。"""
    clock = FakeClock()
    lines: list[str] = []
    daemon = build(
        make_config(interval=60, max_failures=2),
        engine=FakeEngine(clock, fail_on={1, 2, 3, 4}),
        clock=clock,
        lines=lines,
    )
    code = daemon.run()

    assert code == EXIT_TOO_MANY_FAILURES
    assert daemon.stop_reason == STOP_MAX_FAILURES
    assert len(daemon.records) == 2
    assert any("连续失败达到上限" in line for line in lines)


def test_failure_counter_resets_after_a_success():
    clock = FakeClock()
    daemon = build(
        make_config(interval=60, max_failures=2),
        engine=FakeEngine(clock, fail_on={1, 3, 5}),
        clock=clock,
    )
    daemon.max_rounds = 5

    assert daemon.run() == 0
    assert daemon.stop_reason == STOP_MAX_ROUNDS
    assert [record.ok for record in daemon.records] == [False, True, False, True, False]


# ---------------------------------------------------------------- 停止
def test_stop_request_during_wait_exits_without_extra_round():
    clock = FakeClock()

    def wait(seconds):
        clock.advance(seconds)
        daemon.stop()  # 模拟 SIGTERM 落在等待期间

    daemon = Daemon(
        FakeWatcher(make_config(interval=60)),
        engine_factory=lambda loaded: FakeEngine(clock),
        wait=wait,
        clock=clock,
        out=lambda line: None,
    )
    code = daemon.run()

    assert code == 0
    assert daemon.stop_reason == STOP_STOPPED
    assert len(daemon.records) == 1  # 只有启动那一轮，等待中被叫停


def test_summary_line_reports_reason():
    clock = FakeClock()
    lines: list[str] = []
    daemon = build(make_config(interval=60), engine=FakeEngine(clock), clock=clock, lines=lines)
    daemon.max_rounds = 1
    daemon.run()
    assert any(line.startswith("守护结束") and "达到轮数上限" in line for line in lines)


# ---------------------------------------------------------------- 热加载
def test_reload_of_interval_takes_effect_on_next_round():
    """改周期不用重启进程 —— 这是热加载最实用的一条。"""
    clock = FakeClock()
    sleeps: list[float] = []
    first = make_config(interval=60)
    second = make_config(interval=30)
    daemon = Daemon(
        FakeWatcher(first, [(first, False, None), (second, True, None)]),
        engine_factory=lambda loaded: FakeEngine(clock),
        wait=lambda seconds: (sleeps.append(seconds), clock.advance(seconds)),
        clock=clock,
        out=lambda line: None,
    )
    daemon.max_rounds = 3
    daemon.run()

    # 第 1 轮按 60s 排下一次；第 2 轮开头发现改动，之后按 30s
    assert sleeps == [60.0, 30.0]


def test_engine_is_rebuilt_with_reloaded_config_each_round():
    """重载后必须换引擎：``max_workers`` / ``task_timeout`` 在引擎构造时定下。"""
    clock = FakeClock()
    seen: list = []
    first = make_config(interval=60)
    second = make_config(interval=60)
    daemon = Daemon(
        FakeWatcher(first, [(first, False, None), (second, True, None)]),
        engine_factory=lambda loaded: (seen.append(loaded), FakeEngine(clock))[1],
        wait=lambda seconds: clock.advance(seconds),
        clock=clock,
        out=lambda line: None,
    )
    daemon.max_rounds = 2
    daemon.run()

    assert seen[0] is first
    assert seen[1] is second


def test_reload_failure_keeps_old_config_and_reports_once():
    """坏配置每轮重播一次错误就是刷屏；同一处错只播一次。"""
    clock = FakeClock()
    lines: list[str] = []
    seen: list = []
    first = make_config(interval=60)
    daemon = Daemon(
        FakeWatcher(first, [(first, False, "daemon.interval: 不是数字")] * 3),
        engine_factory=lambda loaded: (seen.append(loaded), FakeEngine(clock))[1],
        wait=lambda seconds: clock.advance(seconds),
        clock=clock,
        out=lines.append,
    )
    daemon.max_rounds = 3
    daemon.run()

    assert all(item is first for item in seen)
    assert sum("配置重载失败" in line for line in lines) == 1


def test_reload_success_line_is_printed():
    clock = FakeClock()
    lines: list[str] = []
    second = make_config(interval=60)
    daemon = Daemon(
        FakeWatcher(make_config(interval=60), [(second, True, None)]),
        engine_factory=lambda loaded: FakeEngine(clock),
        wait=lambda seconds: clock.advance(seconds),
        clock=clock,
        out=lines.append,
    )
    daemon.max_rounds = 2
    daemon.run()
    assert any("配置已重载" in line for line in lines)


# ---------------------------------------------------------------- 内存与输出
def test_records_are_bounded():
    """24 小时 × 每 5 分钟一轮 = 288 轮，全留就是无界增长（NFR-2.2）。"""
    clock = FakeClock()
    daemon = build(make_config(interval=1), engine=FakeEngine(clock), clock=clock, max_records=5)
    daemon.max_rounds = 20
    daemon.run()
    assert len(daemon.records) == 5


def test_round_line_is_single_line():
    clock = FakeClock()
    daemon = build(
        make_config(interval=60),
        engine=FakeEngine(clock, result=make_result(findings=3, high=1, suppressed=2, failed=1)),
        clock=clock,
    )
    daemon.max_rounds = 1
    daemon.run()
    line = daemon.records[0].line()

    assert "\n" not in line
    for token in ("告警 3 条", "高危 1", "冷静期拦截 2", "失败 1", "耗时"):
        assert token in line


def test_round_line_splits_suppressed_into_alerts_and_undetermined():
    """冷静期拦截必须拆成「告警 / 未判定」两半。

    起因（M6 集成）：同一轮巡检，`inspect run` 报「冷静期拦截 16 条」，
    `inspect report` 报「抑制 14 条 / 未判定 2 项」。16 = 14 + 2 谁都对，
    但两个入口报两个数，评审只会认为其中一个错了。所以总数后面必须带拆分。
    """
    clock = FakeClock()
    result = make_result()
    result.suppressed = [
        make_finding(level=Severity.HIGH, title="高危条目"),
        # INFO 但没有未判定标记 = 真结论，仍算告警
        make_finding(level=Severity.INFO, title="信息级结论"),
        # title 命中语义锚点 = 本轮没查成
        make_finding(level=Severity.INFO, title="日志源 syslog 无法判定"),
    ]
    daemon = build(
        make_config(interval=60),
        engine=FakeEngine(clock, result=result),
        clock=clock,
    )
    daemon.max_rounds = 1
    daemon.run()

    line = daemon.records[0].line()
    assert "冷静期拦截 3" in line
    assert "（告警 2 / 未判定 1）" in line


def test_round_line_omits_breakdown_when_nothing_is_undetermined():
    """没有未判定项时不加括号 —— 全是告警时写「（告警 2 / 未判定 0）」是噪音。"""
    clock = FakeClock()
    result = make_result()
    result.suppressed = [make_finding(level=Severity.HIGH), make_finding(level=Severity.MEDIUM)]
    daemon = build(
        make_config(interval=60),
        engine=FakeEngine(clock, result=result),
        clock=clock,
    )
    daemon.max_rounds = 1
    daemon.run()

    line = daemon.records[0].line()
    assert "冷静期拦截 2" in line
    assert "未判定" not in line


def test_failed_round_line_carries_reason():
    clock = FakeClock()
    daemon = build(
        make_config(interval=60, max_failures=9),
        engine=FakeEngine(clock, fail_on={1}),
        clock=clock,
    )
    daemon.max_rounds = 1
    daemon.run()
    assert "第 1 轮失败" in daemon.records[0].line()


def test_callback_error_does_not_kill_the_loop():
    """输出层写日志盘满之类，不该让巡检停下 —— 结论已经进了状态库。"""
    clock = FakeClock()
    lines: list[str] = []

    def boom(record, result):
        raise RuntimeError("输出坏了")

    daemon = build(
        make_config(interval=60),
        engine=FakeEngine(clock),
        clock=clock,
        lines=lines,
        on_round=boom,
    )
    daemon.max_rounds = 2
    assert daemon.run() == 0
    assert len(daemon.records) == 2
    assert sum("输出本轮结论时出错" in line for line in lines) == 2


def test_records_only_keep_summary_not_findings():
    """记录里不留 Finding：每条带证据行，几十轮就是几十万行常驻（NFR-2.2）。"""
    clock = FakeClock()
    daemon = build(
        make_config(interval=60),
        engine=FakeEngine(clock, result=make_result(findings=5, high=2)),
        clock=clock,
    )
    daemon.max_rounds = 1
    daemon.run()
    record = daemon.records[0]
    assert record.findings == 5
    assert not hasattr(record, "run_result")
    assert all(not isinstance(value, list) for value in vars(record).values())


def test_daemon_picks_up_a_real_config_change(config_factory):
    """真 ConfigWatcher + 真文件：假 watcher 测不出"接线接错了"。

    场景就是运维的日常：守护进程跑着，有人把周期从 60s 改成 30s。
    """
    path = config_factory(
        """
        cache:
          db_path: var/x.db
        daemon:
          interval: 60
        """
    )
    watcher = ConfigWatcher(path)
    clock = FakeClock()
    sleeps: list[float] = []
    seen: list = []

    def wait(seconds):
        sleeps.append(seconds)
        clock.advance(seconds)
        if len(sleeps) == 1:
            path.write_text(
                "cache:\n  db_path: var/x.db\ndaemon:\n  interval: 30\n", encoding="utf-8"
            )
            # 强制 mtime 前移：部分文件系统的精度是 1 秒，写完立刻读会"没变"
            stamp = os.stat(path).st_mtime + 30
            os.utime(path, (stamp, stamp))

    daemon = Daemon(
        watcher,
        engine_factory=lambda loaded: (seen.append(loaded), FakeEngine(clock))[1],
        wait=wait,
        clock=clock,
        out=lambda line: None,
    )
    daemon.max_rounds = 3
    daemon.run()

    assert sleeps == [60.0, 30.0]
    assert len({id(item) for item in seen}) == 2  # 换过配置就换过引擎
