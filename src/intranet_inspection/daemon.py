"""守护模式（FR-1.2）：按周期反复执行巡检。

这不是"``while True: run(); sleep(300)``"。真正会咬人的地方有四处，都在下面
的取舍里：

1. **周期从本轮开始计时，不是从本轮结束。** 一轮跑 4 分钟、周期 5 分钟时，
   从结束再睡 5 分钟等于实际周期 9 分钟 —— 配置写着 5 分钟，日志里却是 9 分钟
   一次，现场只会怀疑"定时没生效"。按开始计时，周期就是周期。
2. **一轮跑超时了就不睡，接着跑下一轮，并且明说一句。** 压着不报会变成
   "配置 5 分钟，实际 12 分钟"且没人知道为什么。
3. **单轮的异常只记一轮失败，不停循环。** 这是 NFR-2.1 在进程一级的延伸：
   引擎内部已经把单条规则隔离了，但配置重载、状态库打开、磁盘满这些
   会在引擎外面炸。连续失败到上限才退出 —— 无限重试等于把错误静默掉。
4. **只在原地等，不 sleep 大段。** 用 ``Event.wait(秒)`` 而不是 ``time.sleep``：
   收到 SIGTERM 时最后一次等待能立刻返回，systemd 不用等到超时再 SIGKILL。

另外两点是给运维看的：配置热加载在**每轮开始前**做（改完配置最晚一轮后生效），
重载失败保留旧配置继续跑（凌晨改坏配置不该让巡检停摆），错误只播一次。
"""

from __future__ import annotations

import signal
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Deque

from .config.reload import ConfigWatcher
from .engine import EngineError, InspectionEngine
from .models import undetermined_reason

#: 连续失败到上限时的退出码。与"有高危"（1）、"跑不起来"（2）区分开：
#: 监控按退出码分流时，这三种要能分开处理。
EXIT_TOO_MANY_FAILURES = 3

STATUS_OK = "ok"
STATUS_FAILED = "failed"

STOP_MAX_ROUNDS = "max_rounds"
STOP_STOPPED = "stopped"
STOP_MAX_FAILURES = "max_failures"

_STOP_TEXT = {
    STOP_MAX_ROUNDS: "达到轮数上限",
    STOP_STOPPED: "收到停止信号",
    STOP_MAX_FAILURES: "连续失败达到上限",
}


def _wallnow() -> datetime:
    return datetime.now(timezone.utc).astimezone()


@dataclass
class RoundRecord:
    """一轮巡检的结果摘要。

    刻意**不持有** ``RunResult``：``findings`` 里每条都带证据行，几千条时
    保留几十轮就是几十万行常驻内存（NFR-2.2）。要明细由回调当场消费掉。
    """

    seq: int
    started_at: datetime
    duration_ms: float
    status: str = STATUS_OK
    run_id: str | None = None
    findings: int = 0
    high: int = 0
    suppressed: int = 0
    #: 冷静期拦截里真正做出结论的告警数（与 ``inspect report`` 的「抑制」同口径）
    suppressed_alerts: int = 0
    #: 冷静期拦截里本来就「没查成」的条目数（与报告的「未判定」同口径）
    suppressed_undetermined: int = 0
    failed: int = 0
    error: str | None = None
    reloaded: bool = False
    overran: bool = False

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK

    def line(self) -> str:
        """一行结论。守护模式输出会进日志文件，一行一条才 grep 得动。"""
        stamp = self.started_at.strftime("%Y-%m-%d %H:%M:%S")
        if not self.ok:
            return f"[{stamp}] 第 {self.seq} 轮失败：{self.error}"
        parts = [f"[{stamp}] 第 {self.seq} 轮完成"]
        parts.append(f"告警 {self.findings} 条（高危 {self.high}）")
        if self.suppressed:
            # 拆开报的理由同 ``RunResult.lines()``：只写总数会和报告层对不上
            detail = ""
            if self.suppressed_undetermined:
                detail = f"（告警 {self.suppressed_alerts} / 未判定 {self.suppressed_undetermined}）"
            parts.append(f"冷静期拦截 {self.suppressed}{detail}")
        if self.failed:
            parts.append(f"失败 {self.failed}")
        parts.append(f"耗时 {self.duration_ms / 1000:.1f}s")
        if self.reloaded:
            parts.append("配置已重载")
        return "，".join(parts)


class Daemon:
    """按 ``daemon.interval`` 反复跑 ``InspectionEngine``。

    周期与失败上限都从**当前配置**读，所以热加载改了周期下一轮就生效；
    命令行覆盖走 ``ConfigWatcher`` 的 ``cli_overrides``，重载后依然成立。

    可注入 ``engine_factory`` / ``wait`` / ``clock`` / ``on_round``：整套调度逻辑
    不需要真的等 5 分钟就能测 —— 用真时间测定时语义只能测出"它跑了"。
    """

    def __init__(
        self,
        watcher: ConfigWatcher,
        *,
        mode: str = "auto",
        max_rounds: int = 0,
        max_records: int = 50,
        engine_factory: Callable[[Any], Any] | None = None,
        wait: Callable[[float], Any] | None = None,
        clock: Callable[[], float] | None = None,
        on_round: Callable[[RoundRecord, Any], None] | None = None,
        out: Callable[[str], None] | None = None,
    ) -> None:
        self.watcher = watcher
        self.mode = mode
        self.max_rounds = max(0, int(max_rounds))
        self.records: Deque[RoundRecord] = deque(maxlen=max_records)
        self.stop_reason: str | None = None

        self._engine_factory = engine_factory or (lambda loaded: InspectionEngine(loaded))
        self._clock = clock or time.monotonic
        self._on_round = on_round
        self._out = out or (lambda line: None)
        self._stop = threading.Event()
        # 注入的 wait 不参与停止信号（测试里那个是假的），真实等待才用 Event
        self._wait = wait or self._stop.wait
        self._last_reload_error: str | None = None

    # ---------------------------------------------------------------- 配置视图
    @property
    def interval(self) -> float:
        return float(self.watcher.current.app.daemon.interval)

    @property
    def max_failures(self) -> int:
        return int(self.watcher.current.app.daemon.max_failures)

    @property
    def run_on_start(self) -> bool:
        return bool(self.watcher.current.app.daemon.run_on_start)

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    # ---------------------------------------------------------------- 控制
    def stop(self) -> None:
        """请求停止。当前这一轮会跑完 —— 半轮的数据进了状态库比没跑更糟。"""
        self._stop.set()

    # ---------------------------------------------------------------- 主循环
    def run(self) -> int:
        seq = 0
        failures = 0
        next_at = self._clock() + (0.0 if self.run_on_start else self.interval)

        while True:
            self._wait_until(next_at)
            if self.stopping:
                self.stop_reason = STOP_STOPPED
                break

            seq += 1
            started = self._clock()
            record = self._run_round(seq)
            self.records.append(record)

            if record.ok:
                failures = 0
            else:
                failures += 1
                if failures >= self.max_failures:
                    self.stop_reason = STOP_MAX_FAILURES
                    break

            # 从现在这轮的**开始**时刻排下一次，不是从结束时刻
            next_at = started + self.interval
            record.overran = next_at - self._clock() <= 0
            if record.overran:
                # 压着不说，运维看到的就只是"配置 5 分钟、实际 12 分钟"
                self._out(
                    f"第 {seq} 轮耗时 {record.duration_ms / 1000:.1f}s 已超过周期 "
                    f"{self.interval:.0f}s，下一轮立即开始（实际周期已等于单轮耗时）"
                )

            if self.max_rounds and seq >= self.max_rounds:
                self.stop_reason = STOP_MAX_ROUNDS
                break

        self._report_stop(seq)
        return EXIT_TOO_MANY_FAILURES if self.stop_reason == STOP_MAX_FAILURES else 0

    def _wait_until(self, target: float) -> None:
        remaining = target - self._clock()
        if remaining <= 0 or self.stopping:
            return
        self._wait(remaining)

    # ---------------------------------------------------------------- 单轮
    def _run_round(self, seq: int) -> RoundRecord:
        started_wall = _wallnow()
        started = self._clock()
        loaded, reloaded, reload_error = self.watcher.try_reload()

        if reloaded:
            self._out(f"配置已重载（第 {self.watcher.reload_count} 次），本轮起生效")
        if reload_error and reload_error != self._last_reload_error:
            # 同一个坏配置每轮都播一遍就是刷屏；换了一处错就再播一次
            self._last_reload_error = reload_error
            self._out(f"配置重载失败，继续使用上一份可用配置：{reload_error}")

        result = None
        error: str | None = None
        try:
            result = self._engine_factory(loaded).run(mode=self.mode)
        except EngineError as exc:
            error = f"巡检无法开始：{exc}"
        except Exception as exc:  # noqa: BLE001 —— 单轮任何异常都不能掀掉循环
            error = f"{type(exc).__name__}: {exc}"

        record = RoundRecord(
            seq=seq,
            started_at=started_wall,
            duration_ms=(self._clock() - started) * 1000,
            reloaded=reloaded,
        )
        if result is None:
            record.status = STATUS_FAILED
            record.error = error
        else:
            record.run_id = result.run_id
            record.findings = len(result.findings)
            record.high = result.counts.get("high", 0)
            record.suppressed = len(result.suppressed)
            # 拆成「告警 / 未判定」两半，否则和报告层对不上（见 ``RunResult.lines()``）。
            # 这里从列表直接按同一判据算，不读 result 的新属性 —— daemon 只需要
            # ``suppressed`` 这一个契约字段，测试里的假结果对象也不用跟着改。
            undetermined = sum(1 for f in result.suppressed if undetermined_reason(f) is not None)
            record.suppressed_undetermined = undetermined
            record.suppressed_alerts = len(result.suppressed) - undetermined
            record.failed = len(result.failed_tasks)

        if self._on_round is not None:
            try:
                self._on_round(record, result)
            except Exception as exc:  # noqa: BLE001 —— 回调坏了不该中断巡检
                self._out(f"输出本轮结论时出错：{type(exc).__name__}: {exc}")

        return record

    # ---------------------------------------------------------------- 收尾
    def _report_stop(self, seq: int) -> None:
        total = len(self.records)
        failed = sum(1 for item in self.records if not item.ok)
        reason = _STOP_TEXT.get(self.stop_reason or "", self.stop_reason or "未知")
        tail = f"，其中失败 {failed} 轮" if failed else ""
        self._out(f"守护结束：共 {seq} 轮{tail}（原因：{reason}）")
        if seq and total < seq:
            self._out(f"（只保留最近 {total} 轮摘要，明细见状态库 inspect state show）")

    # ---------------------------------------------------------------- 信号
    def install_signal_handlers(self) -> Callable[[], None]:
        """SIGINT/SIGTERM 都只是"请求停止"。

        第一次 Ctrl-C 让当前这轮跑完再退出 —— 中途打断会留下未完成的哈希会话，
        下一轮得续检，日志上看着像"上次没跑完"；第二次恢复默认行为，
        卡住时连按两下一定退得掉（这是人的预期，不该被优雅退出挡着）。
        """

        previous: dict[int, Any] = {}
        handled = []
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                previous[sig] = signal.getsignal(sig)
                signal.signal(sig, self._on_signal)
                handled.append(sig)
            except (ValueError, OSError):
                # 非主线程 / 平台不支持：退回默认行为，不让守护模式起不来
                previous.pop(sig, None)

        def restore() -> None:
            for sig, handler in previous.items():
                try:
                    signal.signal(sig, handler)
                except (ValueError, OSError):
                    pass

        return restore

    def _on_signal(self, signum: int, _frame: Any) -> None:
        if self.stopping:
            # 第二次：交给默认处理，立即中断
            try:
                signal.signal(signum, signal.SIG_DFL)
            except (ValueError, OSError):
                pass
            raise KeyboardInterrupt
        self._out(f"收到信号 {signum}，当前这轮跑完就退出（再按一次立即中断）")
        self.stop()


def run_daemon(watcher: ConfigWatcher, **kwargs: Any) -> int:
    """建一个守护实例跑到底。CLI 用这个，测试直接 ``Daemon`` 更灵活。"""
    daemon = Daemon(watcher, **kwargs)
    restore = daemon.install_signal_handlers()
    try:
        return daemon.run()
    finally:
        restore()


__all__ = [
    "Daemon",
    "EXIT_TOO_MANY_FAILURES",
    "RoundRecord",
    "STATUS_FAILED",
    "STATUS_OK",
    "STOP_MAX_FAILURES",
    "STOP_MAX_ROUNDS",
    "STOP_STOPPED",
    "run_daemon",
]
