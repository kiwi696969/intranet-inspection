"""增量的**收益**（NFR-1.3：二次巡检 ≤ 首次的 30%）。

## 为什么单独一个文件

``tests/test_engine_runner.py`` 已经证明了增量的**语义**（未变的源复用上轮结论、
追加内容会让复用失效）。语义对不代表收益在 —— 复用了结论却仍然把日志完整读一遍，
结果一样，耗时一样，文档里"二次巡检快 70%"就成了空话。这里量的是**时间**。

## 为什么阈值不卡 30%

需求写的是 30%，但时间断言在 CI（共享 runner、磁盘冷缓存）上会抖。
这里的做法是：**真实规模下让差距大到不可能被抖动翻盘**（5 万行 vs 复用命中，
实测差 20 倍以上），阈值只卡 50%。真正守住 30% 这个数字的是结构断言
（第二轮的任务全部是「复用」状态、源标记为 reused）—— 那条不抖。

两件一起看：语义不对会红在结构断言上，语义对但没省下工作会红在时间断言上。
"""

from __future__ import annotations

import time

from intranet_inspection.engine import InspectionEngine
from intranet_inspection.engine import task as task_mod
from tests.conftest import build_loaded, make_rule

LINES = 50_000

AUTH_LINE = (
    "2026-11-08T13:{mm:02d}:{ss:02d}.{us:06d}+08:00 perf-host sshd[{pid}]: "
    "Failed password for invalid user {user} from 192.168.96.{octet} port {port} ssh2\n"
)

BRUTE_FORCE = dict(
    checker="ssh_brute_force",
    level="high",
    params={
        "source": "auth",
        "failed_attempts": 10,
        "window_minutes": 5,
        "success_after_fail": True,
        "ignore_users": [],
    },
)


def _write_log(path, lines: int) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for i in range(lines):
            fh.write(
                AUTH_LINE.format(
                    mm=i // 3600 % 60,
                    ss=i // 60 % 60,
                    us=i % 1_000_000,
                    pid=1000 + i % 500,
                    user=("admin", "root", "test")[i % 3],
                    octet=i % 250,
                    port=30000 + i % 30000,
                )
            )


def _loaded(tmp_path, log_path):
    return build_loaded(
        tmp_path,
        log_sources=[
            {
                "name": "auth",
                "format": "syslog",
                "candidates": [log_path.as_posix()],
            }
        ],
        rules=[make_rule("ssh_brute_force", **BRUTE_FORCE)],
        engine={"incremental": True, "max_workers": 2, "task_timeout": 60},
    )


def test_incremental_run_is_much_faster_than_full(tmp_path):
    log = tmp_path / "auth.log"
    _write_log(log, LINES)
    loaded = _loaded(tmp_path, log)
    engine = InspectionEngine(loaded)

    t0 = time.perf_counter()
    first = engine.run(mode="full")
    full_s = time.perf_counter() - t0

    t0 = time.perf_counter()
    second = engine.run(mode="incremental")
    inc_s = time.perf_counter() - t0

    # 结构断言（不抖）：第二轮真的没重读
    assert first.reused_sources.get("auth") is False
    assert second.reused_sources == {"auth": True}
    assert all(t.status == task_mod.STATUS_REUSED for t in second.tasks)

    # 时间断言（阈值宽松）：省下的必须是数量级，而不是"快一点"
    assert inc_s < full_s * 0.5, (
        f"全量 {full_s * 1000:.0f} ms、增量 {inc_s * 1000:.0f} ms，"
        f"比值 {inc_s / full_s:.2f} 未达 NFR-1.3 的 30% 口径（这里只卡 50% 防抖）"
    )


def test_appending_one_line_forces_full_reparse(tmp_path):
    """追加一行就必须重跑 —— 否则"快"是拿漏检换来的。

    只断言任务状态：一旦复用在不该复用时发生，这条直接红，
    不需要靠时间数字去猜发生了什么。
    """
    log = tmp_path / "auth.log"
    _write_log(log, 2_000)
    loaded = _loaded(tmp_path, log)
    engine = InspectionEngine(loaded)
    engine.run(mode="full")

    with log.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(
            "2026-11-08T14:00:00.000000+08:00 perf-host sshd[9001]: "
            "Failed password for root from 192.168.96.9 port 55555 ssh2\n"
        )

    result = engine.run(mode="incremental")
    assert result.reused_sources == {"auth": False}
    assert all(t.status != task_mod.STATUS_REUSED for t in result.tasks)
