"""M7 的两个验收数字，一次跑出来。

验收原文：**10 万行日志巡检耗时可接受；连续运行 24h 无内存增长。**

24 小时没法在验收现场跑，所以这里做的是同一条曲线上的缩短版：
同一进程里连跑 N 轮全量巡检，每轮结束记一次 Python 堆当前值。**看趋势不看绝对值** ——
只要每轮之间的增量不随轮次单调上升（没有"跑得越久占得越多"），就是没有泄漏。

为什么用 ``tracemalloc`` 而不是任务管理器里的内存：进程 RSS 受分配器缓存、GC 时机、
.dll 加载影响，几百 KB 的泄漏会被噪声淹掉。``tracemalloc`` 量的是**本进程 Python 对象的
净增量**，正是"我们有没有忘掉什么"这个问题要的答案。

跑法::

    PYTHONPATH=src python tools/bench_large_log.py                # 默认 10 万行 / 5 轮
    PYTHONPATH=src python tools/bench_large_log.py --lines 300000 --rounds 10

输出一份 Markdown 表，直接贴进测试报告。
"""

from __future__ import annotations

import argparse
import gc
import random
import statistics
import sys
import time
import tracemalloc
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from intranet_inspection.alert import (  # noqa: E402
    AlertPipeline,
    DedupePolicy,
    JsonStateStore,
    bundle_from_result,
)
from intranet_inspection.alert.channels import channels_from_config  # noqa: E402
from intranet_inspection.compliance import build_matrix, load_compliance  # noqa: E402
from intranet_inspection.config.loader import load_config  # noqa: E402
from intranet_inspection.engine import InspectionEngine  # noqa: E402
from intranet_inspection.models import Severity  # noqa: E402
from intranet_inspection.report import write_reports  # noqa: E402

# 攻击特征占约 6%：全是正常登录的话规则一条都不命中，"巡检耗时"会虚低
# （命中的日志行要多走一遍字段抽取与多行合并）。
ATTACK_RATIO = 0.06
HOSTS = ("web01", "web02", "db01", "app01")
USERS = ("root", "deploy", "ops", "backup", "www-data")


def make_line(idx: int, rnd: random.Random) -> str:
    """造一行 syslog 风格的 auth 日志。时间单调递增，保证时间过滤与排序有真实输入。"""
    sec = idx % 60
    minute = (idx // 60) % 60
    hour = (idx // 3600) % 24
    day = 13 + (idx // 86400)
    stamp = f"Nov {day:>2} {hour:02d}:{minute:02d}:{sec:02d}"
    host = rnd.choice(HOSTS)

    if rnd.random() < ATTACK_RATIO:
        roll = rnd.random()
        user = rnd.choice(USERS)
        ip = f"203.0.113.{rnd.randint(1, 250)}"
        if roll < 0.6:
            return (
                f"{stamp} {host} sshd[{rnd.randint(1000, 9999)}]: Failed password for "
                f"invalid user {user} from {ip} port {rnd.randint(30000, 60000)} ssh2"
            )
        if roll < 0.8:
            return (
                f"{stamp} {host} sudo: {user} : command not allowed ; "
                f"TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/bin/cat /etc/shadow"
            )
        return (
            f"{stamp} {host} sshd[{rnd.randint(1000, 9999)}]: Accepted password for "
            f"{user} from {ip} port {rnd.randint(30000, 60000)} ssh2"
        )

    user = rnd.choice(USERS)
    return (
        f"{stamp} {host} sshd[{rnd.randint(1000, 9999)}]: Accepted publickey for "
        f"{user} from 10.0.0.{rnd.randint(2, 250)} port {rnd.randint(30000, 60000)} ssh2"
    )


def generate_log(path: Path, lines: int, seed: int = 20261114) -> int:
    rnd = random.Random(seed)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for idx in range(lines):
            fh.write(make_line(idx, rnd) + "\n")
    return path.stat().st_size


def write_config(work: Path, log_path: Path, lines: int) -> Path:
    data = {
        "tool": {"version": "0.1.0", "dry_run": True},
        # 并发 4：和单机巡检的默认值同量级，不用 8 去刷一个好看的数
        "engine": {"max_workers": 4, "task_timeout": 120, "incremental": False, "resume": False},
        "cache": {"db_path": (work / "inspect.db").as_posix()},
        "targets": {
            "host": "bench-host",
            "log_sources": [{"name": "auth", "format": "syslog", "candidates": [log_path.as_posix()]}],
        },
        "rules": {
            "files": [
                (ROOT / "rules" / "builtin.yaml").as_posix(),
                (ROOT / "rules" / "compliance.yaml").as_posix(),
            ]
        },
        "alert": {
            "dedup_window_minutes": 0,  # 基准不看去重，直接关掉
            "channels": [{"type": "file", "path": (work / "alerts").as_posix()}],
        },
        "report": {"output_dir": (work / "reports").as_posix()},
    }
    path = work / "config.yaml"
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


@dataclass
class Round:
    seconds: float
    engine_s: float
    alert_s: float
    report_s: float
    peak_mb: float
    current_mb: float
    alerts: int
    rule_ms: float


def one_round(config_path: Path, *, reset_state: bool) -> Round:
    """跑一轮完整链路：引擎 → 告警 → 矩阵 → 报告。"""
    if reset_state:
        for name in ("inspect.db", "alert_state.json"):
            target = config_path.parent / name
            if target.exists():
                target.unlink()

    loaded = load_config(str(config_path))
    app = loaded.app

    t0 = time.perf_counter()
    result = InspectionEngine(loaded).run(mode="full")
    engine_s = time.perf_counter() - t0

    cmap = load_compliance(ROOT / "rules" / "compliance.yaml")
    minutes = int(app.alert.dedup_window_minutes)
    pipeline = AlertPipeline(
        dedupe_policy=DedupePolicy(
            windows={level: timedelta(minutes=minutes) for level in Severity}
        ),
        store=JsonStateStore(Path(app.cache.db_path).parent / "alert_state.json"),
        channels=tuple(channels_from_config(app.alert)),
    )
    t1 = time.perf_counter()
    bundle = bundle_from_result(result, pipeline=pipeline)
    alert_s = time.perf_counter() - t1

    hits = [alert.finding for alert in (*bundle.alerts, *bundle.suppressed)]
    matrix = build_matrix(cmap, hits, enabled_rule_ids=pipeline.enabled_rule_ids)
    t2 = time.perf_counter()
    write_reports(bundle, app.report.output_dir, matrix=matrix, cmap=cmap, host="bench-host", keep=3)
    report_s = time.perf_counter() - t2

    peak = tracemalloc.get_traced_memory()[1] / 1024 / 1024
    current = tracemalloc.get_traced_memory()[0] / 1024 / 1024
    rule_ms = sum(getattr(task, "duration_ms", 0.0) for task in getattr(result, "tasks", ()))
    print(
        f"    引擎 {engine_s:6.2f}s | 告警 {alert_s:5.2f}s | 报告 {report_s:5.2f}s "
        f"| 规则累计 {rule_ms:7.0f}ms | 告警 {bundle.total} 条 | 堆 {current:6.2f}MB"
    )
    return Round(
        seconds=engine_s + alert_s + report_s,
        engine_s=engine_s,
        alert_s=alert_s,
        report_s=report_s,
        peak_mb=peak,
        current_mb=current,
        alerts=bundle.total,
        rule_ms=rule_ms,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="10 万行日志性能与内存基准")
    parser.add_argument("--lines", type=int, default=100_000, help="日志行数（默认 10 万）")
    parser.add_argument("--rounds", type=int, default=5, help="连续轮数（默认 5）")
    parser.add_argument("--work", default="runtime/bench", help="工作目录")
    args = parser.parse_args()

    work = (ROOT / args.work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    log_path = work / "auth.log"

    print(f"[1/3] 生成 {args.lines:,} 行日志 …")
    t0 = time.perf_counter()
    size = generate_log(log_path, args.lines)
    print(f"      {log_path}  {size / 1024 / 1024:.1f} MB  用时 {time.perf_counter() - t0:.2f}s")

    print("[2/3] 首轮（冷启动，状态库为空）…")
    config_path = write_config(work, log_path, args.lines)
    tracemalloc.start()
    warm = one_round(config_path, reset_state=True)
    tracemalloc.stop()

    print(f"[3/3] 连续 {args.rounds} 轮（再看内存趋势）…")
    tracemalloc.start()
    rounds: list[Round] = []
    for idx in range(1, args.rounds + 1):
        print(f"  第 {idx} 轮")
        rounds.append(one_round(config_path, reset_state=True))
    tracemalloc.stop()

    currents = [r.current_mb for r in rounds]
    growth = currents[-1] - currents[0]
    per_round = growth / max(len(rounds) - 1, 1)

    print()
    print("<!-- 直接贴进测试报告 -->")
    print(f"| 项目 | 数值 |")
    print(f"|---|---|")
    print(f"| 日志行数 | {args.lines:,} |")
    print(f"| 日志体积 | {size / 1024 / 1024:.1f} MB |")
    print(f"| 单轮总耗时（冷启动） | {warm.seconds:.2f} s |")
    print(f"| 单轮总耗时（{args.rounds} 轮均值） | {statistics.mean(r.seconds for r in rounds):.2f} s |")
    print(f"| 其中 引擎（读日志→预处理→规则） | {statistics.mean(r.engine_s for r in rounds):.2f} s |")
    print(f"| 其中 告警流水线（去重→分拣→通道） | {statistics.mean(r.alert_s for r in rounds) * 1000:.0f} ms |")
    print(f"| 其中 报告渲染（md+html） | {statistics.mean(r.report_s for r in rounds) * 1000:.0f} ms |")
    print(f"| 规则执行累计（多线程） | {statistics.mean(r.rule_ms for r in rounds):.0f} ms |")
    print(f"| 每千行耗时 | {statistics.mean(r.seconds for r in rounds) / args.lines * 1000 * 1000:.1f} ms |")
    print(f"| 峰值堆占用 | {max(r.peak_mb for r in [warm, *rounds]):.1f} MB |")
    print(f"| 每轮结束堆占用 | {' / '.join(f'{x:.2f}' for x in currents)} MB |")
    print(f"| 第 1 轮 → 最後一轮增量 | {growth:+.2f} MB（每轮平均 {per_round:+.3f} MB） |")
    print(f"| 告警条数（每轮） | {statistics.mode(r.alerts for r in rounds)} 条 |")
    print()

    # 判据：单调上升才叫泄漏；有涨有落说明只是 GC 时机差异
    monotonic = all(b >= a for a, b in zip(currents, currents[1:]))
    if per_round > 1.0 and monotonic:
        print(f"[WARN] 堆占用随轮次单调上升（每轮 {per_round:+.3f} MB），需要排查是否泄漏")
        return 1
    print(f"[ok] 无单调上升趋势（首末差 {growth:+.2f} MB，判据：每轮 >1 MB 且单调才告警）")
    return 0


if __name__ == "__main__":
    gc.collect()
    raise SystemExit(main())
