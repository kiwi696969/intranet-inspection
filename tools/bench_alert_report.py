#!/usr/bin/env python
"""C 侧性能基准：告警层与报告层在大量结论下的耗时（NFR-1，A/B 主责，C 提供自己的那段）。

**为什么单独有一个脚本**：性能数字如果只在某次对话里出现过，就不能在验收现场复现。
这个脚本不构造目标机、不依赖日志文件，只把"给定 N 条结论"这件事压到 C 的两层上，
所以换台机器跑出来的数可以互相比较。

口径（三条，写清楚是为了避免"我们的工具很快"这种没法验证的说法）：

1. **只测 C 的两层**：``AlertPipeline.run``（条款注入 + 分级 + 去重 + 未判定聚合）
   与 ``build_matrix + write_reports``（矩阵 + 两份模板渲染 + 落盘）。
   引擎、日志读取、哈希都不在内 —— 那些是 A/B 的耗时。
2. **取中位数**，不是最快一次：GC 与磁盘缓存会让单次测量抖，中位数才是可复述的数。
3. **结论数与耗时一起报**：100 条 0.2 ms 和 3000 条 60 ms 说的是同一件事，
   只报时间的性能表格通常是在藏分母。

用法::

    python tools/bench_alert_report.py                 # 100 / 1000 / 3000
    python tools/bench_alert_report.py --counts 5000   # 自定义
"""

from __future__ import annotations

import argparse
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from intranet_inspection.alert import AlertPipeline  # noqa: E402
from intranet_inspection.compliance import build_matrix, load_compliance  # noqa: E402
from intranet_inspection.models import Evidence, Finding, Severity  # noqa: E402
from intranet_inspection.report import write_reports  # noqa: E402


def make_findings(count: int) -> list[Finding]:
    """造 N 条同规则、不同对象的结论。

    对象（subject）逐条不同是刻意的：去重是按指纹做的，全同一条会被合并成 1 条，
    基准就变成"测 1 条有多快"，与实际负载不是一回事。
    """
    evidence = Evidence(
        raw_lines=["Failed password for invalid user admin from 10.0.0.9 port 51234 ssh2"],
        locations=["/var/log/auth.log:412"],
        reproduce="grep -nE 'Failed password' /var/log/auth.log",
    )
    return [
        Finding(
            rule_id="ssh_brute_force",
            level=Severity.HIGH,
            title="SSH 暴力破解",
            subject=f"user{i % 50}@10.0.{i % 256}.{i % 200}",
            evidence=evidence,
            host="bench",
        )
        for i in range(count)
    ]


def bench(count: int, rounds: int = 3) -> tuple[float, float, int, int]:
    cmap = load_compliance(ROOT / "rules" / "compliance.yaml")
    findings = make_findings(count)

    alert_times: list[float] = []
    bundle = None
    for _ in range(rounds):
        started = time.perf_counter()
        bundle = AlertPipeline(compliance=cmap).run(
            findings, now=datetime.now(timezone.utc), dry_run=True
        )
        alert_times.append(time.perf_counter() - started)
    assert bundle is not None

    report_times: list[float] = []
    size = 0
    with tempfile.TemporaryDirectory() as workdir:
        for _ in range(rounds):
            started = time.perf_counter()
            matrix = build_matrix(cmap, [alert.finding for alert in bundle.alerts])
            paths = write_reports(bundle, workdir, matrix=matrix, cmap=cmap)
            report_times.append(time.perf_counter() - started)
            size = paths["markdown"].stat().st_size

    return statistics.median(alert_times), statistics.median(report_times), len(bundle.alerts), size


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="C 侧性能基准（告警层 + 报告层）")
    parser.add_argument(
        "--counts", type=int, nargs="+", default=[100, 1000, 3000], help="结论条数"
    )
    parser.add_argument("--rounds", type=int, default=3, help="每档重复次数（取中位数）")
    args = parser.parse_args(argv)

    print(f"{'结论数':>8}  {'告警层':>10}  {'报告层':>10}  {'报告内告警':>8}  {'md 大小':>8}")
    for count in args.counts:
        alert_ms, report_ms, alerts, size = bench(count, args.rounds)
        print(
            f"{count:>8}  {alert_ms * 1000:>8.1f}ms  {report_ms * 1000:>8.1f}ms"
            f"  {alerts:>8}  {size / 1024:>6.0f}KB"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
