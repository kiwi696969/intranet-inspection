#!/usr/bin/env python3
"""长时间稳定性压测（M7 的「连续运行无内存增长」）。

## 为什么单测不够

``tests/test_perf_smoke.py::test_steady_state_memory_does_not_grow`` 只在**预处理**这一层
连跑 5 轮。它能证明"读日志不漏"，但证明不了整条链路 —— 引擎每轮还会写状态库、写快照、
算指纹、渲报告。M7 的验收原文是「连续运行 24h 无内存增长」，现场没法真跑 24 小时，
所以这个脚本把"时间"换成"轮数"：**泄漏的特征是每轮往上抬一点，不会因为缩短就消失**。

## 怎么用

```bash
python scripts/soak.py                       # 默认 200 轮、2 万行日志
python scripts/soak.py --rounds 1000         # 更长的压测
python scripts/soak.py --minutes 30          # 按墙钟跑半小时（与 --rounds 取先到者）
python scripts/soak.py --report-every 5      # 每 5 轮出一次报告（压 jinja 模板路径）
python scripts/soak.py --json var/soak.json  # 落一份曲线，便于画图 / 贴进报告
```

退出码：0 = 判据通过；1 = 堆占用或 RSS 出现台阶式累积。

## 两个观测口径，别混着看

| 指标 | 采什么 | 用来判什么 |
|---|---|---|
| `heap` | `tracemalloc` 当前堆（`gc.collect()` 之后） | **我们有没有忘掉什么** —— 这是判据 |
| `rss` | 进程工作集 | 只做旁证：分配器缓存、DLL、GC 时机会让它抖，单看它会被噪声骗 |

判据只认 `heap`。RSS 涨而 heap 平，通常是分配器没还页给系统（不是泄漏）；
heap 涨而 RSS 平，那是泄漏被抵消在了别的分配里 —— 少见但危险。两个都打印出来，
就是为了让人一眼分辨这两种情况。

## 为什么每轮都重新构造 engine

生产里守护模式也是每轮走一次 `InspectionEngine.loaded` 的同一条路径（配置热重载后
对象会换），所以每轮新建才像真实运行。状态库、配置对象复用 —— 那才是会累积的东西。
"""

from __future__ import annotations

import argparse
import gc
import io
import json
import os
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

AUTH_LINE = (
    "2026-11-08T13:{mm:02d}:{ss:02d}.{us:06d}+08:00 soak-host sshd[{pid}]: "
    "Failed password for invalid user {user} from 192.168.96.{octet} port {port} ssh2\n"
)
NGINX_LINE = (
    '192.168.96.{octet} - - [08/Nov/2026:13:{mm:02d}:{ss:02d} +0800] '
    '"GET /index.php?id=1%27%20OR%201=1-- HTTP/1.1" 200 512 "-" "sqlmap/1.7"\n'
)

#: 判据里的"24 小时"按守护模式默认周期 5 分钟折算成轮数（288）。
ROUNDS_PER_DAY = 288

CONFIG_TEMPLATE = """\
tool:
  dry_run: true
engine:
  max_workers: 4
  task_timeout: 60
  incremental: false      # 压测每轮都全量跑：增量会把第二轮之后的工作量削掉，测不出东西
cache:
  db_path: {db}
  snapshot_keep: 5
daemon:
  interval: 300
targets:
  host: soak-host
  log_sources:
    - name: auth
      format: syslog
      candidates: [{auth_log}]
    - name: nginx_access
      format: nginx
      candidates: [{nginx_log}]
      optional: true
  baseline_paths: [{baseline_paths}]
rules:
  files: [{rules}]
"""


def _rss_kb() -> int:
    """进程工作集（KB）。不引入 psutil —— 压测脚本不该给部署增加依赖。"""
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class _Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = _Counters()
        counters.cb = ctypes.sizeof(_Counters)
        # 伪句柄 -1 必须包成 c_void_p：直接传 Python int 会被按有符号 c_int 传下去，
        # 变成非法句柄，函数返回 0（而且不会抛异常）—— 这一步踩过一次，RSS 全是 -1。
        handle = ctypes.c_void_p(ctypes.windll.kernel32.GetCurrentProcess())
        for lib_name, func_name in (
            ("kernel32", "K32GetProcessMemoryInfo"),
            ("psapi", "GetProcessMemoryInfo"),
        ):
            lib = getattr(ctypes.windll, lib_name, None)
            func = getattr(lib, func_name, None) if lib else None
            if func is None:
                continue
            if func(handle, ctypes.byref(counters), counters.cb):
                return int(counters.WorkingSetSize) // 1024
        return -1  # pragma: no cover - 只在异常平台触发

    try:  # Linux / WSL
        with open("/proc/self/statm", encoding="ascii") as fh:
            pages = int(fh.read().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE") // 1024
    except (OSError, ValueError, AttributeError):  # pragma: no cover
        return -1


def _write_log(path: Path, lines: int, line_tpl: str) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for i in range(lines):
            fh.write(
                line_tpl.format(
                    mm=i // 3600 % 60,
                    ss=i // 60 % 60,
                    us=i % 1_000_000,
                    pid=1000 + i % 500,
                    user=("admin", "root", "test")[i % 3],
                    octet=i % 250,
                    port=30000 + i % 30000,
                )
            )


def _build_workspace(root: Path, lines: int) -> Path:
    auth = root / "auth.log"
    nginx = root / "nginx_access.log"
    _write_log(auth, lines, AUTH_LINE)
    _write_log(nginx, max(lines // 10, 200), NGINX_LINE)

    baselines = []
    for idx in range(3):
        path = root / f"crit_{idx}.conf"
        path.write_text(f"# critical config {idx}\nkey=value\n", encoding="utf-8")
        baselines.append(path)

    cfg = root / "config.yaml"
    cfg.write_text(
        CONFIG_TEMPLATE.format(
            db=(root / "soak.db").as_posix(),
            auth_log=auth.as_posix(),
            nginx_log=nginx.as_posix(),
            baseline_paths=", ".join(p.as_posix() for p in baselines),
            rules=(ROOT / "rules" / "builtin.yaml").as_posix(),
        ),
        encoding="utf-8",
    )
    return cfg


def _slope(values: list[int], xs: list[float]) -> float:
    """最小二乘斜率（KB / 轮）。比"首末差"抗噪：中间抖一下不会把结论带偏。"""
    if len(values) < 2:
        return 0.0
    mean_x = statistics.fmean(xs)
    mean_y = statistics.fmean(values)
    num = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, values))
    den = sum((x - mean_x) ** 2 for x in xs)
    return num / den if den else 0.0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="长时间稳定性压测（轮间内存是否累积）")
    ap.add_argument("--rounds", type=int, default=200, help="轮数上限（默认 200）")
    ap.add_argument("--minutes", type=float, default=0.0, help="墙钟上限（分钟，0 = 不限）")
    ap.add_argument("--lines", type=int, default=20_000, help="每轮日志行数（默认 2 万）")
    ap.add_argument(
        "--report-every", type=int, default=0, help="每 N 轮出一次报告（0 = 不出，压模板路径用）"
    )
    ap.add_argument("--json", default="", help="把逐轮曲线写成 JSON")
    ap.add_argument("--keep-dir", action="store_true", help="保留临时工作目录（排查用）")
    ap.add_argument(
        "--max-growth-kb", type=int, default=512, help="尾段（后三分之一）堆增长上限（KB，默认 512）"
    )
    ap.add_argument(
        "--max-daily-kb",
        type=int,
        default=8192,
        help="尾段斜率折算到 24h 的增长上限（KB，默认 8 MB）",
    )
    ap.add_argument(
        "--max-step-kb",
        type=int,
        default=256,
        help="「大台阶」的判定阈值（KB，默认 256）；出现 3 次及以上判失败",
    )
    args = ap.parse_args(argv)

    from intranet_inspection.config import load_config
    from intranet_inspection.engine import InspectionEngine

    tmpdir = tempfile.mkdtemp(prefix="ii-soak-")
    work = Path(tmpdir)
    cfg = _build_workspace(work, args.lines)
    loaded = load_config(cfg)

    deadline = time.perf_counter() + args.minutes * 60 if args.minutes > 0 else None
    samples: list[dict[str, float]] = []
    started = time.perf_counter()

    tracemalloc.start()
    try:
        for rnd in range(1, args.rounds + 1):
            t0 = time.perf_counter()
            result = InspectionEngine(loaded).run(mode="full")
            if args.report_every and rnd % args.report_every == 0:
                # 走生产的同一条链路（矩阵 + 模板 + 保留策略），不要自己拼一份 ——
                # 压测压的是真实路径，自己拼一条等于测了个不存在的东西。
                from intranet_inspection.cli_report import report_from_result

                report_from_result(
                    loaded, result, out_dir=work / "reports", keep=3, host="soak-host"
                )
            gc.collect()
            heap_kb = tracemalloc.get_traced_memory()[0] / 1024
            samples.append(
                {
                    "round": rnd,
                    "heap_kb": heap_kb,
                    "rss_kb": _rss_kb(),
                    "seconds": time.perf_counter() - t0,
                    "cumulative_s": time.perf_counter() - started,
                    "findings": len(result.findings),
                }
            )
            if rnd == 1 or rnd % 25 == 0:
                s = samples[-1]
                print(
                    f"  轮 {rnd:>4}/{args.rounds}  heap {s['heap_kb']:>8.1f} KB  "
                    f"rss {s['rss_kb']:>8.0f} KB  {s['seconds']:.2f}s/轮  "
                    f"累计 {s['cumulative_s'] / 60:.1f} min",
                    flush=True,
                )
            if deadline and time.perf_counter() > deadline:
                print(f"  达到墙钟上限 {args.minutes} 分钟，停止于第 {rnd} 轮")
                break
    finally:
        tracemalloc.stop()

    heaps = [s["heap_kb"] for s in samples]
    rss = [s["rss_kb"] for s in samples]
    # 预热期不计入判据：第 1 轮会建连接池、编译正则、填模板缓存，本来就比稳态高。
    # 把它算进去，斜率会被这条"起跑线"带偏 —— 8 轮时实测斜率 2472 B/轮，
    # 300 轮时同样的代码只有几 B/轮。判据要的是**稳态段**的走势。
    warmup = min(max(3, len(samples) // 10), len(samples) - 1) if len(samples) > 3 else 0
    steady = heaps[warmup:]
    xs = [s["round"] for s in samples][warmup:]
    growth = steady[-1] - steady[0]
    steps = [b - a for a, b in zip(steady, steady[1:])] or [0.0]
    slope = _slope(steady, xs)

    # 尾段（后三分之一）单独看：一次性扩容和"每轮漏一点"在这里分得最开。
    # 实测过的例子：第 76～90 轮之间有 +1283 KB 的单次台阶，来自 ``sys.intern`` 的
    # 字符串表扩容（pathlib 解析路径时 intern 每个分量），之后完全走平 ——
    # 那是**有界缓存**，不是泄漏。只看"最大台阶"会把它判成泄漏，
    # 而只看"首末差"又会被这条台阶吃掉整个预算。所以判据落在尾段斜率上。
    tail_start = max(len(steady) * 2 // 3, 0)
    tail = steady[tail_start:]
    tail_xs = xs[tail_start:]
    tail_growth = tail[-1] - tail[0] if len(tail) > 1 else 0.0
    tail_slope = _slope(tail, tail_xs)

    big_steps = [s for s in steps if s >= args.max_step_kb]
    rss_growth = (rss[-1] - rss[0]) if rss and rss[0] >= 0 else 0.0
    total_min = (time.perf_counter() - started) / 60

    print()
    print(f"轮数 {len(samples)}，总耗时 {total_min:.2f} 分钟，每轮 {args.lines} 行日志")
    print(f"堆：首 {heaps[0]:.1f} KB → 末 {heaps[-1]:.1f} KB（含预热期）")
    print(
        f"堆：稳态第 {warmup + 1} 轮 {steady[0]:.1f} KB → 末 {steady[-1]:.1f} KB，"
        f"首末差 {growth:+.1f} KB"
    )
    print(
        f"堆：尾段 {len(tail)} 轮 {tail[0]:.1f} → {tail[-1]:.1f} KB，"
        f"增长 {tail_growth:+.1f} KB，斜率 {tail_slope * 1000:+.1f} B/轮"
    )
    print(
        f"堆：最大单轮台阶 {max(steps):+.1f} KB，≥256 KB 的台阶 {len(big_steps)} 次"
        f"（≥{args.max_step_kb} KB 记一次；一次性扩容只有 1 次且随即走平，真泄漏会反复出现）"
    )
    print(f"RSS：首 {rss[0]:.0f} KB → 末 {rss[-1]:.0f} KB，差 {rss_growth:+.0f} KB（仅旁证）")

    ok = True
    # 判据一：把尾段斜率折成「跑满 24h 会涨多少」。直接卡 B/轮 没意义 ——
    # 短尾段的斜率被几 KB 的抖动放大，实测 620 B/轮 折出来一天才 181 KB，
    # 而 5 分钟一轮 × 24h = 288 轮是这套工具的默认节奏。
    projected_kb = tail_slope * ROUNDS_PER_DAY
    print(f"堆：按 5 分钟一轮折 24h（{ROUNDS_PER_DAY} 轮）预计增长 {projected_kb:+.0f} KB")
    if projected_kb > args.max_daily_kb:
        print(
            f"✗ 24h 折算增长 {projected_kb:.0f} KB 超过上限 {args.max_daily_kb} KB"
            f"（尾段斜率 {tail_slope * 1000:.1f} B/轮）"
        )
        ok = False
    # 判据二：尾段仍然长出半个 MB 以上 —— 斜率被台阶掩盖时才抓得住。
    if tail_growth >= args.max_growth_kb:
        print(f"✗ 尾段仍增长 {tail_growth:.0f} KB（上限 {args.max_growth_kb} KB），尾部没有走平")
        ok = False
    # 判据三：大台阶出现 3 次及以上。1 次是缓存扩容，反复出现就是每轮都在攒。
    if len(big_steps) >= 3:
        print(f"✗ 出现 {len(big_steps)} 次 ≥256 KB 的台阶，这种累积在 24h 里会变成 OOM")
        ok = False

    if ok:
        print("✓ 判据通过：尾段斜率、尾段增长、大台阶次数三项都在界内")

    if args.json:
        out = Path(args.json)
        out.parent.mkdir(parents=True, exist_ok=True)
        io.open(out, "w", encoding="utf-8").write(
            json.dumps(
                {
                    "rounds": len(samples),
                    "warmup_rounds": warmup,
                    "lines_per_round": args.lines,
                    "minutes": round(total_min, 2),
                    "heap_growth_kb": round(growth, 1),
                    "heap_slope_bytes_per_round": round(slope * 1024, 1),
                    "tail_growth_kb": round(tail_growth, 1),
                    "tail_slope_bytes_per_round": round(tail_slope * 1024, 1),
                    "projected_24h_kb": round(projected_kb, 0),
                    "big_step_count": len(big_steps),
                    "max_step_kb": round(max(steps), 1),
                    "rss_growth_kb": round(rss_growth, 0),
                    "samples": samples,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        print(f"曲线已写入 {out}")

    if not args.keep_dir:
        import shutil

        shutil.rmtree(work, ignore_errors=True)
    else:
        print(f"工作目录保留在 {work}")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
