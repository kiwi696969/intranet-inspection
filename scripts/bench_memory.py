"""峰值内存基准（NFR-1.4：10 万行日志下 ≤ 300 MB）。

## 为什么要单独量

`bench_stages.py` 量的是**分段耗时**，它把 10 万条 Event 全部装进一个 list 里
再逐段跑 —— 那是为了对比各段成本，不是巡检的真实形态。拿它的内存当巡检峰值会
高估一个数量级，反过来又说不清"到底哪一份代码在吃内存"。

这里量的是**引擎真跑一遍**：`InspectionEngine.run()` 从读日志到出结论，
期间的进程峰值工作集（Windows: PeakWorkingSetSize / POSIX: ru_maxrss）。
引擎是流式的，峰值应当与行数弱相关 —— 真随行数线性涨，说明某处把事件攒起来了。

## 用法

    python scripts/bench_memory.py                # 10 万行
    python scripts/bench_memory.py --lines 50000  # 换规模看是否线性

退出码 0 = 达标，1 = 超 NFR-1.4。
"""

from __future__ import annotations

import argparse
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

#: NFR-1.4：10 万行日志下峰值内存上限（MB）
LIMIT_MB = 300

AUTH_LINE = (
    "2026-11-08T13:{mm:02d}:{ss:02d}.{us:06d}+08:00 bench-host sshd[{pid}]: "
    "Failed password for invalid user {user} from 192.168.96.{octet} port {port} ssh2\n"
)

CONFIG = """\
tool:
  dry_run: true
engine:
  max_workers: 4
  task_timeout: 60
cache:
  db_path: {db}
targets:
  host: bench-host
  log_sources:
    - name: auth
      format: syslog
      candidates: [{log}]
  baseline_paths: []
rules:
  files: [{rules}]
"""


def _peak_kb() -> int:
    """本进程自启动以来的峰值内存（KB）。"""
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
        # -1 必须包成 c_void_p，直接传 int 会被当非法句柄（详见 scripts/soak.py 注释）
        handle = ctypes.c_void_p(ctypes.windll.kernel32.GetCurrentProcess())
        for lib_name, func_name in (
            ("kernel32", "K32GetProcessMemoryInfo"),
            ("psapi", "GetProcessMemoryInfo"),
        ):
            lib = getattr(ctypes.windll, lib_name, None)
            func = getattr(lib, func_name, None) if lib else None
            if func is not None and func(handle, ctypes.byref(counters), counters.cb):
                return int(counters.PeakWorkingSetSize) // 1024
        return -1

    import resource

    usage = resource.getrusage(resource.RUSAGE_SELF)
    # Linux 给的是 KB，macOS 给的是字节
    return int(usage.ru_maxrss if sys.platform != "darwin" else usage.ru_maxrss // 1024)


def _write_log(path: Path, lines: int) -> int:
    written = 0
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
            written += 1
    return written


def run(lines: int) -> int:
    from intranet_inspection.config import load_config
    from intranet_inspection.engine import InspectionEngine

    work = Path(tempfile.mkdtemp(prefix="ii-mem-"))
    log = work / "auth.log"
    size = _write_log(log, lines)
    cfg_path = work / "config.yaml"
    cfg_path.write_text(
        CONFIG.format(
            db=str(work / "state.db").replace("\\", "/"),
            log=str(log).replace("\\", "/"),
            rules=str(ROOT / "rules" / "builtin.yaml").replace("\\", "/"),
        ),
        encoding="utf-8",
    )

    loaded = load_config(cfg_path)
    base_kb = _peak_kb()

    started = time.perf_counter()
    result = InspectionEngine(loaded).run(mode="full")
    cost = time.perf_counter() - started

    peak_kb = _peak_kb()
    peak_mb = peak_kb / 1024
    delta_mb = (peak_kb - base_kb) / 1024

    print(f"\n### 峰值内存（{size:,} 行 / {log.stat().st_size / 1024 / 1024:.1f} MB）\n")
    print("| 指标 | 数值 |")
    print("|---|---|")
    print(f"| 装配置后基线 | {base_kb / 1024:.0f} MB |")
    print(f"| 巡检期间峰值 | {peak_mb:.0f} MB |")
    print(f"| 巡检带来的增量 | {delta_mb:+.0f} MB |")
    print(f"| 整轮耗时 | {cost * 1000:.0f} ms |")
    print(f"| 结论数 | {len(result.findings)} 条 |")

    ok = peak_mb <= LIMIT_MB
    print()
    if ok:
        print(f"✓ NFR-1.4 达标：峰值 {peak_mb:.0f} MB ≤ {LIMIT_MB} MB")
    else:
        print(f"✗ NFR-1.4 不达标：峰值 {peak_mb:.0f} MB > {LIMIT_MB} MB")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="峰值内存基准（NFR-1.4）")
    parser.add_argument("--lines", type=int, default=100_000, help="生成多少行（默认 10 万）")
    args = parser.parse_args(argv)
    return run(args.lines)


if __name__ == "__main__":
    raise SystemExit(main())
