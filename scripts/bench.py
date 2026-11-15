#!/usr/bin/env python3
"""B 侧模块的性能基准（对应 NFR-1.1 吞吐 / NFR-1.4 内存）。

## 为什么要有这个脚本

单测证明"对不对"，这个脚本回答"够不够快、内存会不会炸"。报告里"能处理多大规模"
这句话，要么来自实测，要么就是猜 —— 答辩时被问"十万行日志跑多久"，
拿不出数字会很难受。

## 怎么用

```bash
python scripts/bench.py                    # 默认 20 万行
python scripts/bench.py --lines 500000     # 更大规模
python scripts/bench.py --skip-snapshot    # 跳过快照部分
```

输出一张表，末行给出峰值内存。**这些数字与机器有关**，交付说明里引用时必须
连同运行环境一起写（CPU / 内存 / 是否 SSD），否则没有意义。

## 两个刻意的设计

1. **用生成的数据，不用仓库里的 fixture** —— fixture 只有几十行，测不出吞吐。
   生成的每行格式与 `tests/fixtures/logs/auth_ubuntu24.log` 一致，走真实解析器。
2. **内存用 tracemalloc 量"读日志"这一段** —— 阅读器是流式的，峰值应当与文件
   大小**无关**；如果随着行数线性上涨，说明某处把整份文件读进了内存（真回归）。
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from intranet_inspection.checks import baseline as baseline_mod  # noqa: E402
from intranet_inspection.checks import fs_meta  # noqa: E402
from intranet_inspection.context import Context  # noqa: E402
from intranet_inspection.preprocess import Preprocessor  # noqa: E402
from intranet_inspection.reader import FileReader, LogSource, SnapshotReader, create_snapshot  # noqa: E402

AUTH_LINE = (
    "2026-11-08T13:{mm:02d}:{ss:02d}.{us:06d}+08:00 lab-ubuntu sshd[{pid}]: "
    "Failed password for invalid user {user} from 192.168.96.{octet} port {port} ssh2\n"
)
USERS = ("admin", "root", "test", "oracle", "postgres", "ubuntu")


def _now() -> float:
    return time.perf_counter()


def make_auth_log(path: Path, lines: int) -> int:
    """生成一份格式合法的 syslog（每行都是可解析的 sshd 失败记录）。"""
    written = 0
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for i in range(lines):
            fh.write(
                AUTH_LINE.format(
                    mm=i // 3600 % 60,
                    ss=i // 60 % 60,
                    us=i % 1_000_000,
                    pid=1000 + i % 500,
                    user=USERS[i % len(USERS)],
                    octet=i % 250,
                    port=30000 + i % 30000,
                )
            )
            written += 1
    return written


def bench_read(reader: FileReader, path: str, size_mb: float) -> tuple[float, int]:
    t0 = _now()
    lines = sum(1 for _ in reader.iter_lines(path))
    elapsed = _now() - t0
    print(f"  逐行读取      {lines:>9,} 行  {elapsed:7.2f}s  {lines / elapsed:>10,.0f} 行/s  {size_mb / elapsed:6.1f} MB/s")
    return elapsed, lines


def bench_preprocess(path: str, size_mb: float) -> int:
    source = LogSource(name="auth", candidates=(path,), fmt="syslog")
    reader = FileReader()
    t0 = _now()
    events = sum(1 for _ in Preprocessor().iter_events(reader, source))
    elapsed = _now() - t0
    print(
        f"  预处理        {events:>9,} 事件 {elapsed:7.2f}s  {events / elapsed:>10,.0f} 事件/s  {size_mb / elapsed:6.1f} MB/s"
    )
    return events


def bench_peak_memory(path: str, lines: int) -> None:
    """流式读取的峰值内存应当与文件行数无关。"""
    source = LogSource(name="auth", candidates=(path,), fmt="syslog")
    tracemalloc.start()
    reader = FileReader()
    consumed = sum(1 for _ in Preprocessor().iter_events(reader, source))
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(
        f"  峰值内存      {peak / 1024 / 1024:7.1f} MB（流式消费 {consumed:,} 个事件）"
        f"  → {peak / max(consumed, 1):.1f} 字节/事件"
    )


def bench_hash(paths: list[str], total_mb: float) -> None:
    reader = FileReader()
    t0 = _now()
    for path in paths:
        baseline_mod.hash_file(reader, path)
    elapsed = _now() - t0
    print(f"  哈希校验      {len(paths):>9,} 文件 {elapsed:7.2f}s  {total_mb / elapsed:6.1f} MB/s（SHA-256）")


def bench_snapshot(root: Path, targets: list[str]) -> None:
    reader = FileReader(root=root)
    snap = root / "_snap"
    t0 = _now()
    manifest = create_snapshot(reader, targets, snap, snapshot_id="bench")
    write_elapsed = _now() - t0

    replay = SnapshotReader(snap)
    t0 = _now()
    total = 0
    for logical in manifest.entries:
        total += sum(1 for _ in replay.iter_lines(logical))
    read_elapsed = _now() - t0
    print(
        f"  快照写入      {len(manifest.entries):>9,} 文件 {write_elapsed:7.2f}s  "
        f"回放 {read_elapsed:7.2f}s（{total:,} 行）"
    )


def bench_checkers(root: Path) -> None:
    """文件/配置类 checker 在合成靶场上的耗时（扫描规模 ≈ 目录深度 × 文件数）。"""
    etc = root / "etc"
    (etc / "ssh").mkdir(parents=True, exist_ok=True)
    (etc / "cron.d").mkdir(parents=True, exist_ok=True)
    (etc / "passwd").write_text("root:x:0:0:root:/root:/bin/bash\n", encoding="utf-8")
    (etc / "shadow").write_text("root:$6$x:1::::::\n", encoding="utf-8")
    (etc / "ssh" / "sshd_config").write_text("PermitRootLogin no\n", encoding="utf-8")
    (etc / "cron.d" / "backup").write_text("0 2 * * * root /usr/local/bin/backup\n", encoding="utf-8")

    reader = FileReader(root=root)
    ctx = Context(reader=reader, dry_run=True)

    cases = [
        ("suid_scan", lambda: fs_meta.SuidScan(fs_meta.SuidScanParams(roots=["etc"])).run(ctx)),
        (
            "perm_scan",
            lambda: fs_meta.PermScan(fs_meta.PermScanParams(paths=["etc/passwd", "etc/shadow"])).run(ctx),
        ),
    ]
    for name, run in cases:
        t0 = _now()
        findings = run()
        print(f"  {name:<13} {_now() - t0:7.2f}s  {len(findings)} 条结论")


def main() -> int:
    parser = argparse.ArgumentParser(description="B 侧模块性能基准")
    parser.add_argument("--lines", type=int, default=200_000, help="合成日志行数（默认 20 万）")
    parser.add_argument("--skip-snapshot", action="store_true", help="跳过快照基准（磁盘慢时可省时间）")
    args = parser.parse_args()

    work = Path(tempfile.mkdtemp(prefix="inspect-bench-"))
    try:
        log = work / "auth.log"
        print(f"环境：Python {sys.version.split()[0]} / {os.name} / 临时目录 {work}")
        print(f"生成合成日志：{args.lines:,} 行 …")
        make_auth_log(log, args.lines)
        size_mb = log.stat().st_size / 1024 / 1024
        print(f"  文件大小 {size_mb:.1f} MB\n")

        reader = FileReader()
        print("【1】读取与解析")
        bench_read(reader, str(log), size_mb)
        events = bench_preprocess(str(log), size_mb)
        bench_peak_memory(str(log), args.lines)
        print(f"     （事件数 {events:,}，与行数一致说明每行都解析成功）\n")

        print("【2】哈希校验")
        bench_hash([str(log)], size_mb)
        print()

        if not args.skip_snapshot:
            print("【3】快照写入与回放")
            bench_snapshot(work, ["auth.log"])
            print()

        print("【4】文件/配置类 checker")
        bench_checkers(work)
        print("\n注：数字与机器强相关，引用时需连同环境一起记录。")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
