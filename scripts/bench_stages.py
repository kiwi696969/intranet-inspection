#!/usr/bin/env python3
"""把"10 万行巡检 5.7 秒"拆成四段，回答**该优化哪一段**（M7 分工：B 侧定位，A 侧优化）。

## 为什么需要它

C 的 `tools/bench_large_log.py` 量的是**端到端**（总耗时 + 逐轮内存），结论是
"95% 在引擎（reader + preprocess）"。这对决定"要不要优化"够了，但对决定
"优化哪一行"不够 —— reader + preprocess 里有四种成本完全不同的事：

| 段 | 干什么 | 典型成本来源 |
|---|---|---|
| 读 | 打开文件、按块读、切行 | IO / 解码 / 行边界处理 |
| 解码 | `decode_bytes` 走编码链 | 中文日志、非 UTF-8 采样 |
| 解析 | 时间戳 + 字段抽取（正则） | 正则条数、回溯 |
| 聚合 | 按 ip / 用户分组计数 | dict / Counter、事件对象数量 |

真相在分段里：如果"解析"占 70%，那优化 IO 一点用没有。

## 跑法

```bash
PYTHONPATH=src python scripts/bench_stages.py                  # 10 万行
PYTHONPATH=src python scripts/bench_stages.py --lines 300000
```

输出一张 Markdown 表 + 一句结论（"瓶颈在第 N 段，占比 X%"），可直接贴给 A。

**这些数字与机器相关**：引用时必须连环境一起写（CPU / 是否 SSD / Python 版本），
否则"5.7 秒"和"3 秒"没法比较。
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from intranet_inspection.preprocess import Preprocessor  # noqa: E402
from intranet_inspection.reader import FileReader, LogSource  # noqa: E402
from intranet_inspection.reader.encoding import decode_bytes  # noqa: E402

#: 与 tests/fixtures/logs/auth_ubuntu24.log 同格式（Ubuntu 24 syslog）
LINE = (
    "2026-11-08T13:{mm:02d}:{ss:02d}.{us:06d}+08:00 lab-ubuntu sshd[{pid}]: "
    "Failed password for invalid user {user} from 192.168.96.{octet} port {port} ssh2\n"
)

#: 规则里真实在用的那类模式（见 rules/builtin.yaml 的 ssh_brute_force）
FAIL_PATTERN = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
TS_PATTERN = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+)\s+(?P<host>\S+)")


def write_log(path: Path, lines: int) -> int:
    total = 0
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for i in range(lines):
            text = LINE.format(
                mm=i // 3600 % 60,
                ss=i // 60 % 60,
                us=i % 1_000_000,
                pid=1000 + i % 500,
                user=("admin", "root", "test")[i % 3],
                octet=i % 250,
                port=30000 + i % 30000,
            )
            fh.write(text)
            total += len(text)
    return total


def timed(func) -> tuple[float, object]:
    start = time.perf_counter()
    result = func()
    return time.perf_counter() - start, result


def run(lines: int) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "auth.log"
        size = write_log(path, lines)
        source = LogSource(name="auth", candidates=(str(path),), fmt="syslog")

        # ---- ① 只读：按块读 + 切行，不解码
        t_read, read_count = timed(lambda: sum(1 for _ in FileReader().iter_lines(str(path))))

        # ---- ② 解码：整份字节过编码链（这是 reader 内部真正干的活之一）
        raw = path.read_bytes()
        t_decode, _ = timed(lambda: decode_bytes(raw, ("utf-8", "gbk")))

        # ---- ③ 解析：完整预处理（读 + 解码 + 时间戳 + 字段抽取）
        t_parse, events = timed(
            lambda: list(Preprocessor().iter_events(FileReader(), source))
        )

        # ---- ④ 聚合：按 (user, ip) 分组计数，等价于"窗口内失败 N 次"
        # 字段在 `Event.fields` 里（契约 §三）：`user` / `src_ip`，不是对象属性。
        def aggregate():
            counter: Counter[tuple[str, str]] = Counter()
            for event in events:
                counter[(event.fields.get("user") or "", event.fields.get("src_ip") or "")] += 1
            return counter

        t_aggregate, _ = timed(aggregate)

        # ---- ⑤ 规则匹配：把模式套在已解析出的事件行上（纯正则成本）
        def match():
            hits = 0
            for event in events:
                if FAIL_PATTERN.search(getattr(event, "raw", "") or ""):
                    hits += 1
            return hits

        t_match, _ = timed(match)

    total = t_read + t_decode + t_parse + t_aggregate + t_match
    rows = [
        ("① 只读（分块 + 切行）", t_read),
        ("② 解码（编码链）", t_decode),
        ("③ 解析（读+解码+字段抽取）", t_parse),
        ("④ 聚合（按 user+ip 计数）", t_aggregate),
        ("⑤ 规则正则匹配", t_match),
    ]

    print(f"\n### 分段耗时（{lines:,} 行 / {size / 1024 / 1024:.1f} MB）\n")
    print("| 段 | 耗时 | 占比 | 吞吐 |")
    print("|---|---|---|---|")
    for name, cost in rows:
        share = cost / total * 100 if total else 0
        rate = lines / cost if cost else float("inf")
        print(f"| {name} | {cost * 1000:.0f} ms | {share:.1f}% | {rate / 1000:.1f} 万行/s |")

    slowest = max(rows, key=lambda item: item[1])
    print(
        f"\n**结论**：最慢的是「{slowest[0]}」，占 {slowest[1] / total * 100:.0f}%。"
        f"解析段扣掉纯读与解码后仍有 {max(t_parse - t_read, 0) * 1000:.0f} ms，"
        "这部分才是优化目标（改 IO 或改编码链都动不到它）。"
    )
    print(
        f"参考：纯读 {t_read * 1000:.0f} ms、解码 {t_decode * 1000:.0f} ms，"
        "说明瓶颈不在磁盘 IO。"
    )
    assert read_count == lines, "读到的行数与生成的不一致，先查生成器而不是性能"
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="分段基准：定位巡检的瓶颈在哪一段")
    parser.add_argument("--lines", type=int, default=100_000, help="生成多少行（默认 10 万）")
    args = parser.parse_args(argv)
    return run(args.lines)


if __name__ == "__main__":
    raise SystemExit(main())
