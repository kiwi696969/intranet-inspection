#!/usr/bin/env python
"""生成性能测试用的大日志样本（10 万行），不提交进 git。

用法：
    python scripts/make_huge_log.py [输出路径] [行数]

默认输出 ``tests/fixtures/logs/_generated/huge_10w.log``（该目录已被 .gitignore 忽略）。
样本内容模仿 sshd 认证日志：少量暴力破解 + 大量正常认证，便于同时验证
"读取吞吐"与"规则判定"两件事。
"""

from __future__ import annotations

import sys
from pathlib import Path

FAILED = (
    "2026-11-08T05:{minute:02d}:{second:02d}.{micro:06d}Z lab-ubuntu sshd[2048]: "
    "Failed password for invalid user admin from 192.168.96.{host} port {port} ssh2\n"
)
ACCEPTED = (
    "2026-11-08T05:{minute:02d}:{second:02d}.{micro:06d}Z lab-ubuntu sshd[2048]: "
    "Accepted password for qfbsz from 192.168.96.{host} port {port} ssh2\n"
)


def build(path: Path, total: int = 100_000, burst_every: int = 500) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for i in range(total):
            minute = i // 60 % 60
            second = i % 60
            micro = (i * 7919) % 1_000_000
            host = i % 250 + 1
            port = 40000 + (i * 31) % 20000
            in_burst = burst_every and i % burst_every < 12
            template = FAILED if in_burst else ACCEPTED
            fh.write(
                template.format(minute=minute, second=second, micro=micro, host=host, port=port)
            )
    return path


def main(argv: list[str]) -> int:
    out = Path(argv[1]) if len(argv) > 1 else Path("tests/fixtures/logs/_generated/huge_10w.log")
    total = int(argv[2]) if len(argv) > 2 else 100_000
    path = build(out, total)
    size_mb = path.stat().st_size / 1024 / 1024
    print(f"生成完成：{path}（{total} 行，{size_mb:.1f} MB）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
