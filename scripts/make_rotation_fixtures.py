#!/usr/bin/env python
"""生成轮转 / 截断场景的样本目录（``auth.log.size_shrink`` 与 ``auth.log.rotated``）。

这两类样本**不适合做成静态文件**：它们的语义是"读取过程中文件状态变了"，
必须由测试在临时目录里现场造。所以这里提供的是一个可复用的构造函数，
``tests/test_reader_rotation.py`` 直接 import 它，命令行也能单独跑起来看效果。

用法：
    python scripts/make_rotation_fixtures.py [输出目录]
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

BASE_LINES = [
    "Nov  8 13:21:02 lab-centos7 sshd[2048]: Failed password for invalid user admin from 192.168.96.1 port 51234 ssh2",
    "Nov  8 13:21:09 lab-centos7 sshd[2048]: Failed password for invalid user test from 192.168.96.1 port 51240 ssh2",
    "Nov  8 13:21:15 lab-centos7 sshd[2048]: Failed password for invalid user oracle from 192.168.96.1 port 51246 ssh2",
    "Nov  8 13:21:22 lab-centos7 sshd[2048]: Accepted password for root from 192.168.96.129 port 51252 ssh2",
]
ROTATED_LINES = [
    "Nov  8 13:22:40 lab-centos7 sshd[2049]: Failed password for root from 192.168.96.1 port 51300 ssh2",
    "Nov  8 13:22:47 lab-centos7 sshd[2049]: Accepted password for root from 192.168.96.129 port 51306 ssh2",
]


def write_rotation_dir(directory: Path, rotate_now: bool = False) -> Path:
    """造一个"已经轮转过"的目录：``auth.log``（新）+ ``auth.log.1``（旧）+ ``auth.log.2.gz``。

    ``rotate_now=True`` 时执行一次真实的 ``rename``，用于验证 inode 变化检测。
    """
    directory.mkdir(parents=True, exist_ok=True)
    active = directory / "auth.log"
    archived = directory / "auth.log.1"
    older = directory / "auth.log.2.gz"

    active.write_text("\n".join(ROTATED_LINES) + "\n", encoding="utf-8")
    archived.write_text("\n".join(BASE_LINES) + "\n", encoding="utf-8")

    import gzip

    with gzip.open(older, "wb") as fh:
        fh.write(("\n".join(BASE_LINES[:2]) + "\n").encode("utf-8"))

    if rotate_now:
        # 真实轮转：旧内容改名成 .1，新文件顶上 —— inode 必然变化
        os.replace(active, directory / "auth.log.1.tmp")
        active.write_text("\n".join(ROTATED_LINES) + "\n", encoding="utf-8")
        os.replace(directory / "auth.log.1.tmp", archived)
    return directory


def truncate_in_place(path: Path, keep_lines: int = 1) -> Path:
    """模拟 ``copytruncate``：inode 不变，内容变短。"""
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[:keep_lines]) + "\n", encoding="utf-8")
    return path


def main(argv: list[str]) -> int:
    out = Path(argv[1]) if len(argv) > 1 else Path("tests/fixtures/logs/_generated/rotation")
    write_rotation_dir(out)
    print(f"已生成轮转样本目录：{out}")
    for item in sorted(out.iterdir()):
        print(f"  {item.name} ({item.stat().st_size} bytes)")
    print("提示：截断场景请在测试里用 truncate_in_place() 现造，不要固化静态文件。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
