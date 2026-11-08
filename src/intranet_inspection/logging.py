"""统一日志。

**全体模块禁止裸用 `print()`**，一律 `get_logger(__name__)`。

为什么这条要写进契约：巡检器是无人值守运行的，日志要能重定向到文件、
要能按级别过滤、要能在 `--verbose` 下打开调试，且不能污染 CLI 的表格渲染输出。
`print()` 一条都做不到，散落在各模块里还会让排查变成翻屏。

用法：

    from ..logging import get_logger
    log = get_logger(__name__)
    log.info("已读取 %d 行", n)
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

ROOT_NAME = "intranet_inspection"

_FORMAT = "%(asctime)s %(levelname)-7s %(name)-34s %(message)s"
_DATEFMT = "%Y-%m-%dT%H:%M:%S%z"

_configured = False


def setup(
    level: int = logging.INFO,
    logfile: str | Path | None = None,
    *,
    quiet: bool = False,
) -> None:
    """初始化日志。幂等——重复调用只生效第一次。"""
    global _configured
    root = logging.getLogger(ROOT_NAME)
    if _configured:
        root.setLevel(level)
        return

    root.setLevel(level)
    root.propagate = False
    fmt = logging.Formatter(_FORMAT, datefmt=_DATEFMT)

    if not quiet:
        sh = logging.StreamHandler(sys.stderr)
        sh.setFormatter(fmt)
        root.addHandler(sh)
    else:
        # quiet 模式必须挂一个 NullHandler，**不能只是"不加 handler"**。
        # 原因：`propagate = False` + 零 handler 时，logging 会回落到
        # `logging.lastResort`（一个 WARNING 级别的 stderr handler），
        # 于是 `--quiet` 照样往 stderr 吐 WARNING。
        # （A 于 11-08 在 pytest 9 下实测到 LEAKED-TO-STDERR，这个文件是 v1 他写的。）
        root.addHandler(logging.NullHandler())

    if logfile:
        path = Path(logfile)
        path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(path, encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)

    _configured = True


def get_logger(name: str) -> logging.Logger:
    """取模块 logger，传 `__name__` 即可。"""
    if not name.startswith(ROOT_NAME):
        name = f"{ROOT_NAME}.{name}"
    return logging.getLogger(name)


def reset() -> None:
    """清空 handler，仅供测试使用。"""
    global _configured
    root = logging.getLogger(ROOT_NAME)
    for h in list(root.handlers):
        root.removeHandler(h)
        h.close()
    _configured = False
