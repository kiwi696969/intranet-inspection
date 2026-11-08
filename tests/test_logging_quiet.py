"""`setup(quiet=True)` 不能往 stderr 漏警告（A 于 11-08 实测发现的 bug）。

根因：`propagate=False` 且零 handler 时，logging 会回落到 `logging.lastResort`
（一个 WARNING 级别的 stderr handler），于是 `--quiet` 照样吐 WARNING。
修法是在 quiet 分支挂一个 `NullHandler` 把 `found` 计数撑到 1。

`logging.py` 是 A 的模块，这份测试由 B 补（他本人确认这是他的 bug）。
"""

from __future__ import annotations

import logging

import pytest

from intranet_inspection.logging import ROOT_NAME, get_logger, reset, setup


@pytest.fixture(autouse=True)
def _clean_logging():
    reset()
    yield
    reset()


def test_quiet_mode_does_not_leak_warning_to_stderr(capsys):
    setup(quiet=True)
    get_logger("demo").warning("LEAKED-TO-STDERR")
    captured = capsys.readouterr()
    assert "LEAKED-TO-STDERR" not in captured.err
    assert "LEAKED-TO-STDERR" not in captured.out


def test_quiet_mode_still_writes_to_logfile(tmp_path, capsys):
    """静默是"不往终端刷"，不是"什么都不记" —— 落文件必须照常。"""
    logfile = tmp_path / "inspect.log"
    setup(quiet=True, logfile=logfile)
    get_logger("demo").warning("ONLY-IN-FILE")
    capsys.readouterr()
    assert "ONLY-IN-FILE" in logfile.read_text(encoding="utf-8")


def test_normal_mode_writes_to_stderr(capsys):
    """对照组：非 quiet 时必须能在 stderr 看到警告，否则排查就没抓手了。"""
    setup(quiet=False)
    get_logger("demo").warning("VISIBLE-ON-STDERR")
    assert "VISIBLE-ON-STDERR" in capsys.readouterr().err


def test_quiet_mode_has_a_handler_so_lastresort_is_not_used():
    setup(quiet=True)
    root = logging.getLogger(ROOT_NAME)
    ours = [h for h in root.handlers if not type(h).__name__.startswith("LogCapture")]
    assert ours, "quiet 模式零 handler 会触发 lastResort 回落"
    assert all(isinstance(h, logging.NullHandler) for h in ours)
    # 确定没有 stderr handler，否则 quiet 就是假的
    assert not any(isinstance(h, logging.StreamHandler) for h in ours)


def test_setup_is_idempotent():
    setup(quiet=True)
    setup(quiet=False)  # 第二次调用只调级别，不重复加 handler
    root = logging.getLogger(ROOT_NAME)
    nulls = [h for h in root.handlers if isinstance(h, logging.NullHandler)]
    assert len(nulls) == 1
