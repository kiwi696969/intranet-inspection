"""统一日志测试。

日志模块看似无关紧要，但它是"无人值守运行"能不能排查问题的唯一凭据：
巡检器半夜跑挂了，你手上只有它写下的日志。
"""

from __future__ import annotations

import logging

import pytest

from intranet_inspection import logging as ilog


@pytest.fixture(autouse=True)
def _clean():
    _strip()
    yield
    _strip()


def _strip() -> None:
    """彻底清空目标 logger 的 handler。

    pytest 的 logging 插件会往 logger 上挂自己的 LogCaptureHandler，
    不清掉会让"handler 数量"类断言随插件版本漂移。
    """
    ilog.reset()
    logging.getLogger(ilog.ROOT_NAME).handlers.clear()


def test_logger_named_under_root():
    assert ilog.get_logger("models").name == "intranet_inspection.models"


def test_logger_keeps_already_prefixed_name():
    lg = ilog.get_logger("intranet_inspection.engine.pool")
    assert lg.name == "intranet_inspection.engine.pool"


def test_setup_is_idempotent():
    ilog.setup(quiet=True)
    ilog.setup(quiet=True)
    # 注意：quiet 下**必须有**一个 NullHandler。早期断言"handlers == 0"把 bug 写成了预期：
    # 零 handler + propagate=False 会让 logging 回落到 lastResort，WARNING 照样漏到 stderr。
    handlers = logging.getLogger(ilog.ROOT_NAME).handlers
    nulls = [h for h in handlers if isinstance(h, logging.NullHandler)]
    assert len(nulls) == 1, f"quiet 模式应恰好挂 1 个 NullHandler，实际 {handlers}"


def test_setup_emits_to_stderr(capsys):
    """默认配置下日志走 stderr —— 不能污染 stdout，否则 CLI 管道解析会坏。"""
    ilog.setup()
    ilog.get_logger("probe").warning("to-stderr")
    assert "to-stderr" in capsys.readouterr().err


def test_setup_quiet_suppresses_stderr(capsys):
    ilog.setup(quiet=True)
    ilog.get_logger("probe").warning("should-not-appear")
    assert "should-not-appear" not in capsys.readouterr().err


def test_setup_writes_to_file(tmp_path):
    logfile = tmp_path / "nested" / "run.log"
    ilog.setup(logfile=logfile, quiet=True)
    ilog.get_logger("probe").warning("boom")
    text = logfile.read_text(encoding="utf-8")
    assert "boom" in text
    assert "WARNING" in text


def test_file_handler_creates_parent_dirs(tmp_path):
    logfile = tmp_path / "a" / "b" / "c" / "run.log"
    ilog.setup(logfile=logfile, quiet=True)
    assert logfile.parent.is_dir()


def test_level_filters_messages(tmp_path):
    logfile = tmp_path / "level.log"
    ilog.setup(level=logging.WARNING, logfile=logfile, quiet=True)
    lg = ilog.get_logger("probe")
    lg.info("invisible")
    lg.error("visible")
    text = logfile.read_text(encoding="utf-8")
    assert "invisible" not in text
    assert "visible" in text


def test_reset_removes_handlers():
    ilog.setup()
    assert logging.getLogger(ilog.ROOT_NAME).handlers
    ilog.reset()
    assert logging.getLogger(ilog.ROOT_NAME).handlers == []


def test_no_propagation_to_root():
    """日志不能冒泡到 root，否则会被宿主程序的 handler 重复打印。"""
    ilog.setup()
    assert logging.getLogger(ilog.ROOT_NAME).propagate is False
