"""CLI 契约测试 —— 对应 M1 验收项"inspect --help 可运行"。

CLI 是组员唯一会直接接触的入口，它挂了所有人都会停摆，
所以每条命令都要有用例兜着，哪怕现在只输出占位信息。
"""

from __future__ import annotations

from typer.testing import CliRunner

from intranet_inspection.cli import app

runner = CliRunner()


def test_help_exits_zero():
    r = runner.invoke(app, ["--help"])
    assert r.exit_code == 0


def test_help_lists_all_commands():
    r = runner.invoke(app, ["--help"])
    for cmd in ["version", "checkers", "run", "report"]:
        assert cmd in r.stdout


def test_no_args_shows_help():
    """no_args_is_help=True：直接跑不带参数应显示帮助而非报错。"""
    r = runner.invoke(app, [])
    assert "Usage" in r.stdout or "命令" in r.stdout or r.exit_code in (0, 2)


def test_version():
    r = runner.invoke(app, ["version"])
    assert r.exit_code == 0
    assert "0.1.0" in r.stdout


def test_checkers_empty_is_ok():
    """第 1 周没有真实 checker，空列表也必须正常退出。"""
    r = runner.invoke(app, ["checkers"])
    assert r.exit_code == 0


def test_run_default_is_dry_run():
    """影子模式必须是默认值 —— 首次运行不得往外发告警（NFR-3.4）。"""
    r = runner.invoke(app, ["run"])
    assert r.exit_code == 0
    assert "dry_run=True" in r.stdout


def test_run_no_dry_run():
    r = runner.invoke(app, ["run", "--no-dry-run"])
    assert r.exit_code == 0
    assert "dry_run=False" in r.stdout


def test_run_accepts_config_path():
    r = runner.invoke(app, ["run", "-c", "/tmp/lab.yaml"])
    assert r.exit_code == 0
    assert "/tmp/lab.yaml" in r.stdout


def test_report_format_option():
    r = runner.invoke(app, ["report", "-f", "json"])
    assert r.exit_code == 0
    assert "json" in r.stdout


def test_unknown_command_fails():
    r = runner.invoke(app, ["nope"])
    assert r.exit_code != 0
