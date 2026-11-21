"""CLI 契约测试 —— 对应 M1 验收项"inspect --help 可运行"。

CLI 是组员唯一会直接接触的入口，它挂了所有人都会停摆，
所以每条命令都要有用例兜着，哪怕现在只输出占位信息。
"""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from intranet_inspection.cli import app

runner = CliRunner()


def test_help_exits_zero():
    r = runner.invoke(app, ["--help"])
    assert r.exit_code == 0


def test_help_lists_all_commands():
    r = runner.invoke(app, ["--help"])
    for cmd in ["version", "checkers", "run", "daemon", "report", "config", "state", "baseline"]:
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


def test_run_default_is_dry_run(config_factory):
    """影子模式必须是默认值 —— 首次运行不得往外发告警（NFR-3.4）。

    **必须给一份最小配置，不能不带 -c**：不带 -c 会去巡检本机真实日志，
    ``exit_code == 0`` 就变成了"这台机器有没有高危"的断言 —— B 那边有 30 条
    真实高危，同样的用例在他的机器上就是红的，而代码一点没错。
    """
    path = config_factory(MINIMAL)
    r = runner.invoke(app, ["run", "-c", str(path)])
    assert r.exit_code == 0
    assert "dry_run=True" in r.stdout


def test_run_no_dry_run(config_factory):
    path = config_factory(MINIMAL)
    r = runner.invoke(app, ["run", "-c", str(path), "--no-dry-run"])
    assert r.exit_code == 0
    assert "dry_run=False" in r.stdout


def test_example_config_is_parseable():
    """随包发布的示例配置不许烂掉：现场第一步就是 ``config validate -c`` 它。"""
    path = Path(__file__).resolve().parents[1] / "config" / "example.yaml"
    r = runner.invoke(app, ["config", "validate", "-c", str(path)])
    assert r.exit_code == 0
    assert "配置校验通过" in r.stdout


def test_run_accepts_config_path(config_factory):
    path = config_factory("tool:\n  dry_run: true\n")
    r = runner.invoke(app, ["run", "-c", str(path)])
    assert r.exit_code == 0
    assert "dry_run=True" in r.stdout


def test_run_fails_loudly_on_missing_config():
    """配置读不到时不能"假装跑过了" —— 否则 0 告警会被读成系统很安全。"""
    r = runner.invoke(app, ["run", "-c", "nope.yaml"])
    assert r.exit_code == 1
    assert "配置文件不存在" in r.stdout


def test_run_set_overrides_config(config_factory):
    """FR-4.3：命令行优先级高于配置文件。"""
    path = config_factory("tool:\n  dry_run: true\n")
    r = runner.invoke(app, ["run", "-c", str(path), "-s", "engine.max_workers=3"])
    assert r.exit_code == 0
    assert "engine.max_workers" in r.stdout


def test_config_validate_ok():
    r = runner.invoke(app, ["config", "validate"])
    assert r.exit_code == 0
    assert "配置校验通过" in r.stdout


def test_config_validate_reports_line_number(config_factory):
    path = config_factory("engine:\n  max_workers: 0\n")
    r = runner.invoke(app, ["config", "validate", "-c", str(path)])
    assert r.exit_code == 1
    assert "max_workers" in r.stdout
    assert ":2" in r.stdout


def test_config_show_prints_effective_defaults():
    r = runner.invoke(app, ["config", "show"])
    assert r.exit_code == 0
    assert "max_workers: 8" in r.stdout      # 文件里没写，默认值必须可见


def test_config_help_lists_subcommands():
    r = runner.invoke(app, ["config", "--help"])
    assert r.exit_code == 0
    assert "validate" in r.stdout and "show" in r.stdout


def test_report_command_is_registered():
    """``report`` 是 C 在 M5 接入的真命令，不再是骨架。

    原用例断言的是骨架行为（``-f json`` 打一行字就退出 0）。M5 报告层落地后
    这个选项换成了 ``--out / --keep / --dry-run`` —— 报告固定产出 md + html 两份，
    没有"只出 json"这回事，保留一个假的 ``--format`` 只会让人以为能选。
    真正的端到端断言在 ``tests/test_cli_report.py``（跑引擎 + 落盘 + 矩阵）。

    断言走 **Click 的命令对象**而不是 ``--help`` 的渲染文本：Rich 按终端宽度排版，
    80 列下长选项名会被折行/截断，于是一个"选项有没有注册"的断言就变成了
    "这一行放不放得下"。CI（Ubuntu runner）与本地 Windows 宽度不同，这条因此红过两次；
    用 ``env={"COLUMNS": ...}`` 修不动 —— Console 宽度在 typer 构建命令时就定了。
    """
    import typer

    command = typer.main.get_command(app).commands["report"]
    names = {opt for param in command.params for opt in getattr(param, "opts", [])}

    assert "--out" in names
    assert "--keep" in names
    r = runner.invoke(app, ["report", "--help"])
    assert r.exit_code == 0, "帮助本身要能渲染出来，取不到选项不代表命令挂了"


def test_unknown_command_fails():
    r = runner.invoke(app, ["nope"])
    assert r.exit_code != 0


# ---------------------------------------------------------------- M4：run 真跑
MINIMAL = "cache:\n  db_path: var/inspect.db\n"


def test_run_executes_inspection(config_factory):
    """M4 起 ``run`` 真的执行一轮巡检，而不是念一句"引擎未接入"。"""
    path = config_factory(MINIMAL)
    r = runner.invoke(app, ["run", "-c", str(path)])
    assert r.exit_code == 0
    assert "巡检完成" in r.stdout
    assert "数据源覆盖" in r.stdout


def test_run_quiet_hides_summary(config_factory):
    path = config_factory(MINIMAL)
    r = runner.invoke(app, ["run", "-c", str(path), "-q"])
    assert r.exit_code == 0
    assert "配置文件：" not in r.stdout
    assert "巡检完成" in r.stdout


def test_run_reports_missing_sources(config_factory):
    """配置了日志源却读不到 → info 级 data_source_missing，而不是静默 0 条。"""
    path = config_factory(
        MINIMAL
        + "\ntargets:\n  log_sources:\n"
        + "    - name: auth\n      format: syslog\n      candidates: [/definitely/not/here.log]\n"
    )
    r = runner.invoke(app, ["run", "-c", str(path), "-q"])
    assert "data_source_missing" in r.stdout
    assert "不等于「系统安全」" in r.stdout


def test_run_rejects_unknown_mode(config_factory):
    path = config_factory(MINIMAL)
    r = runner.invoke(app, ["run", "-c", str(path), "--mode", "turbo"])
    assert r.exit_code != 0


def test_run_no_fail_on_high_keeps_zero(config_factory):
    path = config_factory(MINIMAL)
    r = runner.invoke(app, ["run", "-c", str(path), "-q", "--no-fail-on-high"])
    assert r.exit_code == 0


def test_run_mode_full_accepted(config_factory):
    path = config_factory(MINIMAL)
    r = runner.invoke(app, ["run", "-c", str(path), "-q", "--mode", "full"])
    assert r.exit_code == 0
    assert "full 模式" in r.stdout


# ---------------------------------------------------------------- 状态库
def test_state_show_after_run(config_factory):
    path = config_factory(MINIMAL)
    runner.invoke(app, ["run", "-c", str(path), "-q"])
    r = runner.invoke(app, ["state", "show", "-c", str(path)])
    assert r.exit_code == 0
    assert "状态库" in r.stdout
    assert "巡检记录" in r.stdout


def test_state_reset_needs_yes(config_factory):
    """不做交互式确认：cron 里跑会直接挂住。所以必须显式 --yes。"""
    path = config_factory(MINIMAL)
    r = runner.invoke(app, ["state", "reset", "-c", str(path)])
    assert r.exit_code == 1
    assert "--yes" in r.stdout


def test_state_reset_clears_memory(config_factory):
    path = config_factory(
        MINIMAL
        + "\ntargets:\n  log_sources:\n"
        + "    - name: auth\n      format: syslog\n      candidates: [/definitely/not/here.log]\n"
    )
    runner.invoke(app, ["run", "-c", str(path), "-q"])
    r = runner.invoke(app, ["state", "reset", "-c", str(path), "--yes"])
    assert r.exit_code == 0
    assert "已清空" in r.stdout

    after = runner.invoke(app, ["state", "show", "-c", str(path)])
    assert "去重记忆 0 条指纹" in after.stdout


def test_state_help_lists_subcommands():
    r = runner.invoke(app, ["state", "--help"])
    assert r.exit_code == 0
    assert "show" in r.stdout and "reset" in r.stdout



# ---------------------------------------------------------------- FR-1.3 按 ID 启停
def _rules_config(config_factory):
    """带真实规则文件的最小配置（12 条内置规则）。"""
    rules = (Path(__file__).resolve().parents[1] / "rules" / "builtin.yaml").as_posix()
    extra = "\n".join(["", "rules:", f'  files: ["{rules}"]', ""])
    return config_factory(MINIMAL + extra)


def test_run_only_limits_executed_rules(config_factory):
    """``--only`` 必须真的少跑规则，而不是"跑了再过滤结论"。"""
    path = _rules_config(config_factory)
    r = runner.invoke(app, ["run", "-c", str(path), "--only", "ssh_brute_force"])
    assert r.exit_code == 0
    assert "启用 1 条" in r.stdout
    assert "12 条规则" not in r.stdout.split("巡检完成")[0]


def test_run_skip_disables_named_rule(config_factory):
    path = _rules_config(config_factory)
    # 带 --no-fail-on-high：这条测的是「--skip 有没有真的少装配一条规则」，不是退出码策略。
    # 跑真实规则集时退出码取决于本机状态 —— Ubuntu runner 上 suid_unexpected 会命中
    # 二十多条 high（/bin/su、/bin/sudo 等确实带 SUID），run 按设计对高危退 1。
    # 不断言 0 也不会漏掉「skip 失效」：下面那条启用条数的断言本身就是准的。
    r = runner.invoke(
        app, ["run", "-c", str(path), "--skip", "file_integrity", "--no-fail-on-high"]
    )
    assert r.exit_code == 0
    assert "启用 11 条" in r.stdout


def test_run_unknown_rule_id_fails_loudly(config_factory):
    """写错一个 ID 就静默少跑一条，是这套工具最难自证的一类错误 → 必须报错。"""
    path = _rules_config(config_factory)
    r = runner.invoke(app, ["run", "-c", str(path), "--only", "ssh_brute_froce"])
    assert r.exit_code == 2
    assert "规则 ID 不存在" in r.stdout
    assert "ssh_brute_force" in r.stdout  # 顺带把可用 ID 列出来，省一次查文档


def test_run_only_and_skip_are_mutually_exclusive(config_factory):
    path = _rules_config(config_factory)
    r = runner.invoke(app, ["run", "-c", str(path), "--only", "a", "--skip", "b"])
    assert r.exit_code != 0


# ---------------------------------------------------------------- FR-1.7 耗时输出
# 下面两条同样加 --no-fail-on-high：断言的是「耗时行在不在」，与本机有没有高危无关。
def test_run_prints_timing_by_default(config_factory):
    path = _rules_config(config_factory)
    r = runner.invoke(app, ["run", "-c", str(path), "--no-fail-on-high"])
    assert r.exit_code == 0
    assert "耗时（" in r.stdout


def test_run_no_timing_hides_timing(config_factory):
    path = _rules_config(config_factory)
    r = runner.invoke(app, ["run", "-c", str(path), "--no-timing", "--no-fail-on-high"])
    assert r.exit_code == 0
    assert "耗时（" not in r.stdout


# ---------------------------------------------------------------- FR-1.2 守护模式
def test_daemon_runs_requested_rounds(config_factory):
    """``--max-rounds`` 是自检用的：先确认"能跑满两轮"，再上生产常驻。"""
    # 周期给 0.05s：这条测的是"两轮都跑了"，不是定时精度（精度在 test_daemon.py 用假时钟测）
    path = config_factory(MINIMAL + "\ndaemon:\n  interval: 0.05\n")
    r = runner.invoke(app, ["daemon", "-c", str(path), "--max-rounds", "2", "-q"])
    assert r.exit_code == 0
    assert "第 1 轮完成" in r.stdout
    assert "第 2 轮完成" in r.stdout
    assert "守护结束" in r.stdout and "达到轮数上限" in r.stdout


def test_daemon_interval_accepts_human_units(config_factory):
    """30 分钟写成 30m，别让人心算 1800 写错一个数量级。"""
    path = config_factory(MINIMAL)
    r = runner.invoke(app, ["daemon", "-c", str(path), "--interval", "5m", "--max-rounds", "1"])
    assert r.exit_code == 0
    assert "守护周期：300s" in r.stdout


def test_daemon_rejects_zero_or_bad_interval(config_factory):
    path = config_factory(MINIMAL)
    for bad in ("0", "abc", "-5m"):
        r = runner.invoke(app, ["daemon", "-c", str(path), "--interval", bad])
        assert r.exit_code != 0, bad


def test_daemon_rejects_negative_max_rounds(config_factory):
    path = config_factory(MINIMAL)
    r = runner.invoke(app, ["daemon", "-c", str(path), "--max-rounds", "-1"])
    assert r.exit_code != 0


def test_parse_duration_table():
    from intranet_inspection.cli import _parse_duration

    assert _parse_duration("300") == 300
    assert _parse_duration("30s") == 30
    assert _parse_duration("5m") == 300
    assert _parse_duration("2h") == 7200
    assert _parse_duration("1.5m") == 90
    assert _parse_duration(" 5M ") == 300
