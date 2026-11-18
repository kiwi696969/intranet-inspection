"""``inspect run --report / --notify`` —— 把"跑一遍"和"出报告"收成一条命令。

**为什么要有这组用例**：在这之前现场是两条命令 —— ``inspect run`` 出文本、不出报告，
``inspect report`` 再跑一遍引擎才出报告。读者看到的现象是"想拿报告得跑两次"，
而第二次跑出来的 ``run_id``、时间戳、告警条数都与第一次不同（冷静期会把老的压住），
于是终端和报告对不上，谁也说不清哪份是真的。

A 2026-11-15 拍板：``run`` 加 ``--report/--notify`` 收敛成一条，**不许在 ``cli.py``
里另写一版报告链路** —— 两份实现会在同一个 typer app 上打架，而这类打架只在
"装完之后"或"某一轮配了通道"时才显形。

⚠️ 这里有个容易走反的地方：不能改成调 ``cli_report.run_report()``。那个函数会
**再构造一次 ``InspectionEngine``**，于是引擎跑两遍、``run_id`` 两个 —— 收敛的意思
消失了，只是把两条命令合成了一次按键。所以入口是 ``report_from_result()``，
它只是 ``_render`` 的薄壳，报告链路的正文仍然只有一份。

这组用例守五件事：

1. ``--report`` 下**引擎只跑一次**，且报告确实落盘（md/html/json 三份）；
2. 报告里的 ``run_id`` 与终端那一轮是同一个（同源才谈得上"对得上"）；
3. 不带 ``--report`` 时**完全不碰**报告层（老路径零影响）；
4. ``--report`` 默认影子模式、``--notify`` 才投递，与 ``--dry-run`` 的冲突要挡住；
5. ``cli.py`` 里不许出现第二份实现（结构性断言，防"以后有人图省事顺手写一遍"）。
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from intranet_inspection import cli as cli_module
from intranet_inspection import cli_report
from intranet_inspection.engine import EngineError

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "logs"
runner = CliRunner()


@pytest.fixture()
def config_path(tmp_path: Path) -> Path:
    """最小可跑配置：一个真实日志源 + 一个必然缺失的源。

    缺失那个是刻意的：报告必须能同时呈现"读到了"与"没读到"，
    否则 ``--report`` 路径上最容易坏的那一段（覆盖情况）等于没测。
    """
    data = {
        "tool": {"version": "0.1.0", "dry_run": True},
        "engine": {"max_workers": 2, "task_timeout": 20, "incremental": False, "resume": False},
        "cache": {"db_path": (tmp_path / "inspect.db").as_posix()},
        "targets": {
            "host": "run-host",
            "log_sources": [
                {
                    "name": "auth",
                    "format": "syslog",
                    "candidates": [(FIXTURES / "auth_ubuntu24.log").as_posix()],
                },
                {
                    "name": "syslog",
                    "format": "syslog",
                    "candidates": [(tmp_path / "__no_such.log").as_posix()],
                },
            ],
        },
        "rules": {"files": [(ROOT / "rules" / "builtin.yaml").as_posix()]},
        "alert": {
            "dedup_window_minutes": 60,
            "channels": [{"type": "file", "path": (tmp_path / "alerts").as_posix()}],
        },
        "report": {"output_dir": (tmp_path / "reports").as_posix()},
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


@pytest.fixture()
def engine_calls(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """数一数引擎跑了几次。**这是整组用例的核心判据。**

    两条命令各跑一次引擎时，"终端 3 条、报告 0 条"是必然结果（第二轮起冷静期把
    老的压住）。所以"只跑一次"不是性能偏好，是"两份纸能不能对得上"的前提。
    """
    from intranet_inspection.engine import InspectionEngine

    calls: list[int] = []
    original = InspectionEngine.run

    def counting(self, *args, **kwargs):
        calls.append(1)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(InspectionEngine, "run", counting)
    return calls


def test_report_flag_runs_engine_exactly_once(config_path: Path, engine_calls: list[int]) -> None:
    result = runner.invoke(
        cli_module.app, ["run", "-c", str(config_path), "--report", "--no-fail-on-high"]
    )
    assert result.exit_code == 0, result.output
    assert len(engine_calls) == 1, f"引擎被跑了 {len(engine_calls)} 次"


def test_report_flag_writes_all_three_formats(config_path: Path) -> None:
    """md / html / json 三份都要在（FR-10.2 要三种，少一份就得再跑一遍补）。"""
    result = runner.invoke(
        cli_module.app, ["run", "-c", str(config_path), "--report", "--no-fail-on-high"]
    )
    assert result.exit_code == 0, result.output
    produced = {
        path.suffix for path in (config_path.parent / "reports").glob("report-*")
    }
    assert produced == {".md", ".html", ".json"}, f"实际产出：{sorted(produced)}"
    assert "报告已生成" in result.output


def test_report_and_terminal_share_the_same_round(
    config_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """报告里的 ``run_id`` 必须是终端这一轮的那一个。

    判据不写成"条数相等"：C 侧去重会让报告比引擎少几条，那是对的行为。
    真正要守的是**同源**——两处印出来的 id 一致，读者才能把两份纸对起来。
    """
    real = cli_report.report_from_result
    seen: dict[str, object] = {}

    def wrapper(loaded, result, **kwargs):
        outcome = real(loaded, result, **kwargs)
        seen["result"] = result
        seen["outcome"] = outcome
        return outcome

    monkeypatch.setattr(cli_report, "report_from_result", wrapper)

    result = runner.invoke(
        cli_module.app, ["run", "-c", str(config_path), "--report", "--no-fail-on-high"]
    )
    assert result.exit_code == 0, result.output

    outcome = seen["outcome"]
    assert outcome.result is seen["result"], "报告不是用本轮那个 RunResult 出的"
    assert outcome.run_id, "报告没带上 run_id"
    md = Path(outcome.paths["markdown"])
    assert md.is_file()
    assert outcome.run_id in md.read_text(encoding="utf-8")


def test_notify_switches_report_to_formal_mode(config_path: Path) -> None:
    """``--notify`` 要真的进正式模式：报告头就不能再写"影子模式"。"""
    result = runner.invoke(
        cli_module.app, ["run", "-c", str(config_path), "--notify", "--no-fail-on-high"]
    )
    assert result.exit_code == 0, result.output
    md = next((config_path.parent / "reports").glob("report-*.md"))
    text = md.read_text(encoding="utf-8")
    assert "影子模式" not in text, "`--notify` 下报告仍写着影子模式"
    assert "正式模式" in text


def test_plain_run_never_touches_report_layer(
    config_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """不带 ``--report`` 的老路径必须**完全不碰**报告层。

    这条守的是回归：加了开关之后，最容易出的错是"顺手把报告也生成了" ——
    于是只想看结论的人每跑一次就在盘上多三个文件。
    """

    def boom(*args, **kwargs):  # pragma: no cover - 被调用即失败
        raise AssertionError("没有 --report 却走了报告层")

    monkeypatch.setattr(cli_report, "report_from_result", boom)
    result = runner.invoke(
        cli_module.app, ["run", "-c", str(config_path), "--no-fail-on-high"]
    )
    assert result.exit_code == 0, result.output
    assert not (config_path.parent / "reports").exists(), "没要报告却建了报告目录"


def test_notify_conflicts_with_explicit_dry_run(
    config_path: Path, engine_calls: list[int]
) -> None:
    """``--notify`` + ``--dry-run`` 是两个相反的意图，必须在参数解析阶段挡住。

    静默取其中一个是最坏的做法：现场配了 ``--notify`` 却没收到邮件，
    会去查 SMTP，而真实原因是"另一个参数把它关掉了"。
    """
    result = runner.invoke(
        cli_module.app, ["run", "-c", str(config_path), "--notify", "--dry-run"]
    )
    assert result.exit_code == 2, result.output
    assert "冲突" in result.output
    assert engine_calls == [], "冲突时不该真的跑一轮"


def test_cli_does_not_carry_a_second_report_implementation() -> None:
    """结构性断言：``cli.py`` 里不许出现报告链路的第二份实现。

    这条故意写成否定式（不许有什么），因为要防的是"以后有人图省事顺手写一遍"——
    那种改动不会让任何行为用例变红，只会在装完之后或某一轮配了通道时才出问题。

    注意 ``run_report(`` 也在禁用列表里：它看着像"复用"，实际会**再跑一次引擎**。
    收敛要的是"同一轮的第二个视图"，不是"再跑一轮再看"。
    """
    source = (ROOT / "src" / "intranet_inspection" / "cli.py").read_text(encoding="utf-8")
    for banned in (
        "write_reports(",
        "bundle_from_result(",
        "build_matrix(",
        "AlertPipeline(",
        "run_report(",
        "report_from_snapshot(",
    ):
        assert banned not in source, f"cli.py 里出现了报告链路的第二份实现：{banned}"
    assert "report_from_result(" in source, "cli.py 必须通过 cli_report.report_from_result() 出报告"


def test_report_path_turns_config_error_into_exit_1(tmp_path: Path) -> None:
    """配置写错时，``run --report`` 要给可读原因 + 退出码 1，而不是抛堆栈。

    与 ``inspect report`` 同口径：现场排障时先看结论，堆栈只对写代码的人有用。
    """
    bad = tmp_path / "bad.yaml"
    bad.write_text("targets: [不是 mapping]\n", encoding="utf-8")
    result = runner.invoke(cli_module.app, ["run", "-c", str(bad), "--report"])
    assert result.exit_code == 1, result.output


def test_report_failure_exits_2_instead_of_pretending_success(
    config_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """要了报告却没出，退出码不能还是 0。

    结论已经打在终端上了，所以不是"整轮失败"；但守护脚本靠退出码判断这一轮是否
    正常，"报告没出来"必须让它看得见 —— 否则第二天才发现盘上没有报告。
    """

    def boom(*args, **kwargs):
        raise EngineError("报告目录不可写")

    monkeypatch.setattr(cli_report, "report_from_result", boom)
    result = runner.invoke(
        cli_module.app, ["run", "-c", str(config_path), "--report", "--no-fail-on-high"]
    )
    assert result.exit_code == 2, result.output
    assert "报告目录不可写" in result.output
