"""``inspect report`` 的**外壳**：终端输出、通道失败、映射不自洽时的降级。

``test_cli_report.py`` 只走"一切正常"的那条路（写文件、覆盖数、dry-run），
没碰到的恰好是出错时最要紧的几段：通道发不出去还写不写报告、映射与规则对不上时
报告里有没有留下痕迹、终端那一行「抑制」到底打没打出来。

这组用例专门盯这些分支 —— 它们的共同点是**平时不执行**，所以一旦坏掉不会有人发现，
直到现场那天。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

import intranet_inspection.cli_report as cli_report
from intranet_inspection.cli import app
from intranet_inspection.cli_report import ReportOutcome, print_outcome, run_report
from intranet_inspection.compliance.loader import Clause, ComplianceMap, MappingEntry

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "logs"


def make_config(tmp_path: Path, *, extra_rules: list[str] | None = None) -> Path:
    """最小可跑配置；``extra_rules`` 用来把 ``compliance.yaml`` 塞进 ``rules.files``。"""
    rules_files = [(ROOT / "rules" / "builtin.yaml").as_posix(), *(extra_rules or [])]
    data: dict[str, Any] = {
        "tool": {"version": "0.1.0", "dry_run": True},
        "engine": {"max_workers": 2, "task_timeout": 20, "incremental": False, "resume": False},
        "cache": {"db_path": (tmp_path / "inspect.db").as_posix()},
        "targets": {
            "host": "test-host",
            "log_sources": [
                {
                    "name": "auth",
                    "format": "syslog",
                    "candidates": [(FIXTURES / "auth_ubuntu24.log").as_posix()],
                }
            ],
        },
        "rules": {"files": rules_files},
        "alert": {
            "dedup_window_minutes": 60,
            "channels": [{"type": "file", "path": (tmp_path / "alerts").as_posix()}],
        },
        "report": {"output_dir": (tmp_path / "reports").as_posix()},
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return path


# --------------------------------------------------------------- 终端输出


def test_print_outcome_shows_suppressed_right_below_total(capsys: pytest.CaptureFixture[str]) -> None:
    """「抑制 N 条」必须打出来 —— 否则终端只有「告警 0 条」，值班的人会当成没事。"""
    outcome = ReportOutcome(
        paths={"markdown": Path("r.md")},
        counts={"高": 0, "中": 0, "低": 0, "信息": 0},
        total=0,
        suppressed=13,
        undetermined=2,
        covered=4,
        clauses=10,
        channels=["file"],
        conclusion_complete=False,
    )
    print_outcome(outcome)
    out = capsys.readouterr().out
    assert "13 条（冷静期内，问题仍在）" in out
    assert "否（2 项未判定）" in out
    assert "4/10" in out
    assert "r.md" in out


def test_print_outcome_shows_delivery_errors(capsys: pytest.CaptureFixture[str]) -> None:
    """通道失败要在终端可见，不能只写进报告文件。"""
    outcome = ReportOutcome(total=1, counts={"高": 1}, channels=["smtp(失败)"])
    outcome.delivery_errors = ["smtp: 连接被拒绝"]
    print_outcome(outcome)
    out = capsys.readouterr().out
    assert "投递异常" in out
    assert "smtp: 连接被拒绝" in out


def test_print_outcome_without_channels(capsys: pytest.CaptureFixture[str]) -> None:
    """一个通道都没配时要写明「未配置」，空着会被读成「配了但不发」。"""
    print_outcome(ReportOutcome(total=0, counts={}))
    assert "（未配置）" in capsys.readouterr().out


# --------------------------------------------------------------- 通道失败


class _BoomChannel:
    """模拟"配了但发不出去"的通道（SMTP 拒绝连接 / syslog 目标不可达）。"""

    def __init__(self, name: str = "boom") -> None:
        self.name = name

    def emit(self, bundle: Any) -> None:  # noqa: ARG002
        raise RuntimeError("smtp 连接被拒绝")


def test_channel_failure_still_writes_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """通道炸了也必须出报告 —— 报告是这一轮的记录，不是通知的副产物。"""
    config = make_config(tmp_path)
    monkeypatch.setattr(
        cli_report, "channels_from_config", lambda _alert: [_BoomChannel()]
    )

    outcome = run_report(str(config), dry_run=False)

    assert outcome.channels == ["boom(失败)"]
    assert any("smtp 连接被拒绝" in item for item in outcome.delivery_errors)
    assert outcome.paths["markdown"].is_file()
    text = outcome.paths["markdown"].read_text(encoding="utf-8")
    assert "通知投递失败" in text
    assert "smtp 连接被拒绝" in text


def test_successful_channel_is_listed_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """正常投递时通道名进 ``channels``，``delivery_errors`` 保持空。"""

    class OkChannel:
        name = "file"

        def emit(self, bundle: Any) -> None:  # noqa: ARG002
            return None

    config = make_config(tmp_path)
    monkeypatch.setattr(cli_report, "channels_from_config", lambda _alert: [OkChannel()])

    outcome = run_report(str(config), dry_run=False)
    assert outcome.channels == ["file"]
    assert outcome.delivery_errors == []


# --------------------------------------------------------------- 映射文件定位


def test_compliance_file_is_found_by_name_not_position(tmp_path: Path) -> None:
    """从 ``rules.files`` 里按文件名挑映射，而不是按位置取 ``files[1]``。

    按位置取的话，谁调整了列表顺序就会静默换成另一份文件（或直接崩），
    而"映射没生效"在报告里只表现为覆盖数变低 —— 看不出是配置问题。
    """
    config = make_config(tmp_path, extra_rules=[(ROOT / "rules" / "compliance.yaml").as_posix()])
    outcome = run_report(str(config))
    assert outcome.covered > 0, "映射没被读到，覆盖数会退化成 0"


def test_report_renders_compliance_problems(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """映射与规则不自洽时，报告里必须留痕（不是只往日志里打一行）。

    这里注入一份"挂了一条 builtin 里不存在的规则"的映射：结构合法、内容错。
    报告照常出，但要在 §3 之后多一节把它点出来。
    """
    bad = ComplianceMap(
        standard="GB/T 22239-2019",
        level="三级",
        clauses={"8.1.4.1": Clause(id="8.1.4.1", title="身份鉴别")},
        mapping={
            "no_such_rule": MappingEntry(rule_id="no_such_rule", clauses=("8.1.4.1",)),
        },
    )
    config = make_config(tmp_path)
    monkeypatch.setattr(cli_report, "load_compliance", lambda _path: bad)

    outcome = run_report(str(config))
    text = outcome.paths["markdown"].read_text(encoding="utf-8")
    assert "映射与规则不自洽" in text
    assert "no_such_rule" in text


# --------------------------------------------------------------- CLI 包装


def test_cli_command_registered_and_succeeds(tmp_path: Path) -> None:
    """命令真的挂在 app 上，且能跑通、退出码 0（``--fresh`` 现场跑一轮）。"""
    config = make_config(tmp_path)
    result = CliRunner().invoke(
        app, ["report", "-c", str(config), "--fresh", "--no-fail-on-high"]
    )
    assert result.exit_code == 0, result.output
    assert "报告已生成" in result.output


def test_cli_without_snapshot_tells_you_to_run_first(tmp_path: Path) -> None:
    """没有快照时**不许默默现场跑一轮**。

    默认路径是"回放已发生的一轮"。若没记录就顺手跑一轮，用户会以为自己在看历史，
    实际看的是刚刚现造的一份 —— 时间、条数、冷静期判定全不是他以为的那一份。
    正确做法是退 2 并告诉他两条路怎么走。
    """
    config = make_config(tmp_path)
    result = CliRunner().invoke(app, ["report", "-c", str(config)])
    assert result.exit_code == 2
    assert "还没有巡检快照" in result.output
    assert "--fresh" in result.output


def test_cli_bad_config_exits_2(tmp_path: Path) -> None:
    """配置错要给人话和退出码 2（与 ``run`` 区分"没找到/配错了"）。"""
    missing = tmp_path / "__no_such_config.yaml"
    result = CliRunner().invoke(app, ["report", "-c", str(missing)])
    assert result.exit_code == 2
    assert "报告生成失败" in result.output


def test_cli_bad_mode_exits_2(tmp_path: Path) -> None:
    """``--mode`` 写错同样走 2，而不是默默按 auto 跑一遍。"""
    config = make_config(tmp_path)
    result = CliRunner().invoke(app, ["report", "-c", str(config), "--mode", "quarterly"])
    assert result.exit_code == 2
    assert "报告生成失败" in result.output
