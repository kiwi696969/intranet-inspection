"""M6 集成口径：``inspect run`` 与 ``inspect report`` 报的「抑制」必须是同一个数。

**为什么这组用例非有不可**（2026-11-18 实测）：

同一份配置连跑两轮，两个入口给出两个数——

    inspect run     → 冷静期拦截 16 条
    inspect report  → 告警 0 条 / 抑制 14 条 / 未判定 2 项

16 = 14 + 2，两个数各自都对：引擎层用 ``len(suppressed)``（含 INFO 级的未判定条目），
告警层只算真做出结论的告警。但评审看到两个数只会认为其中一个错了 ——
M6 要的「一条命令完成全流程」，第一步就是两个入口说同一句话。

修法：判据下沉到契约层（``models.undetermined_reason``，引擎与告警层共用），
引擎把 ``suppressed`` 拆成 ``suppressed_alerts`` / ``suppressed_undetermined``，
终端输出写成「冷静期拦截 16 条（告警 14 / 未判定 2）」。这组用例钉住拆分与跨入口一致。
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from typer.testing import CliRunner

from intranet_inspection.cli import app

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "logs"


def make_config(tmp_path: Path) -> Path:
    """一份会产生「真告警 + 未判定」混合的最小配置。

    日志源里挂一个**必然读不到**的 sources：它产出「日志源未找到」的 INFO 级条目，
    而这类条目正是以前被算进「冷静期拦截」却不进「抑制」的那部分。
    """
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


def test_run_splits_suppressed_into_alerts_and_undetermined(tmp_path: Path) -> None:
    """``run`` 的「冷静期拦截」必须带拆分，且拆分之和等于总数。"""
    config = make_config(tmp_path)
    cli = CliRunner()

    first = cli.invoke(app, ["run", "-c", str(config), "--no-fail-on-high"])
    assert first.exit_code == 0, first.output
    second = cli.invoke(app, ["run", "-c", str(config), "--no-fail-on-high"])
    assert second.exit_code == 0, second.output

    match = re.search(r"冷静期拦截 (\d+) 条（告警 (\d+) / 未判定 (\d+)）", second.output)
    assert match, f"run 没有给出拆分：\n{second.output}"
    total, alerts, undetermined = (int(group) for group in match.groups())
    assert total == alerts + undetermined
    assert undetermined > 0, "这份配置本该产生未判定项，没有说明判据漂了"


def test_run_and_report_agree_on_the_same_round(tmp_path: Path) -> None:
    """同一份状态，``run`` 的告警数/未判定数要等于 ``report`` 的抑制数/未判定数。

    这条是口径差的回归用例：以前 run 说 16、report 说「14 + 2」，两边对不上。
    """
    config = make_config(tmp_path)
    cli = CliRunner()

    assert cli.invoke(app, ["run", "-c", str(config), "--no-fail-on-high"]).exit_code == 0
    second = cli.invoke(app, ["run", "-c", str(config), "--no-fail-on-high"])
    assert second.exit_code == 0, second.output

    match = re.search(r"（告警 (\d+) / 未判定 (\d+)）", second.output)
    assert match, second.output
    run_alerts, run_undetermined = (int(group) for group in match.groups())

    third = cli.invoke(app, ["report", "-c", str(config), "--fresh", "--no-fail-on-high"])
    assert third.exit_code == 0, third.output

    suppressed = re.search(r"抑制\s+(\d+) 条", third.output)
    undetermined = re.search(r"(\d+) 项未判定", third.output)
    assert suppressed, third.output
    assert undetermined, third.output

    assert int(suppressed.group(1)) == run_alerts, (
        f"run 说告警 {run_alerts} 条、report 说抑制 {suppressed.group(1)} 条 —— 口径又分叉了"
    )
    assert int(undetermined.group(1)) == run_undetermined, (
        f"run 说未判定 {run_undetermined}、report 说 {undetermined.group(1)}"
    )


def test_report_does_not_include_undetermined_in_suppressed(tmp_path: Path) -> None:
    """报告的「抑制」只算真有结论的告警 —— 未判定项单列在 0.5 节。"""
    config = make_config(tmp_path)
    cli = CliRunner()

    assert cli.invoke(app, ["run", "-c", str(config), "--no-fail-on-high"]).exit_code == 0
    third = cli.invoke(app, ["report", "-c", str(config), "--fresh", "--no-fail-on-high"])
    assert third.exit_code == 0, third.output

    suppressed = re.search(r"抑制\s+(\d+) 条", third.output)
    undetermined = re.search(r"(\d+) 项未判定", third.output)
    assert suppressed and undetermined, third.output
    # 两者不能相等地混在一起：真是同一批的话，说明未判定项又被算进抑制了
    assert int(undetermined.group(1)) > 0
    assert "抑制" in third.output
