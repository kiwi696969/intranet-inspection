"""``inspect report`` 的快照回放路径（M5）。

**为什么这组用例非有不可**：报告里最容易骗人的一行是「告警 0 条」。
旧实现每条命令都现场跑一轮 —— 跑第二轮时冷静期把全部告警压住，报告写成
「0 条告警、0 条抑制」，而问题一个都没少。那不是数据缺失，那是**把没重报读成没问题**。

这组用例盯四件事：

1. 回放写的是**当初那一轮**（``run_id`` 不变、不再产生新的巡检记录）
2. 回放**不重新判定**告警层冷静期（否则第二次出报告会被自己的去重库全压掉）
3. 回放**不投递**通道（那一轮已经发过了）
4. 现场跑一轮时，**每个通道只投一次**（旧实现会投两次）
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

import intranet_inspection.cli_report as cli_report
from intranet_inspection.cli import app
from intranet_inspection.cli_report import (
    SOURCE_FRESH,
    SOURCE_REPLAY,
    report_from_snapshot,
    run_report,
)
from intranet_inspection.engine.errors import EngineError
from intranet_inspection.engine.state import StateStore

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "logs"


def make_config(tmp_path: Path, *, dry_run: bool = True) -> Path:
    data: dict[str, Any] = {
        "tool": {"version": "0.1.0", "dry_run": dry_run},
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


def _state(config: Path) -> StateStore:
    """按配置文件里的 ``cache.db_path`` 打开状态库。"""
    raw = yaml.safe_load(config.read_text(encoding="utf-8"))
    return StateStore(raw["cache"]["db_path"])


# ---------------------------------------------------------------- 回放的是"当初"
def test_replay_reports_the_recorded_run(tmp_path: Path) -> None:
    """``run_id`` 不变、条数不变 —— 回放是读记录，不是重新发生一次。"""
    config = make_config(tmp_path)
    fresh = run_report(str(config))
    replay = report_from_snapshot(str(config))

    assert fresh.source == SOURCE_FRESH
    assert replay.source == SOURCE_REPLAY
    assert replay.run_id == fresh.run_id
    assert replay.total == fresh.total
    assert replay.counts == fresh.counts
    assert replay.finished_at == fresh.finished_at


def test_replay_does_not_create_a_new_run(tmp_path: Path) -> None:
    """回放不许偷偷再跑一轮：巡检记录数、快照数都不能涨。"""
    config = make_config(tmp_path)
    run_report(str(config))

    with _state(config) as store:
        runs_before, snapshots_before = store.run_count(), store.snapshot_count()

    report_from_snapshot(str(config))

    with _state(config) as store:
        assert store.run_count() == runs_before
        assert store.snapshot_count() == snapshots_before


def test_replay_keeps_the_suppressed_count_visible(tmp_path: Path) -> None:
    """**这条是整件事的根因用例。**

    第二轮起冷静期把告警全压住。旧实现现场重跑，报告写成「0 条告警、0 条抑制」；
    回放则如实写出"问题还在，只是没重复通知"。
    """
    config = make_config(tmp_path)
    run_report(str(config))          # 第一轮：全部发出
    second = run_report(str(config))  # 第二轮：全被冷静期压住
    assert second.total == 0 and second.suppressed > 0, "前提没成立，用例失去意义"

    replay = report_from_snapshot(str(config))
    assert replay.total == 0
    assert replay.suppressed == second.suppressed
    text = replay.paths["markdown"].read_text(encoding="utf-8")
    assert "冷静期" in text


def test_replay_marks_itself_as_a_replay(tmp_path: Path) -> None:
    """报告头必须自报"这是回放"，否则会被当成实时结论读。"""
    config = make_config(tmp_path)
    run_report(str(config))
    replay = report_from_snapshot(str(config))

    markdown = replay.paths["markdown"].read_text(encoding="utf-8")
    assert "报告来源" in markdown
    assert "快照回放" in markdown
    assert replay.run_id in markdown
    html = replay.paths["html"].read_text(encoding="utf-8")
    assert "快照回放" in html


def test_replay_can_pick_an_older_run(tmp_path: Path) -> None:
    """``--run <id>`` 能回放指定的一轮，而不是永远最近那份。"""
    config = make_config(tmp_path)
    first = run_report(str(config))
    second = run_report(str(config))
    assert first.run_id != second.run_id

    old = report_from_snapshot(str(config), run_id=first.run_id)
    assert old.run_id == first.run_id
    assert old.total == first.total > 0


def test_unknown_run_id_says_what_is_available(tmp_path: Path) -> None:
    """指定的 run 不存在时，把"有哪些可以回放"一起给出来。"""
    config = make_config(tmp_path)
    run_report(str(config))

    with pytest.raises(EngineError, match="找不到快照"):
        report_from_snapshot(str(config), run_id="20200101-000000-nope")


def test_replay_without_any_snapshot_explains_the_two_ways(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    with pytest.raises(EngineError, match="--fresh"):
        report_from_snapshot(str(config))


# ---------------------------------------------------------------- 不重判、不投递
def test_replay_does_not_touch_alert_state(tmp_path: Path) -> None:
    """回放不许动 ``alert_state.json``。

    动了就有两个后果：一是把报告做成"这一轮又通知了一遍"，二是同一份报告看两次
    会让后台的冷静期窗口被自己续期，真正的告警反而发不出去。
    """
    config = make_config(tmp_path, dry_run=False)
    run_report(str(config))
    state_file = tmp_path / "alert_state.json"
    assert state_file.is_file()
    before = state_file.read_bytes()

    report_from_snapshot(str(config))
    report_from_snapshot(str(config))

    assert state_file.read_bytes() == before


def test_replay_does_not_deliver_alerts(tmp_path: Path) -> None:
    """回放不投递：那一轮已经发过了。"""
    sent: list[Any] = []

    class CountingChannel:
        name = "counter"

        def emit(self, bundle: Any) -> None:
            sent.append(bundle)

    config = make_config(tmp_path, dry_run=False)
    run_report(str(config))
    sent.clear()

    import intranet_inspection.cli_report as module

    original = module.channels_from_config
    module.channels_from_config = lambda _alert: [CountingChannel()]
    try:
        outcome = report_from_snapshot(str(config))
    finally:
        module.channels_from_config = original

    assert sent == []
    assert outcome.channels == []


def test_fresh_run_delivers_each_channel_exactly_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """现场跑一轮时每个通道只能收到**一份**。

    早先通道既塞进了 ``AlertPipeline``（它内部按 ``dry_run`` 自己投一遍），
    ``run_report`` 之后又投一遍 —— 每个通道两封邮件。真实通知里这很难被发现，
    因为"收到两封"和"跑了两轮"长得一样。
    """
    sent: list[Any] = []

    class CountingChannel:
        name = "counter"

        def emit(self, bundle: Any) -> None:
            sent.append(bundle)

    config = make_config(tmp_path, dry_run=False)
    monkeypatch.setattr(cli_report, "channels_from_config", lambda _alert: [CountingChannel()])

    outcome = run_report(str(config))

    assert len(sent) == 1, f"同一通道被投递了 {len(sent)} 次"
    assert outcome.channels == ["counter"]


# ---------------------------------------------------------------- CLI 层
def test_cli_fresh_then_replay(tmp_path: Path) -> None:
    """``report --fresh`` 之后，``report`` 自己就能从快照出报告。"""
    from typer.testing import CliRunner

    config = make_config(tmp_path)
    cli = CliRunner()

    first = cli.invoke(app, ["report", "-c", str(config), "--fresh", "--no-fail-on-high"])
    assert first.exit_code == 0, first.output
    assert "快照回放" not in first.output

    second = cli.invoke(app, ["report", "-c", str(config), "--no-fail-on-high"])
    assert second.exit_code == 0, second.output
    assert "快照回放" in second.output
    assert "未投递" in second.output


def test_cli_warns_that_fresh_only_options_are_ignored(tmp_path: Path) -> None:
    """回放时传 ``--mode`` 要明说"没生效"，不能默默忽略。"""
    from typer.testing import CliRunner

    config = make_config(tmp_path)
    cli = CliRunner()
    cli.invoke(app, ["report", "-c", str(config), "--fresh", "--no-fail-on-high"])

    result = cli.invoke(
        app, ["report", "-c", str(config), "--mode", "full", "--no-fail-on-high"]
    )
    assert result.exit_code == 0
    assert "只对 --fresh 有意义" in result.output


def test_state_show_marks_replayable_runs(tmp_path: Path) -> None:
    """``state show`` 要能看出哪几轮能回放 —— 否则得挨个试 run_id。"""
    from typer.testing import CliRunner

    config = make_config(tmp_path)
    cli = CliRunner()
    cli.invoke(app, ["run", "-c", str(config), "-q"])

    result = cli.invoke(app, ["state", "show", "-c", str(config)])
    assert result.exit_code == 0
    assert "巡检快照 1 份" in result.output
    assert "可回放" in result.output


def test_state_prune_can_drop_old_snapshots(tmp_path: Path) -> None:
    """``state prune --snapshots N`` 只留最近 N 份，并且要说清删了几份。"""
    from typer.testing import CliRunner

    config = make_config(tmp_path)
    cli = CliRunner()
    for _ in range(3):
        cli.invoke(app, ["run", "-c", str(config), "-q"])

    with _state(config) as store:
        assert store.snapshot_count() == 3

    result = cli.invoke(app, ["state", "prune", "-c", str(config), "--snapshots", "1"])
    assert result.exit_code == 0
    assert "已清理 2 份旧快照" in result.output

    with _state(config) as store:
        assert store.snapshot_count() == 1


def test_state_prune_snapshots_dry_run_deletes_nothing(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    config = make_config(tmp_path)
    cli = CliRunner()
    for _ in range(2):
        cli.invoke(app, ["run", "-c", str(config), "-q"])

    result = cli.invoke(
        app, ["state", "prune", "-c", str(config), "--snapshots", "1", "--dry-run"]
    )
    assert result.exit_code == 0
    assert "会删掉 1 份" in result.output
    with _state(config) as store:
        assert store.snapshot_count() == 2


# --------------------------------------------------- 「0 条」的两种含义（C 2026-11-18）
def test_replay_does_not_claim_zero_suppression_when_it_did_not_judge(tmp_path: Path) -> None:
    """回放没判告警层冷静期，就不许写「0 条被抑制」。

    这是 ``test_replay_keeps_the_suppressed_count_visible`` 的反面，也是最容易漏的
    那一格：回放**第一轮**时 ``suppressed`` 真的是 0，于是旧模板原样印出
    「另有 0 条在冷静期内被抑制」——**那是假话**。真相是"没判"，不是"判了没有"。

    同一个 ``0``，三种含义：真没抑制 / 没读到 / 没判。报告必须能分开。
    """
    config = make_config(tmp_path)
    first = run_report(str(config))  # 第一轮：引擎没有可压的东西
    assert first.suppressed == 0, "前提没成立：这条用例要的正是 suppressed=0 的回放"

    replay = report_from_snapshot(str(config))
    assert replay.suppressed == 0
    text = replay.paths["markdown"].read_text(encoding="utf-8")
    assert "告警层冷静期未重判" in text, "回放报告没交代「没判」这件事"
    assert "另有 0 条在冷静期内被抑制" not in text, "回放报告把「没判」写成了「判过、没有」"
    html = replay.paths["html"].read_text(encoding="utf-8")
    assert "告警层冷静期未重判" in html


def test_fresh_report_still_says_suppressed_in_plain_words(tmp_path: Path) -> None:
    """反向守门：现场跑的那条路径不能被上面那条改坏。

    真机跑到这里就是"判过了、确实 0 条"，直说「被抑制」才是对的；
    若为了照顾回放把真机文案也改成"未重判"，那就是拿一个新的模糊换掉一个假的清楚。
    """
    config = make_config(tmp_path)
    outcome = run_report(str(config))
    assert outcome.suppressed == 0
    text = outcome.paths["markdown"].read_text(encoding="utf-8")
    assert "在冷静期内被抑制" in text
    assert "告警层冷静期未重判" not in text, "真机报告不该带「未重判」"
