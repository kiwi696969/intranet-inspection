"""``inspect diff`` 的 CLI 行为：取数、退出码、落盘。

逻辑正确性在 `test_engine_diff.py`；这里只测"入口有没有把话说清楚"：

- 少于两轮 → 退出码 2 且**告诉人下一步做什么**（不是抛栈）
- 不可比 → 退出码 2（CI 才能区分"没变化"与"没法比"）
- `--json` 输出能被 `json.loads` 吃掉；`-o` 真的写盘
"""

from __future__ import annotations

import json

import pytest
import typer
from typer.testing import CliRunner

from intranet_inspection.cli import app
from intranet_inspection.engine import StateStore


def _config(tmp_path, *, db_name: str = "inspect.db"):
    """最小可加载配置：只关心 `cache.db_path`（diff 不读巡检目标）。"""
    db = tmp_path / db_name
    cfg = tmp_path / "site.yaml"
    cfg.write_text(
        "tool:\n  version: '0.1.0'\n  dry_run: true\n"
        "engine:\n  max_workers: 1\n  task_timeout: 5\n"
        f"cache:\n  db_path: {db.as_posix()!r}\n"
        "targets:\n  log_sources: []\n"
        "alert:\n  channels: []\n"
        "rules:\n  files: []\n",
        encoding="utf-8",
    )
    return cfg, db


def _payload(run_id: str, *, started_at: str, algo: int = 3, findings=()) -> dict:
    return {
        "snapshot_schema": 1,
        "fingerprint_algo": algo,
        "run": {"run_id": run_id, "started_at": started_at},
        "tasks": [{"rule_id": "p", "status": "ok", "source": "", "checker_id": "p"}],
        "findings": list(findings),
        "suppressed": [],
        "coverage": [],
        "warnings": [],
    }


def _finding(subject: str) -> dict:
    return {
        "rule_id": "p",
        "checker_id": "p",
        "level": "high",
        "subject": subject,
        "host": "web-01",
        "fingerprint": f"fp-{subject}",
        "evidence": {"locations": [], "raw_lines": []},
    }


def _seed(db_path, *payloads):
    with StateStore(str(db_path)) as store:
        for payload in payloads:
            store.save_snapshot(payload["run"]["run_id"], payload)


def test_requires_two_snapshots_and_says_what_to_do(tmp_path):
    cfg, db = _config(tmp_path)
    _seed(db, _payload("r1", started_at="2026-11-17T09:00:00+00:00"))

    result = CliRunner().invoke(app, ["diff", "-c", str(cfg)])

    assert result.exit_code == 2
    assert "至少需要 2 份" in result.output
    assert "inspect run" in result.output


def test_prints_four_sections_for_two_snapshots(tmp_path):
    cfg, db = _config(tmp_path)
    _seed(
        db,
        _payload("r1", started_at="2026-11-17T09:00:00+00:00"),
        _payload("r2", started_at="2026-11-17T10:00:00+00:00", findings=[_finding("a")]),
    )

    result = CliRunner().invoke(app, ["diff", "-c", str(cfg)])

    assert result.exit_code == 0
    assert "新增（1）" in result.output
    assert "未判定（0）" in result.output


def test_incomparable_algo_exits_two(tmp_path):
    cfg, db = _config(tmp_path)
    _seed(
        db,
        _payload("r1", started_at="2026-11-17T09:00:00+00:00", algo=2),
        _payload("r2", started_at="2026-11-17T10:00:00+00:00", algo=3),
    )

    result = CliRunner().invoke(app, ["diff", "-c", str(cfg)])

    assert result.exit_code == 2, "不可比必须是 2，不能和「没差异」共用一个退出码"
    assert "指纹算法版本不同" in result.output


def test_json_output_is_parsable(tmp_path):
    cfg, db = _config(tmp_path)
    _seed(
        db,
        _payload("r1", started_at="2026-11-17T09:00:00+00:00"),
        _payload("r2", started_at="2026-11-17T10:00:00+00:00", findings=[_finding("a")]),
    )

    result = CliRunner().invoke(app, ["diff", "-c", str(cfg), "--json"])

    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["counts"]["added"] == 1
    assert data["old"]["run_id"] == "r1"


def test_writes_file_when_output_given(tmp_path):
    cfg, db = _config(tmp_path)
    _seed(
        db,
        _payload("r1", started_at="2026-11-17T09:00:00+00:00"),
        _payload("r2", started_at="2026-11-17T10:00:00+00:00", findings=[_finding("a")]),
    )
    target = tmp_path / "out" / "diff.md"

    result = CliRunner().invoke(app, ["diff", "-c", str(cfg), "-o", str(target)])

    assert result.exit_code == 0
    assert "已写入" in result.output
    assert "两轮快照差异" in target.read_text(encoding="utf-8")


def test_explicit_from_to_are_ordered_by_time_not_by_argument_order(tmp_path):
    """`--from` / `--to` 给反了也要按时间排 —— 否则"新增"会变成"消失"。"""
    cfg, db = _config(tmp_path)
    _seed(
        db,
        _payload("early", started_at="2026-11-17T09:00:00+00:00"),
        _payload("late", started_at="2026-11-17T10:00:00+00:00", findings=[_finding("a")]),
    )

    result = CliRunner().invoke(
        app, ["diff", "-c", str(cfg), "--from", "late", "--to", "early", "--json"]
    )

    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["old"]["run_id"] == "early"
    assert data["counts"]["added"] == 1, "时间顺序错了会把新增算成消失"


def test_single_run_id_is_rejected_with_next_step(tmp_path):
    """只给一头没法确定对比对象 —— 要说清"同时给 --from 与 --to"。

    **分两层断言**，因为这两件事的脆弱程度不同：

    - 退出码与"下一步做什么"的**语义**：直接调 ``_pick_two``，不看渲染；
    - CLI 这一层只断言退出码 2。

    ``"--from" in result.output`` 这种写法红过一次：CI 的 Ubuntu runner 上 typer 会把
    ``BadParameter`` 渲染进一个按终端宽度折行的面板，长消息里的 ``--from`` 会在
    折行处被拆开，本地 Windows 又刚好放得下 —— 断言变成了"这一行放不放得下"。
    消息文案归 ``_pick_two`` 管，就在 ``_pick_two`` 上验。
    """
    cfg, db = _config(tmp_path)
    _seed(db, _payload("r1", started_at="2026-11-17T09:00:00+00:00"))

    from intranet_inspection.cli_diff import _pick_two

    with StateStore(str(db)) as store:
        with pytest.raises(typer.BadParameter) as excinfo:
            _pick_two(store, "r1", None)
    message = str(excinfo.value)
    assert "--from" in message and "--to" in message, "错误消息要指出两个选项，而不是只说'参数不对'"
    assert "最近两轮" in message, "同时要说清'都不给'时是什么行为"

    result = CliRunner().invoke(app, ["diff", "-c", str(cfg), "--from", "r1"])
    assert result.exit_code == 2


def test_unknown_run_id_in_pair_exits_two(tmp_path):
    cfg, db = _config(tmp_path)
    _seed(
        db,
        _payload("r1", started_at="2026-11-17T09:00:00+00:00"),
        _payload("r2", started_at="2026-11-17T10:00:00+00:00"),
    )

    result = CliRunner().invoke(
        app, ["diff", "-c", str(cfg), "--from", "r1", "--to", "no-such-run"]
    )

    assert result.exit_code == 2
    assert "no-such-run" in result.output


def test_broken_config_reports_without_traceback(tmp_path):
    """配置写坏时给一句人话 + 退出码 2，不要抛栈。"""
    cfg, _db = _config(tmp_path)
    cfg.write_text("engine:/n  max_workers: 'not-a-number'\n", encoding="utf-8")

    result = CliRunner().invoke(app, ["diff", "-c", str(cfg)])

    assert result.exit_code == 2
    assert "Traceback" not in result.output
