"""``inspect report`` —— 报告层的 CLI 入口（M5 的接入点）。

**为什么要有这组用例**：在这之前，报告层只有 ``tools/c_acceptance.py`` 一个入口，
而那是给验收用的脚本、带演示数据构造。真实部署方没有命令行能生成报告 ——
交付物在、但没法用。``cli.py`` 里 ``report`` 一直是个打印"骨架阶段"的空壳。

这里测的是那条真实路径：配置 → 引擎 → 告警 → 矩阵 → 磁盘上的两份文件。
断言集中在"报告是能用的一份东西"，而不是渲染细节（细节在 ``test_report.py``）。
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from intranet_inspection.cli_report import run_report

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "logs"


@pytest.fixture()
def config_path(tmp_path: Path) -> Path:
    """最小可跑配置：一个真实日志源 + 一个必然缺失的源。

    缺失那一个不是凑数：报告必须能同时呈现"读到了"与"没读到"，
    只测"全读到"的话，最要紧的那条口径等于没测。
    """
    data = {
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


def test_report_writes_both_formats(config_path: Path) -> None:
    """一次调用产出 md + html，且都非空。"""
    outcome = run_report(str(config_path))
    for key in ("markdown", "html"):
        assert outcome.paths[key].is_file()
        assert outcome.paths[key].stat().st_size > 0


def test_report_reflects_the_engine_result(config_path: Path) -> None:
    """报告里的条数与这一轮引擎的结论同源，不是另算一份。"""
    outcome = run_report(str(config_path))
    assert outcome.total == sum(outcome.counts.values())
    # 有一个源必然读不到 → 结论必然不完整（这也正是报告存在的理由）
    assert outcome.conclusion_complete is False
    assert outcome.undetermined >= 1


def test_report_includes_compliance_matrix(config_path: Path) -> None:
    """合规矩阵进了报告：覆盖 5/11，不是空表。"""
    outcome = run_report(str(config_path))
    assert outcome.clauses == 11
    assert 0 < outcome.covered < outcome.clauses
    text = outcome.paths["markdown"].read_text(encoding="utf-8")
    assert "等保合规矩阵" in text
    assert "本期未覆盖的控制点" in text
    # 未覆盖项要给出"下一步"，只写原因等于承认缺项
    assert "下一步" in text


def test_report_records_missing_source(config_path: Path) -> None:
    """读不到的数据源必须在报告里点名 —— 契约 §5.4。"""
    outcome = run_report(str(config_path))
    text = outcome.paths["markdown"].read_text(encoding="utf-8")
    assert "数据源覆盖情况" in text
    assert "未找到" in text or "missing" in text


def test_dry_run_does_not_emit_alerts(config_path: Path) -> None:
    """影子模式：出报告但不投递通道，且要在输出里说清"未投递"。

    演示与灰度阶段都靠这个开关：先看报告长什么样，再决定接不接通知。
    """
    outcome = run_report(str(config_path), dry_run=True)
    assert outcome.channels == ["file"]
    assert any("dry_run" in item for item in outcome.delivery_errors)


def test_keep_is_passed_through(config_path: Path) -> None:
    """``--keep`` 走到保留策略：连跑三轮后磁盘上只剩最近 N 轮。"""
    for _ in range(3):
        run_report(str(config_path), keep=1)
    reports = sorted((config_path.parent / "reports").glob("report-*"))
    assert len({path.stem for path in reports}) <= 1


def test_bad_mode_is_rejected(config_path: Path) -> None:
    """模式写错要立刻报，不要默默按 auto 跑一遍然后给出误导性的结论。"""
    with pytest.raises(ValueError, match="mode"):
        run_report(str(config_path), mode="quarterly")


def test_report_dir_is_created(config_path: Path) -> None:
    """第一次跑时输出目录不存在，要自动建。"""
    target = config_path.parent / "nested" / "deep"
    outcome = run_report(str(config_path), out_dir=str(target))
    assert outcome.paths["markdown"].parent == target
    assert target.is_dir()


def test_redacted_report_hides_sensitive_data_in_all_three_formats(config_path: Path) -> None:
    """`inspect report --redact`：md / html / json 三份一起脱敏，不能只脱 JSON 那份。"""
    import json
    import re

    outcome = run_report(str(config_path), redact=True)
    assert outcome.redacted is True

    body = json.loads(outcome.paths["json"].read_text(encoding="utf-8"))
    assert body["extra"]["redacted"] is True
    assert not re.search(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)", json.dumps(body, ensure_ascii=False))
    for name in ("markdown", "html"):
        text = outcome.paths[name].read_text(encoding="utf-8")
        assert "【已脱敏" in text
        # 模板里有一条静态示例 IP（10.0.0.5），不能断言「全文没有 IP」；
        # 断言样本日志里的真实地址已被遮掉
        for real in ("192.168.96.1", "192.168.96.129", "203.0.113.45"):
            assert real not in text


def test_redact_text_masks_windows_forward_slash_and_unix_home() -> None:
    """脱敏正则要认 Windows 正斜杠路径（配置里路径常写成 C:/Users/...）。"""
    from intranet_inspection.report.generator import _redact_text

    text = _redact_text(r"C:/Users/alice/x C:\Users\bob\y /home/carol/.ssh 10.0.0.5 a@b.com")
    assert "alice" not in text and "bob" not in text and "carol" not in text
    assert "10.0.0.5" not in text and "a@b.com" not in text
    assert text.count("<user>") == 3 and "<ip>" in text and "<email>" in text
