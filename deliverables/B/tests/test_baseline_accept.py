"""基线实现的硬约束测试：缺失路径静默跳过 + `baseline accept` 闭环。

两条都是 A 在 11-08 明确提的实现约束，属于"不做就让工具没法用"的级别：

1. **路径不存在时静默跳过**：Ubuntu 22.04 没有 `/etc/rc.local`、最小化安装没有
   `/var/spool/cron`、容器里没有 `/etc/crontab`。按"缺失即报错"实现，工具在大部分
   机器上直接跑不起来；按"每轮刷警告"实现，警告会淹掉真正的告警。
2. **必须有 `inspect baseline accept`**：包管理器升级后 `/usr/bin` 下几十个文件全变，
   没有"确认变更并重置基线"这个闭环，运维只能把规则关掉。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from intranet_inspection.checks.baseline import (
    Baseline,
    accept_changes,
    build_baseline,
    diff_baseline,
)
from intranet_inspection.cli import app
from intranet_inspection.reader import FileReader, ReaderError

runner = CliRunner()


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


# ------------------------------------------------------- 约束一：缺失路径静默跳过


class _SpyLogger:
    def __init__(self) -> None:
        self.messages: list[str] = []

    def warning(self, message: str) -> None:
        self.messages.append(message)


def test_expand_sources_skip_mode_is_silent(tmp_path):
    """基线采集用的 skip 模式：一个警告都不该产生。"""
    logger = _SpyLogger()
    reader = FileReader(root=tmp_path, logger=logger)
    assert reader.expand_sources(["/etc/rc.local", "/var/spool/cron"], missing="skip") == []
    assert logger.messages == []


def test_expand_sources_warn_mode_still_warns(tmp_path):
    """日志源用 warn 模式：缺一份日志要留痕，但措辞不能写成"日志源"（基线也用同一函数）。"""
    logger = _SpyLogger()
    reader = FileReader(root=tmp_path, logger=logger)
    reader.expand_sources(["/no/such/log"])
    assert len(logger.messages) == 1
    assert "路径不存在" in logger.messages[0]


def test_expand_sources_raise_mode(tmp_path):
    reader = FileReader(root=tmp_path)
    with pytest.raises(ReaderError, match="不存在"):
        reader.expand_sources(["/no/such"], missing="raise")


def test_expand_sources_rejects_bad_mode(tmp_path):
    with pytest.raises(ValueError, match="warn/skip/raise"):
        FileReader(root=tmp_path).expand_sources(["x"], missing="boom")


def test_ubuntu_like_distro_missing_paths_do_not_break_baseline(tmp_path):
    """/etc/passwd 存在、/etc/rc.local 与 /var/spool/cron 不存在 —— 基线要能建成。"""
    _write(tmp_path / "etc" / "passwd", "root:x:0:0\n")
    reader = FileReader(root=tmp_path, logger=_SpyLogger())
    baseline = build_baseline(reader, ["etc", "etc/rc.local", "var/spool/cron"])

    assert list(baseline.entries) == ["etc/passwd"]
    assert sorted(baseline.missing_roots) == ["etc/rc.local", "var/spool/cron"]


def test_container_like_missing_crontab(tmp_path):
    """容器里没有 /etc/crontab：不应该抛异常，也不该产出"删除"告警。"""
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc/crontab"])
    assert baseline.entries == {}
    assert diff_baseline(baseline, reader, ["etc/crontab"]).changed is False


def test_missing_roots_survive_json_roundtrip(tmp_path):
    _write(tmp_path / "etc" / "passwd", "x\n")
    baseline = build_baseline(FileReader(root=tmp_path), ["etc", "etc/rc.local"])
    out = tmp_path / "baseline.json"
    baseline.save(str(out))

    loaded = Baseline.load(str(out))
    assert loaded.missing_roots == ["etc/rc.local"]


def test_load_missing_file_returns_empty_baseline(tmp_path):
    """首次运行：基线文件不存在属正常，返回空基线而不是崩。"""
    baseline = Baseline.load(str(tmp_path / "nothing.json"))
    assert baseline.entries == {}


# ---------------------------------------------------- 约束二：accept 闭环


def test_accept_resets_baseline_after_upgrade(tmp_path):
    target = _write(tmp_path / "usr" / "bin" / "ssh", "v1\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["usr"])

    target.write_bytes(b"v2\n")
    assert diff_baseline(baseline, reader, ["usr"]).total == 1

    fresh, report = accept_changes(baseline, reader, ["usr"], reason="apt upgrade")

    assert report.total == 1 and len(report.modified) == 1
    assert diff_baseline(fresh, reader, ["usr"]).total == 0  # 已同步


def test_accept_dry_run_writes_nothing(tmp_path):
    _write(tmp_path / "etc" / "passwd", "v1\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    (tmp_path / "etc" / "passwd").write_bytes(b"v2\n")

    audit = tmp_path / "audit.jsonl"
    fresh, report = accept_changes(baseline, reader, ["etc"], audit_path=str(audit), dry_run=True)

    assert report.total == 1
    assert fresh is baseline
    assert not audit.exists()


def test_accept_writes_audit_jsonl(tmp_path):
    _write(tmp_path / "etc" / "passwd", "v1\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    (tmp_path / "etc" / "passwd").write_bytes(b"v2\n")

    audit = tmp_path / "audit.jsonl"
    accept_changes(baseline, reader, ["etc"], reason="升级", operator="qfbsz", audit_path=str(audit))

    lines = audit.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["operator"] == "qfbsz" and record["reason"] == "升级"
    assert record["modified"][0]["path"] == "etc/passwd"
    assert record["modified"][0]["old_digest"] != record["modified"][0]["new_digest"]


def test_accept_keeps_entries_outside_roots(tmp_path):
    """只确认 --roots 范围内的变更，其它历史条目不能被顺手删掉。"""
    _write(tmp_path / "etc" / "a.conf", "a\n")
    _write(tmp_path / "opt" / "b.conf", "b\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc", "opt"])

    (tmp_path / "etc" / "a.conf").write_bytes(b"a2\n")
    fresh, _report = accept_changes(baseline, reader, ["etc"])

    assert "opt/b.conf" in fresh.entries
    assert fresh.entries["opt/b.conf"].digest == baseline.entries["opt/b.conf"].digest


def test_accept_reports_new_files_as_added(tmp_path):
    _write(tmp_path / "etc" / "a.conf", "a\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    _write(tmp_path / "etc" / "new.conf", "n\n")

    _fresh, report = accept_changes(baseline, reader, ["etc"])
    assert [p for p, _ in report.added] == ["etc/new.conf"]


def test_accept_report_describe_and_dict():
    report = accept_changes(
        Baseline(), FileReader(), [], dry_run=True
    )[1]
    assert "added=0" in report.describe()
    assert report.to_dict()["reason"] == ""


# ------------------------------------------------------------ CLI 层


def test_cli_baseline_accept_creates_baseline_and_audit(tmp_path):
    _write(tmp_path / "etc" / "passwd", "v1\n")
    baseline_path = tmp_path / "var" / "baseline.json"

    result = runner.invoke(
        app,
        ["baseline", "accept", "--baseline", str(baseline_path), "--roots", str(tmp_path / "etc"),
         "--reason", "初始化", "--operator", "qfbsz"],
    )
    assert result.exit_code == 0, result.stdout
    assert baseline_path.exists()
    assert (tmp_path / "var" / "baseline.accept.jsonl").exists()

    loaded = Baseline.load(str(baseline_path))
    assert len(loaded.entries) == 1


def test_cli_baseline_accept_dry_run_does_not_write(tmp_path):
    _write(tmp_path / "etc" / "passwd", "v1\n")
    baseline_path = tmp_path / "var" / "baseline.json"

    result = runner.invoke(
        app,
        ["baseline", "accept", "--baseline", str(baseline_path),
         "--roots", str(tmp_path / "etc"), "--dry-run"],
    )
    assert result.exit_code == 0, result.stdout
    assert "预览模式" in result.stdout
    assert not baseline_path.exists()


def test_cli_baseline_show_empty_hints_initialization(tmp_path):
    result = runner.invoke(app, ["baseline", "show", "--baseline", str(tmp_path / "none.json")])
    assert result.exit_code == 0
    assert "基线为空或不存在" in result.stdout
    assert "inspect baseline accept" in result.stdout


def test_cli_baseline_show_lists_entries(tmp_path):
    _write(tmp_path / "etc" / "passwd", "v1\n")
    baseline_path = tmp_path / "b.json"
    baseline = build_baseline(FileReader(root=tmp_path), ["etc"])
    baseline.save(str(baseline_path))

    result = runner.invoke(app, ["baseline", "show", "--baseline", str(baseline_path)])
    assert result.exit_code == 0
    assert "文件数：1" in result.stdout


def test_cli_baseline_paths_preview(tmp_path):
    _write(tmp_path / "etc" / "passwd", "v1\n")
    result = runner.invoke(app, ["baseline", "paths", "--roots", str(tmp_path / "etc"),
                                 "--roots", str(tmp_path / "nope")])
    assert result.exit_code == 0
    assert "展开出 1 个文件" in result.stdout
    assert "本机不存在的路径" in result.stdout
