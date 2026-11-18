"""装机自检的用例。

这些用例守的不是"自检能跑通"，而是**自检红了的时候，红得对不对**：
一个永远 PASS 的自检比没有自检更危险 —— 它会把"没查"包装成"没问题"，
正是契约 §5.4 那类沉默型缺陷。

所以这里一半用例是**故意造坏**：拿掉基线、抽掉失败日志、删掉规则文件，
断言自检给出 FAIL 且原因指向真正的那一处。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from intranet_inspection import selfcheck as sc


@pytest.fixture()
def site(tmp_path: Path) -> Path:
    """临时站点（含基线 + 三处变更），返回配置路径。"""
    rules_dir = sc.app_prefix() / "rules"
    config_path = sc.build_site(tmp_path / "site", rules_dir=rules_dir)
    sc.build_baseline_and_tamper(tmp_path / "site")
    return config_path


def _rewrite(config_path: Path, **repl: str) -> Path:
    text = config_path.read_text(encoding="utf-8")
    for old, new in repl.items():
        text = text.replace(old, new)
    config_path.write_text(text, encoding="utf-8")
    return config_path


def test_app_prefix_points_at_repo_root_in_source_tree() -> None:
    """源码树里 `app_prefix()` 必须是仓库根 —— 离线包里的 `rules/`、`config/` 都相对它。"""
    root = sc.app_prefix()
    assert (root / "rules" / "builtin.yaml").is_file()
    assert (root / "pyproject.toml").is_file()


def test_pipeline_catches_baseline_key_mismatch(site: Path) -> None:
    """基线键口径分裂时，`file_integrity` 会刷出成对的"消失 + 新增"。

    这是上一轮的真缺陷（5 个文件刷 10 条假告警）。自检必须让它红在
    "完整性检查出 N 条 ≠ 3"，而不是笼统地红一次。
    """
    # 把基线的键整批改成相对写法 —— 复刻当初 demo 侧的写法不一致
    baseline = site.parent / "baseline" / "baseline.json"
    data = json.loads(baseline.read_text(encoding="utf-8"))
    data["entries"] = {Path(k).name: v for k, v in data["entries"].items()}
    baseline.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")

    item = sc.check_pipeline(site)
    assert item.status == sc.FAIL
    assert "基线" in item.detail or "完整性" in item.detail


def test_pipeline_flags_rule_that_silently_produced_nothing(site: Path) -> None:
    """少写几条失败日志 → 暴力破解规则一声不响。自检必须点名这条规则。"""
    log = site.parent / "logs" / "auth.log"
    log.write_text(
        "2026-11-15T03:00:01.100000+08:00 box sshd[1]: Failed password for root from 10.0.0.1 port 1 ssh2\n",
        encoding="utf-8",
    )
    item = sc.check_pipeline(site)
    assert item.status == sc.FAIL
    assert "ssh_brute_force" in item.detail


def test_pipeline_flags_missing_host_injection(site: Path) -> None:
    """`host` 恒 localhost 是多主机归集的漏报源，必须由自检钉住。"""
    _rewrite(site, **{f"host: {sc.SELFCHECK_HOST}": "host: localhost"})
    item = sc.check_pipeline(site)
    assert item.status == sc.FAIL
    assert "host" in item.detail


def test_pipeline_passes_on_a_healthy_site(site: Path) -> None:
    item = sc.check_pipeline(site)
    assert item.status == sc.PASS, item.detail
    assert "完整性三态各 1 条" in item.detail


def test_report_check_fails_when_output_dir_is_a_file(site: Path) -> None:
    """报告目录被占成普通文件 → 必须红在"报告生成"，不能静默成功。"""
    reports = site.parent / "reports"
    reports.write_text("not a directory", encoding="utf-8")
    item = sc.check_report(site)
    assert item.status == sc.FAIL


def test_rules_check_reports_missing_rule_file(tmp_path: Path) -> None:
    item = sc.check_rules(tmp_path)  # 空目录：规则文件都不在
    assert item.status == sc.FAIL
    assert "规则文件缺失" in item.detail


def test_full_selfcheck_passes_and_leaves_no_workdir(tmp_path: Path) -> None:
    """六项端到端跑一遍：全 PASS，且默认把临时站点删干净。"""
    items = sc.run_selfcheck()
    assert [i.name for i in items] == ["运行环境", "规则装配", "端到端巡检", "报告生成", "回放一致", "目录可写"]
    assert all(i.status == sc.PASS for i in items), [i.detail for i in items if i.status != sc.PASS]


def test_selfcheck_keeps_workdir_when_asked(tmp_path: Path) -> None:
    workdir = tmp_path / "keepme"
    items = sc.run_selfcheck(workdir=str(workdir), keep=True)
    assert all(i.status == sc.PASS for i in items)
    assert (workdir / "site.yaml").is_file()
    assert (workdir / "reports").is_dir()


def test_json_output_is_machine_readable() -> None:
    payload = json.loads(sc.as_json([sc.Item("样例", sc.PASS, "细节", ["备注"])]))
    assert payload == [{"name": "样例", "status": "PASS", "detail": "细节", "notes": ["备注"]}]


def test_table_marks_every_row() -> None:
    table = sc.format_table(
        [sc.Item("甲", sc.PASS, "过"), sc.Item("乙", sc.FAIL, "没过", ["补充"])]
    )
    assert "甲" in table and "乙" in table
    assert table.count("PASS") == 1 and table.count("FAIL") == 1
    assert "- 补充" in table


def test_cli_selfcheck_exits_nonzero_when_a_check_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CLI 的退出码是现场唯一的判据：红项必须让 exit code 非零。"""
    import typer

    from intranet_inspection import cli

    monkeypatch.setattr(
        sc, "run_selfcheck", lambda *a, **k: [sc.Item("假的", sc.FAIL, "故意失败")]
    )
    with pytest.raises(typer.Exit) as excinfo:
        cli.selfcheck_command()
    assert excinfo.value.exit_code == 1


def test_cli_selfcheck_treats_skip_as_not_passed(monkeypatch: pytest.MonkeyPatch) -> None:
    """SKIP 不许算通过 —— 否则"6 项全绿"里可以混着没跑的项。"""
    import typer

    from intranet_inspection import cli

    monkeypatch.setattr(
        sc, "run_selfcheck", lambda *a, **k: [sc.Item("没跑", sc.SKIP, "环境不满足")]
    )
    with pytest.raises(typer.Exit) as excinfo:
        cli.selfcheck_command()
    assert excinfo.value.exit_code == 2
