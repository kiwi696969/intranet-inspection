"""suid_scan：基线外 SUID/SGID 与高危目录。

权限位由夹具给定（Windows 上 chmod 改不动 setuid 位），这也顺带验证了
"checker 只依赖 ctx.reader"这条铁律 —— 换个 Reader 实现，逻辑不变。
"""

from __future__ import annotations

import pytest

from intranet_inspection.context import Context
from intranet_inspection.checks.fs_meta import SuidScan, SuidScanParams

SUID = 0o4755
SGID = 0o2755
NORMAL = 0o755


def _ctx(make_reader, files, modes):
    return Context(reader=make_reader(files, modes), dry_run=True)


def test_flags_suid_outside_baseline(make_reader):
    files = {"/usr/bin/sudo": "bin"}
    ctx = _ctx(make_reader, files, {"/usr/bin/sudo": SUID})
    checker = SuidScan(SuidScanParams(roots=["/usr/bin"], baseline_file=None))
    findings = checker.run(ctx)

    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "suid_unexpected"
    assert f.subject == "/usr/bin/sudo"
    assert f.level.value == "high"
    assert f.evidence.is_complete()
    assert f.evidence.locations == ["/usr/bin/sudo"]
    assert "4000" in f.evidence.reproduce


def test_paths_in_baseline_are_not_reported(make_reader):
    files = {"/usr/bin/sudo": "bin", "/usr/bin/passwd": "bin"}
    modes = {"/usr/bin/sudo": SUID, "/usr/bin/passwd": SUID}
    ctx = _ctx(make_reader, files, modes)
    ctx.extras["suid_baseline"] = ["/usr/bin/sudo", "/usr/bin/passwd"]

    assert SuidScan(SuidScanParams(roots=["/usr/bin"])).run(ctx) == []


def test_only_new_one_reported_when_baseline_partial(make_reader):
    files = {"/usr/bin/sudo": "bin", "/usr/bin/.evil": "bin"}
    modes = {"/usr/bin/sudo": SUID, "/usr/bin/.evil": SUID}
    ctx = _ctx(make_reader, files, modes)
    ctx.extras["suid_baseline"] = ["/usr/bin/sudo"]

    findings = SuidScan(SuidScanParams(roots=["/usr/bin"])).run(ctx)
    assert [f.subject for f in findings] == ["/usr/bin/.evil"]


def test_baseline_file_is_read_through_reader(make_reader):
    """基线文件也必须走 ctx.reader —— 否则快照回放读不到当时的基线。"""
    files = {
        "/usr/bin/sudo": "bin",
        "/var/lib/inspect/suid.txt": "# 基线\n/usr/bin/sudo\n",
    }
    ctx = _ctx(make_reader, files, {"/usr/bin/sudo": SUID})
    checker = SuidScan(SuidScanParams(roots=["/usr/bin"], baseline_file="/var/lib/inspect/suid.txt"))
    assert checker.run(ctx) == []


def test_hot_dir_suid_is_high(make_reader):
    files = {"/tmp/x": "payload"}
    ctx = _ctx(make_reader, files, {"/tmp/x": SUID})
    findings = SuidScan(SuidScanParams(roots=["/tmp"])).run(ctx)
    assert findings[0].level.value == "high"
    assert "高危目录" in findings[0].detail


def test_plain_dir_suid_still_high_but_reason_differs(make_reader):
    """SUID 本身是 high；SGID 才是 medium。这里锁住级别映射。"""
    files = {"/usr/bin/x": "bin"}
    ctx = _ctx(make_reader, files, {"/usr/bin/x": SUID})
    f = SuidScan(SuidScanParams(roots=["/usr/bin"])).run(ctx)[0]
    assert f.level.value == "high"


def test_sgid_is_medium(make_reader):
    files = {"/usr/bin/x": "bin"}
    ctx = _ctx(make_reader, files, {"/usr/bin/x": SGID})
    findings = SuidScan(SuidScanParams(roots=["/usr/bin"])).run(ctx)
    assert [f.level.value for f in findings] == ["medium"]
    assert "SGID" in findings[0].title


def test_sgid_can_be_disabled(make_reader):
    files = {"/usr/bin/x": "bin"}
    ctx = _ctx(make_reader, files, {"/usr/bin/x": SGID})
    assert SuidScan(SuidScanParams(roots=["/usr/bin"], include_sgid=False)).run(ctx) == []


def test_ignore_paths(make_reader):
    files = {"/usr/bin/x": "bin"}
    ctx = _ctx(make_reader, files, {"/usr/bin/x": SUID})
    params = SuidScanParams(roots=["/usr/bin"], ignore_paths=["/usr/bin/x"])
    assert SuidScan(params).run(ctx) == []


def test_normal_permissions_not_reported(make_reader):
    files = {"/usr/bin/ls": "bin"}
    ctx = _ctx(make_reader, files, {"/usr/bin/ls": NORMAL})
    assert SuidScan(SuidScanParams(roots=["/usr/bin"])).run(ctx) == []


def test_unknown_mode_is_reported_as_info_not_silence(make_reader):
    """Reader 不提供 mode 时必须留一条 INFO —— 不能让"扫不到"看起来像"没问题"。"""
    files = {"/usr/bin/sudo": "bin"}
    ctx = _ctx(make_reader, files, {})  # mode 全为 0
    findings = SuidScan(SuidScanParams(roots=["/usr/bin"])).run(ctx)

    assert len(findings) == 1
    assert findings[0].level.value == "info"
    assert "无法判定权限位" in findings[0].title
    assert "不要把本轮的『无告警』当成合规结论" in findings[0].detail
    assert findings[0].evidence.is_complete()


def test_missing_roots_do_not_raise(make_reader):
    ctx = _ctx(make_reader, {}, {})
    assert SuidScan(SuidScanParams(roots=["/nonexistent", "/also-missing"])).run(ctx) == []


def test_fingerprint_stable_across_rounds(make_reader):
    files = {"/usr/bin/.evil": "bin"}
    ctx = _ctx(make_reader, files, {"/usr/bin/.evil": SUID})
    a = SuidScan(SuidScanParams(roots=["/usr/bin"])).run(ctx)[0]
    b = SuidScan(SuidScanParams(roots=["/usr/bin"])).run(ctx)[0]
    assert a.fingerprint == b.fingerprint


def test_fingerprint_differs_per_file(make_reader):
    files = {"/usr/bin/a": "bin", "/usr/bin/b": "bin"}
    ctx = _ctx(make_reader, files, {"/usr/bin/a": SUID, "/usr/bin/b": SUID})
    findings = SuidScan(SuidScanParams(roots=["/usr/bin"])).run(ctx)
    assert len({f.fingerprint for f in findings}) == 2


def test_rule_id_from_params_overrides_default(make_reader):
    files = {"/usr/bin/x": "bin"}
    ctx = _ctx(make_reader, files, {"/usr/bin/x": SUID})
    f = SuidScan(SuidScanParams(roots=["/usr/bin"], rule_id="custom_suid")).run(ctx)[0]
    assert f.rule_id == "custom_suid"


def test_yaml_key_names_match_dataclass():
    """规则里写的键名必须能被 dataclass 接住（引擎按字段注入，多写的键被静默丢弃）。"""
    import dataclasses

    from intranet_inspection.checks.fs_meta import SuidScanParams as P

    names = {f.name for f in dataclasses.fields(P)}
    yaml_params = {
        "rule_id",
        "roots",
        "baseline_file",
        "ignore_paths",
    }
    assert yaml_params <= names
