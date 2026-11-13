"""perm_scan：敏感路径权限过宽。

重点锁三条容易搞错的行为：
1. **只看 ``0o777`` 段** —— 粘滞位（``0o1000``）不该被算成"超出 755"
2. **目录自身也要判** —— ``/etc`` 被改成 777 比某个文件 666 严重得多
3. **mode 未知要出 INFO** —— 快照回放读不到权限位时不能静默给"合规"
"""

from __future__ import annotations

from intranet_inspection.context import Context
from intranet_inspection.checks.fs_meta import PermScan, PermScanParams


def _ctx(make_reader, files, modes):
    return Context(reader=make_reader(files, modes), dry_run=True)


def test_world_writable_file_is_high(make_reader):
    ctx = _ctx(make_reader, {"/etc/passwd": "root:x:0:0::/root:/bin/bash"}, {"/etc/passwd": 0o666})
    findings = PermScan(PermScanParams(paths=["/etc/passwd"])).run(ctx)

    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "world_writable_sensitive"
    assert f.level.value == "high"
    assert "所有用户" in f.detail
    assert f.evidence.is_complete()
    assert "666" in f.evidence.config_ref


def test_group_writable_file_is_medium(make_reader):
    ctx = _ctx(make_reader, {"/etc/passwd": "x"}, {"/etc/passwd": 0o664})
    findings = PermScan(PermScanParams(paths=["/etc/passwd"])).run(ctx)
    assert [f.level.value for f in findings] == ["medium"]
    assert "同组用户" in findings[0].detail


def test_standard_0644_passes(make_reader):
    ctx = _ctx(make_reader, {"/etc/passwd": "x"}, {"/etc/passwd": 0o644})
    assert PermScan(PermScanParams(paths=["/etc/passwd"])).run(ctx) == []


def test_shadow_0640_passes(make_reader):
    ctx = _ctx(make_reader, {"/etc/shadow": "x"}, {"/etc/shadow": 0o640})
    assert PermScan(PermScanParams(paths=["/etc/shadow"])).run(ctx) == []


def test_sticky_bit_is_not_treated_as_excess(make_reader):
    """``/tmp`` 的 0o1777 有粘滞位；只比 777 段，所以 0o1755 必须合规。"""
    ctx = _ctx(make_reader, {"/var/spool/cron": "x"}, {"/var/spool/cron": 0o1755})
    assert PermScan(PermScanParams(paths=["/var/spool/cron"])).run(ctx) == []


def test_directory_itself_is_checked(make_reader):
    ctx = _ctx(make_reader, {"/etc": ""}, {"/etc": 0o777})
    findings = PermScan(PermScanParams(paths=["/etc"])).run(ctx)
    assert [f.subject for f in findings] == ["/etc"]


def test_children_are_checked(make_reader):
    files = {"/etc/passwd": "x", "/etc/ssh/sshd_config": "x"}
    modes = {"/etc/passwd": 0o777, "/etc/ssh/sshd_config": 0o600}
    ctx = _ctx(make_reader, files, modes)
    findings = PermScan(PermScanParams(paths=["/etc"])).run(ctx)
    assert [f.subject for f in findings] == ["/etc/passwd"]


def test_unknown_mode_yields_info_not_silent_pass(make_reader):
    ctx = _ctx(make_reader, {"/etc/passwd": "x"}, {})
    findings = PermScan(PermScanParams(paths=["/etc/passwd"])).run(ctx)
    assert [f.level.value for f in findings] == ["info"]
    assert "无法判定权限位" in findings[0].title


def test_missing_paths_do_not_raise(make_reader):
    ctx = _ctx(make_reader, {}, {})
    assert PermScan(PermScanParams(paths=["/nonexistent/a", "/nonexistent/b"])).run(ctx) == []


def test_duplicate_paths_reported_once(make_reader):
    ctx = _ctx(make_reader, {"/etc/passwd": "x"}, {"/etc/passwd": 0o666})
    findings = PermScan(PermScanParams(paths=["/etc/passwd", "/etc/passwd"])).run(ctx)
    assert len(findings) == 1


def test_fingerprint_stable_and_distinct(make_reader):
    files = {"/etc/a": "x", "/etc/b": "x"}
    modes = {"/etc/a": 0o666, "/etc/b": 0o777}
    ctx = _ctx(make_reader, files, modes)
    first = PermScan(PermScanParams(paths=["/etc/a", "/etc/b"])).run(ctx)
    second = PermScan(PermScanParams(paths=["/etc/b", "/etc/a"])).run(ctx)  # 顺序反过来

    assert {f.subject: f.fingerprint for f in first} == {f.subject: f.fingerprint for f in second}
    assert len({f.fingerprint for f in first}) == 2


def test_custom_max_mode(make_reader):
    ctx = _ctx(make_reader, {"/etc/shadow": "x"}, {"/etc/shadow": 0o640})
    strict = PermScan(PermScanParams(paths=["/etc/shadow"], max_mode=0o600)).run(ctx)
    assert [f.subject for f in strict] == ["/etc/shadow"]


def test_rule_id_override(make_reader):
    ctx = _ctx(make_reader, {"/etc/passwd": "x"}, {"/etc/passwd": 0o666})
    f = PermScan(PermScanParams(paths=["/etc/passwd"], rule_id="custom_perm")).run(ctx)[0]
    assert f.rule_id == "custom_perm"


# ------------------------------------------------------------------ 权限值解析


def test_coerce_mode_accepts_yaml_string_forms():
    """``0o755`` 在 PyYAML 里是**字符串**；``0755`` 被解析成 493；字符串形态一律按八进制。"""
    from intranet_inspection.checks.fs_meta import coerce_mode

    assert coerce_mode("0o755") == 0o755
    assert coerce_mode("0755") == 0o755
    assert coerce_mode("755") == 0o755
    assert coerce_mode(493) == 0o755  # YAML 1.1 把 0755 解析成这个值
    assert coerce_mode("0x1ED") == 0o755
    assert coerce_mode(0o600) == 0o600


def test_coerce_mode_rejects_ambiguous_integer():
    """``755`` 这种整数不猜：猜错会让权限策略静默变松或变紧。"""
    import pytest

    from intranet_inspection.checks.fs_meta import coerce_mode

    with pytest.raises(ValueError, match="有歧义"):
        coerce_mode(755)
    with pytest.raises(ValueError, match="超出范围"):
        coerce_mode(99999)


def test_coerce_mode_rejects_garbage():
    import pytest

    from intranet_inspection.checks.fs_meta import coerce_mode

    with pytest.raises(ValueError):
        coerce_mode("rwxr-xr-x")
    with pytest.raises(ValueError):
        coerce_mode(True)


def test_string_max_mode_does_not_crash(make_reader):
    """回归：YAML 传来字符串 max_mode 时曾经直接 TypeError。"""
    ctx = _ctx(make_reader, {"/etc/passwd": "x"}, {"/etc/passwd": 0o666})
    findings = PermScan(PermScanParams(paths=["/etc/passwd"], max_mode="0o755")).run(ctx)
    assert [f.subject for f in findings] == ["/etc/passwd"]
