"""33 条基线路径的展开（A 于 11-08 给出的真实配置）。

A 的清单里混了三种写法，加上我原来那七条，一共 33 条：
- 普通文件：`/etc/passwd`、`/etc/ld.so.preload`
- 目录（要递归）：`/etc/ssh`、`/etc/pam.d`、`/etc/cron.d`
- 通配符：`/home/*/.ssh/authorized_keys`、`/etc/crontab`（可能不存在）

三种都得能展开，且不存在的要静默跳过、记进 missing_roots。
"""

from __future__ import annotations

import pytest

from intranet_inspection.checks.baseline import build_baseline, collect_paths
from intranet_inspection.reader import FileReader


def _write(path, text="x\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


@pytest.fixture
def distro_tree(tmp_path):
    _write(tmp_path / "etc" / "passwd", "root:x:0:0\n")
    _write(tmp_path / "etc" / "ld.so.preload", "/usr/lib/libx.so\n")
    _write(tmp_path / "etc" / "ssh" / "sshd_config", "Port 22\n")
    _write(tmp_path / "etc" / "ssh" / "ssh_config", "Host *\n")
    _write(tmp_path / "etc" / "pam.d" / "common-auth", "auth required pam_unix.so\n")
    _write(tmp_path / "etc" / "cron.d" / "backup", "0 3 * * * root /usr/bin/backup\n")
    _write(tmp_path / "home" / "qfbsz" / ".ssh" / "authorized_keys", "ssh-ed25519 AAAA qfbsz\n")
    _write(tmp_path / "home" / "root" / ".ssh" / "authorized_keys", "ssh-rsa BBBB root\n")
    return tmp_path


def test_glob_authorized_keys_expands_per_user(distro_tree):
    reader = FileReader(root=distro_tree)
    paths = collect_paths(reader, ["home/*/.ssh/authorized_keys"])
    assert paths == ["home/qfbsz/.ssh/authorized_keys", "home/root/.ssh/authorized_keys"]


def test_directory_roots_are_recursive(distro_tree):
    paths = collect_paths(FileReader(root=distro_tree), ["etc/ssh", "etc/pam.d", "etc/cron.d"])
    assert "etc/ssh/sshd_config" in paths and "etc/ssh/ssh_config" in paths
    assert "etc/pam.d/common-auth" in paths
    assert "etc/cron.d/backup" in paths


def test_single_file_root(distro_tree):
    paths = collect_paths(FileReader(root=distro_tree), ["etc/ld.so.preload"])
    assert paths == ["etc/ld.so.preload"]


def test_missing_paths_are_skipped_and_recorded(distro_tree):
    """Ubuntu 22.04 没有 /etc/rc.local；容器里没有 /etc/crontab —— 跳过但留痕。"""
    roots = ["etc/passwd", "etc/rc.local", "etc/crontab", "var/spool/cron"]
    baseline = build_baseline(FileReader(root=distro_tree), roots)

    assert list(baseline.entries) == ["etc/passwd"]
    assert sorted(baseline.missing_roots) == ["etc/crontab", "etc/rc.local", "var/spool/cron"]


def test_full_33_path_style_config_does_not_raise(distro_tree):
    """把 A 的清单风格整体跑一遍：混合写法 + 大量缺失，不能抛异常。"""
    roots = [
        "etc/passwd", "etc/shadow", "etc/group", "etc/sudoers", "etc/ssh", "etc/cron.d",
        "etc/crontab", "etc/ld.so.preload", "etc/pam.d", "home/*/.ssh/authorized_keys",
        "etc/rc.local", "var/spool/cron", "usr/bin", "usr/sbin",
    ]
    baseline = build_baseline(FileReader(root=distro_tree), roots)

    assert "etc/passwd" in baseline.entries
    assert "etc/ld.so.preload" in baseline.entries
    assert "home/qfbsz/.ssh/authorized_keys" in baseline.entries
    assert "etc/rc.local" in baseline.missing_roots
    # 缺失路径不产生告警条目，也不影响已采到的文件
    assert len(baseline.entries) >= 6


def test_glob_with_no_match_recorded_as_missing(distro_tree):
    """`/home/*/.ssh/authorized_keys` 一条都没匹配到时，要能被看出来（而不是悄悄当 0 个文件）。"""
    baseline = build_baseline(FileReader(root=distro_tree), ["nohome/*/.ssh/authorized_keys"])
    assert baseline.entries == {}
    assert baseline.missing_roots == ["nohome/*/.ssh/authorized_keys"]
