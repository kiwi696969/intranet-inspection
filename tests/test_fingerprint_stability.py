"""指纹稳定性回归测试（去重能不能生效，全看这几条）。

**背景（2026-11-08，A 发现的真实缺陷）**：早期实现的指纹把
``evidence.summary()`` 算进去了，而 ``summary`` 里带 ``文件:行号``。日志每天增长，
行号从 1221 变 1450，同一个问题第二天就被当成新问题 —— 去重与冷静期全失效。

修法不是"把证据全丢掉"，而是**只把稳定部分算进身份**：
位置（行号）是证据，不是身份；哈希值每次内容变化就会变，也不是身份。

这份文件把四类"该稳定"与四类"该区分"的行为都钉死，防止有人图省事改回 summary。
"""

from __future__ import annotations

import pytest

from intranet_inspection.models import Evidence, Finding, Severity


def make_finding(
    *,
    rule_id: str = "ssh_brute_force",
    subject: str = "192.168.96.1",
    locations: list[str] | None = None,
    raw_lines: list[str] | None = None,
    hash_diff: str | None = None,
    config_ref: str | None = None,
) -> Finding:
    evidence = Evidence(
        raw_lines=raw_lines if raw_lines is not None else ["Failed password for invalid user admin"],
        locations=locations if locations is not None else ["/var/log/auth.log:1221"],
        reproduce="grep -n 'Failed password' /var/log/auth.log",
        hash_diff=hash_diff,
        config_ref=config_ref,
    )
    return Finding(
        rule_id=rule_id,
        level=Severity.HIGH,
        title="t",
        subject=subject,
        evidence=evidence,
    )


# --------------------------------------------------- 该稳定的：位置变化不影响身份


def test_line_number_growth_keeps_fingerprint():
    """A 抓到的缺陷本身：日志增长导致行号变化，指纹必须不变。"""
    first = make_finding(locations=["/var/log/auth.log:1221"])
    later = make_finding(locations=["/var/log/auth.log:1450"])
    assert first.fingerprint == later.fingerprint


def test_line_range_suffix_keeps_fingerprint():
    """多行合并后的 locator 可能是行号区间（`file:12-15`），同样要归一。"""
    assert (
        make_finding(locations=["/var/log/app.log:12-15"]).fingerprint
        == make_finding(locations=["/var/log/app.log:900-903"]).fingerprint
    )


def test_gz_archive_locator_normalized():
    """归档日志的 locator（`access.log.2.gz:37`）也要剥掉行号。"""
    assert (
        make_finding(locations=["/var/log/nginx/access.log.2.gz:37"]).fingerprint
        == make_finding(locations=["/var/log/nginx/access.log.2.gz:812"]).fingerprint
    )


def test_windows_drive_letter_not_stripped():
    """`C:\\...\\a.log:12` 只能剥 `:12`，不能把盘符的冒号当行号；分隔符归一成正斜杠。"""
    token = make_finding(locations=[r"C:\log\auth.log:12"]).evidence.stable_token()
    assert token == "C:/log/auth.log"


def test_hash_diff_change_keeps_fingerprint():
    """文件被改两次（hash_diff 不同）仍是同一个问题：同一文件被篡改。

    A 当时判断"hash 类上成立"其实不成立 —— 只要内容再变一次，hash_diff 就变，
    指纹照样漂移。这条测试覆盖的就是那个盲区。
    """
    once = make_finding(rule_id="file_integrity", subject="/etc/ssh/sshd_config",
                        locations=["/etc/ssh/sshd_config"], hash_diff="aaa -> bbb")
    twice = make_finding(rule_id="file_integrity", subject="/etc/ssh/sshd_config",
                         locations=["/etc/ssh/sshd_config"], hash_diff="bbb -> ccc")
    assert once.fingerprint == twice.fingerprint


def test_raw_lines_change_keeps_fingerprint():
    """原始行里带时间戳/端口/随机串，不应该影响身份。"""
    a = make_finding(raw_lines=["Nov  8 13:21:02 sshd[2048]: Failed password ... port 51234"])
    b = make_finding(raw_lines=["Nov  9 08:01:55 sshd[3111]: Failed password ... port 60122"])
    assert a.fingerprint == b.fingerprint


def test_reproduce_command_change_keeps_fingerprint():
    a = make_finding()
    b = make_finding()
    object.__setattr__(b.evidence, "reproduce", "zcat /var/log/auth.log.1.gz | grep -n 'Failed'")
    assert a.fingerprint == b.fingerprint


# --------------------------------------------------- 该区分的：不同问题不能撞车


def test_different_subject_differs():
    """不同攻击源必须是两条问题 —— 合并了就漏报。"""
    assert make_finding(subject="192.168.96.1").fingerprint != make_finding(subject="203.0.113.45").fingerprint


def test_different_rule_differs():
    assert make_finding(rule_id="ssh_brute_force").fingerprint != make_finding(rule_id="ssh_root_login").fingerprint


def test_different_file_differs():
    """不同文件的同一规则命中，不能合成一条（这正是"只留 rule_id+subject"会丢的能力）。"""
    a = make_finding(rule_id="file_integrity", subject="cfg", locations=["/etc/a.conf"], hash_diff="x -> y")
    b = make_finding(rule_id="file_integrity", subject="cfg", locations=["/etc/b.conf"], hash_diff="x -> y")
    assert a.fingerprint != b.fingerprint


def test_different_config_ref_differs():
    """同一文件的两个不同配置项被改，是两处问题。"""
    a = make_finding(rule_id="sshd_weak_config", subject="sshd", locations=["/etc/ssh/sshd_config"],
                     config_ref="sshd_config:PermitRootLogin")
    b = make_finding(rule_id="sshd_weak_config", subject="sshd", locations=["/etc/ssh/sshd_config"],
                     config_ref="sshd_config:PermitEmptyPasswords")
    assert a.fingerprint != b.fingerprint


# ------------------------------------------------- 展示与身份分离、接口一致性


def test_summary_still_keeps_position_for_humans():
    """`summary()` 是给人看的，行号与哈希值必须保留；只有指纹用稳定身份。"""
    finding = make_finding(locations=["/var/log/auth.log:1221"], hash_diff="aaa -> bbb")
    assert ":1221" in finding.evidence.summary()
    assert "aaa -> bbb" in finding.evidence.summary()
    assert ":1221" not in finding.evidence.stable_token()
    assert "aaa" not in finding.evidence.stable_token()


def test_multiple_locations_deduplicated_in_token():
    token = make_finding(
        locations=["/var/log/auth.log:10", "/var/log/auth.log:22", "/var/log/auth.log:31"]
    ).evidence.stable_token()
    assert token == "/var/log/auth.log"


def test_fingerprint_length_and_shape():
    fp = make_finding().fingerprint
    assert len(fp) == 16 and all(ch in "0123456789abcdef" for ch in fp)


def test_to_dict_uses_same_fingerprint():
    finding = make_finding()
    assert finding.to_dict()["fingerprint"] == finding.fingerprint


@pytest.mark.parametrize("locator", ["/var/log/auth.log:1", "/var/log/auth.log:999999"])
def test_extreme_line_numbers_equivalent(locator):
    assert make_finding(locations=[locator]).fingerprint == make_finding(locations=["/var/log/auth.log:42"]).fingerprint


# ------------------------------- 残留缺陷（A 于 11-08 实测发现的三条）


def test_location_order_does_not_matter():
    """`locations` 的顺序取决于命中顺序（日志追加、并发巡检都会变）。

    顺序不同不等于问题不同 —— 早期实现按原样 join，指纹会跟着顺序漂。
    """
    a = make_finding(locations=["/etc/a.conf:10", "/etc/b.conf:20"])
    b = make_finding(locations=["/etc/b.conf:20", "/etc/a.conf:10"])
    assert a.fingerprint == b.fingerprint


def test_more_than_three_locations_not_truncated():
    """早期只取前 3 条路径，第 4 个文件的差异被忽略 → 两个不同问题撞同一指纹。"""
    a = make_finding(locations=[f"/etc/f{i}:1" for i in range(4)])
    b = make_finding(locations=[f"/etc/f{i}:1" for i in range(3)] + ["/etc/other:1"])
    assert a.fingerprint != b.fingerprint


def test_backslash_and_slash_are_same_path():
    """同一个文件在 Windows 写法与 POSIX 写法下必须是同一身份。"""
    win = make_finding(locations=[r"C:/log/auth.log:12"])
    posix = make_finding(locations=["C:/log/auth.log:12"])
    assert win.fingerprint == posix.fingerprint


def test_case_is_preserved_because_linux_is_case_sensitive():
    """大小写**不**归一：`/etc/A.conf` 与 `/etc/a.conf` 在 Linux 上是两个文件。"""
    upper = make_finding(locations=["/etc/A.conf:1"])
    lower = make_finding(locations=["/etc/a.conf:1"])
    assert upper.fingerprint != lower.fingerprint


def test_many_locations_bounded_and_stable():
    """路径很多时 token 不能无限长，但仍要随内容变化（不因压缩而碰撞）。"""
    many = [f"/etc/f{i}:1" for i in range(30)]
    token = make_finding(locations=many).evidence.stable_token()
    assert token.startswith("#30:") and len(token) < 40

    changed = [f"/etc/f{i}:1" for i in range(29)] + ["/etc/extra:1"]
    assert make_finding(locations=many).fingerprint != make_finding(locations=changed).fingerprint


def test_token_order_stable_after_shuffle():
    locs = ["/var/log/b.log:9", "/var/log/a.log:1", "/etc/c.conf:3"]
    token = make_finding(locations=locs).evidence.stable_token()
    import random

    shuffled = locs[:]
    random.Random(7).shuffle(shuffled)
    assert make_finding(locations=shuffled).evidence.stable_token() == token


# ------------------------------- 残留缺陷（A 于 11-08 实测发现的三条）


def test_location_order_does_not_matter():
    """`locations` 的顺序取决于命中顺序（日志追加、并发巡检都会变）。

    顺序不同不等于问题不同 —— 早期实现按原样 join，指纹会跟着顺序漂。
    """
    a = make_finding(locations=["/etc/a.conf:10", "/etc/b.conf:20"])
    b = make_finding(locations=["/etc/b.conf:20", "/etc/a.conf:10"])
    assert a.fingerprint == b.fingerprint


def test_more_than_three_locations_not_truncated():
    """早期只取前 3 条路径，第 4 个文件的差异被忽略 → 两个不同问题撞同一指纹。"""
    a = make_finding(locations=[f"/etc/f{i}:1" for i in range(4)])
    b = make_finding(locations=[f"/etc/f{i}:1" for i in range(3)] + ["/etc/other:1"])
    assert a.fingerprint != b.fingerprint


def test_backslash_and_slash_are_same_path():
    """同一个文件在 Windows 写法与 POSIX 写法下必须是同一身份。"""
    win = make_finding(locations=[r"C:\log\auth.log:12"])
    posix = make_finding(locations=["C:/log/auth.log:12"])
    assert win.fingerprint == posix.fingerprint


def test_case_is_preserved_because_linux_is_case_sensitive():
    """大小写**不**归一：`/etc/A.conf` 与 `/etc/a.conf` 在 Linux 上是两个文件。"""
    upper = make_finding(locations=["/etc/A.conf:1"])
    lower = make_finding(locations=["/etc/a.conf:1"])
    assert upper.fingerprint != lower.fingerprint


def test_many_locations_bounded_and_stable():
    """路径很多时 token 不能无限长，但仍要随内容变化（不因压缩而碰撞）。"""
    many = [f"/etc/f{i}:1" for i in range(30)]
    token = make_finding(locations=many).evidence.stable_token()
    assert token.startswith("#30:") and len(token) < 40

    changed = [f"/etc/f{i}:1" for i in range(29)] + ["/etc/extra:1"]
    assert make_finding(locations=many).fingerprint != make_finding(locations=changed).fingerprint


def test_token_order_stable_after_shuffle():
    locs = ["/var/log/b.log:9", "/var/log/a.log:1", "/etc/c.conf:3"]
    token = make_finding(locations=locs).evidence.stable_token()
    import random

    shuffled = locs[:]
    random.Random(7).shuffle(shuffled)
    assert make_finding(locations=shuffled).evidence.stable_token() == token
