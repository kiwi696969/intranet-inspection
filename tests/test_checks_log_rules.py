"""日志类检查项测试（ssh_brute_force / log_pattern）。

期望值全部对 `tests/fixtures/README.md` 写的那份答案：同一份样本，
预处理给出的数字必须能直接喂出"该触发的触发、该静默的静默"。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from intranet_inspection.checks.log_rules import (
    LogPattern,
    LogPatternParams,
    SshBruteForce,
    SshBruteForceParams,
)
from intranet_inspection.context import Context
from intranet_inspection.preprocess import Preprocessor
from intranet_inspection.reader import FileReader, LogSource

FIXTURES = Path(__file__).parent / "fixtures" / "logs"


def _events(fixture: str, fmt: str = "syslog", name: str = "auth"):
    source = LogSource(name=name, candidates=(str(FIXTURES / fixture),), fmt=fmt)
    return list(Preprocessor().iter_events(FileReader(), source))


def _ctx(events):
    return Context(reader=FileReader(), extras={"events": events})


# --------------------------------------------------------------- 暴力破解


def test_brute_force_hits_with_success_upgrade():
    """样本答案：192.168.96.1 失败 13 次（阈值 10）+ 第 17 行 Accepted → 触发且升级。"""
    findings = SshBruteForce(SshBruteForceParams()).run(_ctx(_events("auth_ubuntu24.log")))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.subject == "192.168.96.1"
    assert "13" in finding.title
    assert "失败后成功登录" in finding.title
    assert finding.level.value == "high"
    assert "阈值 10 次" in finding.detail
    assert "root" in finding.detail


def test_brute_force_ignores_below_threshold():
    """样本答案：203.0.113.45 失败 3 次 → 不触发（这条是最重要的对照组）。"""
    findings = SshBruteForce(SshBruteForceParams()).run(_ctx(_events("auth_ubuntu24.log")))
    assert all(f.subject != "203.0.113.45" for f in findings)


def test_brute_force_aggregates_per_ip_not_per_line():
    """13 次失败是**一次攻击**，不是 13 个问题。"""
    findings = SshBruteForce(SshBruteForceParams()).run(_ctx(_events("auth_ubuntu24.log")))
    assert len(findings) == 1


def test_brute_force_centos_sample():
    findings = SshBruteForce(SshBruteForceParams()).run(_ctx(_events("auth_centos7_secure.log")))
    assert len(findings) == 1 and findings[0].subject == "192.168.96.1"
    assert "11" in findings[0].title


def test_brute_force_respects_window():
    """窗口是"最近 N 分钟回看"，不是"整份日志"。

    样本里 192.168.96.1 的 13 次失败跨度约 84 秒（05:21:02–05:22:26）：
    - 窗口 5 分钟 → 13 次全在窗内 → 命中
    - 窗口 1 分钟 → 只切到最后 8 条左右 → **不命中**（这正是窗口生效的证明）
    - 窗口 0 → 不限窗口 → 命中
    """
    events = _events("auth_ubuntu24.log")
    assert len(SshBruteForce(SshBruteForceParams(window_minutes=5)).run(_ctx(events))) == 1
    assert SshBruteForce(SshBruteForceParams(window_minutes=1)).run(_ctx(events)) == []
    assert len(SshBruteForce(SshBruteForceParams(window_minutes=0)).run(_ctx(events))) == 1


def test_brute_force_ignore_users():
    """`ignore_users` 用来排除正常高频账号（如 CI 机器人）。"""
    params = SshBruteForceParams(ignore_users=["admin", "test", "oracle", "postgres", "root", "msfadmin", "qfbsz"])
    assert SshBruteForce(params).run(_ctx(_events("auth_ubuntu24.log"))) == []


def test_brute_force_no_events():
    assert SshBruteForce().run(_ctx([])) == []


# ------------------------------------------------------------- 通用正则规则


def test_log_pattern_root_login():
    """ssh_root_login：命中 1 条 medium。"""
    params = LogPatternParams(
        rule_id="ssh_root_login",
        pattern=r"Accepted \S+ for root from (?P<ip>\S+)",
        group_by="ip",
        level="medium",
    )
    findings = LogPattern(params).run(_ctx(_events("auth_ubuntu24.log")))
    assert len(findings) == 1
    assert findings[0].rule_id == "ssh_root_login"
    assert findings[0].level.value == "medium"


def test_log_pattern_sudo_failure_below_threshold():
    """sudo_failure：3 次，阈值 5 → 不触发（家族对照组）。"""
    params = LogPatternParams(
        rule_id="sudo_failure",
        pattern=r"authentication failure",
        group_by="user",
        threshold=5,
        window_minutes=10,
        level="low",
    )
    assert LogPattern(params).run(_ctx(_events("auth_ubuntu24.log"))) == []


def test_log_pattern_sudo_failure_above_threshold():
    params = LogPatternParams(pattern=r"authentication failure", group_by="user", threshold=2, level="low")
    findings = LogPattern(params).run(_ctx(_events("auth_ubuntu24.log")))
    assert findings and all(f.level.value == "low" for f in findings)


def test_log_pattern_invalid_regex_is_ignored_not_crashed():
    """配置里正则写错不该让整轮巡检崩掉（schema 层会拦，但这里是最后一道）。"""
    params = LogPatternParams(pattern="([unclosed", group_by="ip")
    assert LogPattern(params).run(_ctx(_events("auth_ubuntu24.log"))) == []


def test_log_pattern_empty_pattern():
    assert LogPattern(LogPatternParams()).run(_ctx(_events("auth_ubuntu24.log"))) == []


# --------------------------------------------------------- 契约级不变量


@pytest.mark.parametrize("fixture", ["auth_ubuntu24.log", "auth_centos7_secure.log"])
def test_every_finding_has_evidence(fixture):
    """铁律 2：没有证据的告警不允许产生。"""
    findings = SshBruteForce().run(_ctx(_events(fixture)))
    assert findings
    for finding in findings:
        assert finding.evidence.raw_lines
        assert finding.evidence.locations
        assert finding.evidence.reproduce.startswith("grep")
        assert finding.evidence.is_complete()


def test_fingerprint_stable_across_line_shift():
    """同一 IP 的告警，行号变化后指纹必须一致（配合 stable_token）。"""
    events = _events("auth_ubuntu24.log")
    first = SshBruteForce().run(_ctx(events))[0]

    # 只挪行号（尾部 `:<数字>`）：Windows 路径里的盘符冒号不能被误伤
    shifted = [
        e.__class__(ts=e.ts, source=e.source, host=e.host, fields=e.fields, raw=e.raw,
                    locator=re.sub(r":(\d+)$", r":9\1", e.locator))
        for e in events
    ]
    second = SshBruteForce().run(_ctx(shifted))[0]
    assert first.fingerprint == second.fingerprint


def test_source_mismatch_is_loud_not_silent():
    """配置里 `source` 写错时必须报错，不能静默返回 0 条。

    静默 0 条会让"巡检 0 条高危"变成假阴性 —— 这是这个系统最危险的失败模式，
    比抛异常严重得多（异常至少会被看见）。
    """
    events = _events("auth_ubuntu24.log", name="auth_log")  # 事件挂在 auth_log 上
    with pytest.raises(KeyError, match="source"):
        SshBruteForce(SshBruteForceParams(source="auth")).run(_ctx(events))


def test_empty_event_preset_does_not_raise():
    """一份日志都没读到（例如权限不足）时不该报错，那是 missing 不是 misconfig。"""
    assert SshBruteForce(SshBruteForceParams(source="auth")).run(_ctx([])) == []


def test_evidence_records_total_and_shown_lines():
    """证据截断必须留下**分母**：报告要写「显示 5/37 行」，只写 5 行读不出截了多少。

    只记"截断过"（布尔）不够 —— 截了 32 行还是 1 行，正是会不会漏掉关键行的分界。
    """
    from intranet_inspection.checks._common import evidence_from_events

    events = _events("auth_ubuntu24.log")
    assert len(events) > 5, "样本需要足够多的命中行才能验截断"

    ev = evidence_from_events(events, reproduce="grep -n x /var/log/auth.log")
    assert len(ev.raw_lines) == 5
    assert ev.raw_lines_shown == 5
    assert ev.raw_lines_total == len(events) > 5


def test_evidence_line_counts_survive_state_roundtrip():
    """计数要能进状态库再读回来，否则报告层拿到的永远是 None。"""
    from intranet_inspection.engine.state import finding_from_dict
    from intranet_inspection.models import Evidence, Finding, Severity

    finding = Finding(
        rule_id="ssh_root_login",
        level=Severity.HIGH,
        title="root 直登",
        subject="192.168.96.1",
        evidence=Evidence(
            raw_lines=["a", "b"],
            locations=["/var/log/auth.log:1", "/var/log/auth.log:2"],
            reproduce="grep -n x /var/log/auth.log",
            raw_lines_total=37,
            raw_lines_shown=2,
        ),
    )
    back = finding_from_dict(finding.to_dict())
    assert back.evidence.raw_lines_total == 37
    assert back.evidence.raw_lines_shown == 2
    assert back.fingerprint == finding.fingerprint
