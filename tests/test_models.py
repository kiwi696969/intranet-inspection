"""数据模型契约测试 —— 对应 docs/contract.md 第二节。

这些用例是"契约可执行化"：文档里写的规则，这里能跑失败。
契约改动时，先改这里，再改实现。
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from intranet_inspection.models import Event, Evidence, Finding, Severity, Snapshot

TS = datetime(2026, 11, 4, 10, 0, tzinfo=timezone.utc)


def make_event(**over):
    kw = dict(
        ts=TS,
        source="auth",
        raw="Failed password for root from 192.168.96.128",
        locator="/var/log/auth.log:1221",
    )
    kw.update(over)
    return Event(**kw)


def make_evidence(**over):
    kw = dict(
        raw_lines=["Failed password for root"],
        locations=["/var/log/auth.log:1221"],
        reproduce='grep -n "Failed password" /var/log/auth.log',
    )
    kw.update(over)
    return Evidence(**kw)


def make_finding(**over):
    kw = dict(
        rule_id="ssh_brute_force",
        level=Severity.HIGH,
        title="SSH 爆破",
        subject="192.168.96.128",
        evidence=make_evidence(),
    )
    kw.update(over)
    return Finding(**kw)


class TestEvent:
    def test_minimal_event_ok(self):
        e = make_event()
        assert e.host == "localhost"
        assert e.fields == {}

    def test_missing_locator_rejected(self):
        """证据链依赖 locator 定位原始行，缺了就不可复现。"""
        with pytest.raises(ValueError, match="locator"):
            make_event(locator="")

    def test_missing_raw_rejected(self):
        with pytest.raises(ValueError, match="raw"):
            make_event(raw="")

    def test_event_is_frozen(self):
        e = make_event()
        with pytest.raises(Exception):
            e.raw = "tampered"  # type: ignore[misc]


class TestEvidence:
    def test_locations_only_is_incomplete(self):
        """只有位置、没有证明，等于空口断言。"""
        assert not Evidence(locations=["/etc/passwd:1"]).is_complete()

    def test_raw_lines_suffices(self):
        assert Evidence(locations=["a:1"], raw_lines=["x"]).is_complete()

    def test_hash_diff_suffices(self):
        assert Evidence(locations=["a:1"], hash_diff="abc -> def").is_complete()

    def test_config_ref_suffices(self):
        assert Evidence(locations=["a:1"], config_ref="sshd_config:38").is_complete()

    def test_missing_locations_is_incomplete(self):
        assert not Evidence(raw_lines=["x"]).is_complete()

    def test_summary_joins_parts(self):
        ev = Evidence(locations=["a:1", "b:2"], hash_diff="x->y")
        assert ev.summary() == "a:1|b:2|x->y"


class TestFinding:
    def test_incomplete_evidence_rejected(self):
        """铁律 2：无证据不告警，必须在构造时就拦住。"""
        with pytest.raises(ValueError, match="证据不完整"):
            make_finding(evidence=Evidence(locations=["a:1"]))

    def test_string_level_rejected(self):
        """level 传字符串是最常见的误用，必须在构造时报错而非 to_dict 时崩。"""
        with pytest.raises(ValueError, match="Severity"):
            make_finding(level="high")

    def test_fingerprint_stable_across_time(self):
        """同一问题重复出现，指纹必须一致，否则去重失效。"""
        a = make_finding()
        b = make_finding()
        b.found_at = datetime(2026, 12, 1, tzinfo=timezone.utc)
        assert a.fingerprint == b.fingerprint

    def test_fingerprint_changes_with_subject(self):
        a = make_finding(subject="192.168.96.128")
        b = make_finding(subject="192.168.96.129")
        assert a.fingerprint != b.fingerprint

    def test_fingerprint_changes_with_rule(self):
        a = make_finding(rule_id="ssh_brute_force")
        b = make_finding(rule_id="suid_unexpected")
        assert a.fingerprint != b.fingerprint

    def test_fingerprint_ignores_evidence_location(self):
        """回归：行号变化不得影响指纹。

        日志天天增长，同一攻击明天出现在 1450 行、今天在 1221 行。
        历史上 evidence.summary() 含行号被算进指纹，导致同一问题每天
        指纹都不同，冷静期去重完全失效（实测 64701bc6 → ee768a08）。
        """
        a = make_finding()
        a.evidence.locations = ["/var/log/auth.log:1221"]
        b = make_finding()
        b.evidence.locations = ["/var/log/auth.log:1450"]
        assert a.fingerprint == b.fingerprint

    def test_fingerprint_ignores_hash_diff(self):
        """哈希差异是证据，不是身份：同一文件再次被改仍是同一个问题。"""
        a = make_finding()
        a.evidence.hash_diff = "aaa -> bbb"
        b = make_finding()
        b.evidence.hash_diff = "bbb -> ccc"
        assert a.fingerprint == b.fingerprint

    def test_fingerprint_changes_with_host(self):
        """多主机巡检：同一规则、同一对象、不同主机必须是两条告警。"""
        a = make_finding(host="192.168.96.129")
        b = make_finding(host="192.168.96.130")
        assert a.fingerprint != b.fingerprint

    def test_host_defaults_to_localhost(self):
        assert make_finding().host == "localhost"

    def test_fingerprint_is_16_hex(self):
        fp = make_finding().fingerprint
        assert len(fp) == 16
        assert all(c in "0123456789abcdef" for c in fp)

    def test_to_dict_shape(self):
        d = make_finding(compliance=["8.1.4.1"]).to_dict()
        assert d["rule_id"] == "ssh_brute_force"
        assert d["level"] == "high"
        assert d["compliance"] == ["8.1.4.1"]
        assert set(d["evidence"]) == {
            "raw_lines",
            "locations",
            "reproduce",
            "hash_diff",
            "config_ref",
            "raw_lines_total",
            "raw_lines_shown",
        }
        assert d["fingerprint"] == make_finding().fingerprint

    def test_raw_line_counts_default_to_unknown(self):
        """未统计时是 ``None``，不是 0 —— 0 等于断言"一条都没命中"。"""
        ev = make_evidence()
        assert ev.raw_lines_total is None
        assert ev.raw_lines_shown is None
        assert make_finding(evidence=ev).to_dict()["evidence"]["raw_lines_total"] is None

    def test_raw_line_counts_do_not_enter_fingerprint(self):
        """截断比例是证据属性，不是身份 —— 否则同一问题随命中数变化换指纹。"""
        base = make_finding()
        counted = make_finding(
            evidence=make_evidence(raw_lines_total=37, raw_lines_shown=1)
        )
        assert base.fingerprint == counted.fingerprint

    def test_to_dict_is_json_serializable(self):
        import json

        assert json.dumps(make_finding().to_dict(), ensure_ascii=False)


class TestSeverity:
    def test_rank_ordering(self):
        assert Severity.HIGH.rank > Severity.MEDIUM.rank > Severity.LOW.rank > Severity.INFO.rank

    def test_value_is_lowercase(self):
        assert Severity.HIGH.value == "high"


class TestSnapshot:
    def test_minimal_snapshot(self):
        s = Snapshot(id="snap-20261104", created_at=TS)
        assert s.inputs == {}
        assert s.config_digest == ""
