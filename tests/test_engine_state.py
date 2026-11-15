"""状态库：冷静期去重 + 按源分片的结论缓存（FR-9.1 / FR-9.2 / NFR-2.3）。

两条最容易被写错的语义，各有用例锁死：

1. **等级升高必须突破冷静期。** 若 ``medium`` 升 ``high`` 也被拦，
   等于把"情况变严重了"静默吞掉。
2. **位置不进指纹。** 同一问题第二天在新行号上出现，必须仍被拦下。
   这条在 ``test_fingerprint_stability.py`` 里已有覆盖，这里从"库"这一侧再验一次。
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from intranet_inspection.engine.errors import EngineError
from intranet_inspection.engine.state import (
    EMIT_ESCALATED,
    EMIT_EXPIRED,
    EMIT_NEW,
    EMIT_SUPPRESSED,
    StateStore,
    finding_from_dict,
    finding_to_dict,
)
from intranet_inspection.models import FINGERPRINT_ALGO_VERSION, Evidence, Finding, Severity

NOW = datetime(2026, 11, 8, 12, 0, tzinfo=timezone.utc)


def _finding(*, level: Severity = Severity.HIGH, subject: str = "192.168.96.1", line: int = 1221):
    return Finding(
        rule_id="ssh_brute_force",
        level=level,
        title="SSH 暴力破解",
        subject=subject,
        evidence=Evidence(
            raw_lines=["Failed password for root"],
            locations=[f"/var/log/auth.log:{line}"],
            reproduce="grep -n 'Failed password' /var/log/auth.log",
        ),
    )


@pytest.fixture
def store():
    with StateStore(":memory:") as state:
        yield state


def _emit(store, finding, *, window=60, now=NOW):
    return store.should_emit(
        finding.fingerprint,
        rule_id=finding.rule_id,
        level=finding.level,
        host=finding.host,
        subject=finding.subject,
        window_minutes=window,
        now=now,
    )


# ---------------------------------------------------------------- 冷静期
def test_first_sighting_is_new(store):
    assert _emit(store, _finding()) == (True, EMIT_NEW)


def test_same_finding_within_window_is_suppressed(store):
    finding = _finding()
    _emit(store, finding)
    send, reason = _emit(store, finding, now=NOW + timedelta(minutes=30))
    assert send is False
    assert reason == EMIT_SUPPRESSED


def test_window_expiry_releases(store):
    finding = _finding()
    _emit(store, finding)
    send, reason = _emit(store, finding, now=NOW + timedelta(minutes=61))
    assert send is True
    assert reason == EMIT_EXPIRED


def test_escalation_breaks_through_window(store):
    """medium → high 必须发：冷静期的目的是"别重复打扰"，不是"别让人知道更糟了"。"""
    _emit(store, _finding(level=Severity.MEDIUM))
    send, reason = _emit(store, _finding(level=Severity.HIGH), now=NOW + timedelta(minutes=5))
    assert send is True
    assert reason == EMIT_ESCALATED


def test_downgrade_does_not_break_through(store):
    _emit(store, _finding(level=Severity.HIGH))
    send, _ = _emit(store, _finding(level=Severity.MEDIUM), now=NOW + timedelta(minutes=5))
    assert send is False


def test_zero_window_disables_dedup(store):
    finding = _finding()
    _emit(store, finding, window=0)
    send, _ = _emit(store, finding, window=0, now=NOW + timedelta(seconds=1))
    assert send is True


def test_occurrences_accumulate(store):
    finding = _finding()
    for _ in range(3):
        _emit(store, finding)
    assert store.seen_count() == 1


def test_line_numbers_do_not_split_fingerprints(store):
    """同一问题换了行号仍是同一条 —— 日志每天都在长，行号每天都在变。"""
    _emit(store, _finding(line=1221))
    send, reason = _emit(store, _finding(line=1450), now=NOW + timedelta(minutes=10))
    assert send is False
    assert reason == EMIT_SUPPRESSED


def test_different_subject_is_different_problem(store):
    _emit(store, _finding(subject="192.168.96.1"))
    send, _ = _emit(store, _finding(subject="192.168.96.2"), now=NOW + timedelta(minutes=5))
    assert send is True


def test_forget_allows_re_alerting(store):
    finding = _finding()
    _emit(store, finding)
    assert store.forget(finding.fingerprint) is True
    send, reason = _emit(store, finding, now=NOW + timedelta(minutes=5))
    assert (send, reason) == (True, EMIT_NEW)


# ---------------------------------------------------------------- 结论缓存
def test_source_cache_roundtrip(store):
    finding = _finding()
    store.save_source(
        "auth",
        signature="sig-1",
        path="/var/log/auth.log",
        inode=7,
        size=1024,
        mtime=1.5,
        lines=27,
        findings=[finding],
        now=NOW,
    )
    cached = store.load_source("auth")
    assert cached is not None
    assert cached["signature"] == "sig-1"
    assert cached["lines"] == 27
    assert len(cached["findings"]) == 1
    restored = finding_from_dict(cached["findings"][0])
    assert restored.fingerprint == finding.fingerprint
    assert restored.level is Severity.HIGH


def test_saving_same_source_overwrites(store):
    store.save_source("auth", signature="a", path="/a", findings=[], now=NOW)
    store.save_source("auth", signature="b", path="/a", findings=[], now=NOW)
    assert store.source_count() == 1
    assert store.load_source("auth")["signature"] == "b"


def test_unknown_source_returns_none(store):
    assert store.load_source("nope") is None


def test_corrupt_cache_is_treated_as_missing(store, monkeypatch):
    """缓存坏了就当没缓存：重跑一遍总比崩掉强，更不能给出错误的"没问题"。"""
    store.save_source("auth", signature="a", path="/a", findings=[], now=NOW)
    with store._tx() as conn:  # noqa: SLF001 - 故意破坏数据验证降级
        conn.execute("UPDATE source_state SET findings_json = '{broken' WHERE name = 'auth'")
    cached = store.load_source("auth")
    assert cached["findings"] == []
    assert cached["signature"] == ""


# ---------------------------------------------------------------- 巡检记录
def test_run_record_and_recent(store):
    store.record_run(
        "run-1",
        started_at=NOW,
        finished_at=NOW + timedelta(seconds=3),
        config_digest="d1",
        mode="incremental",
        findings=2,
        suppressed=1,
        failed=0,
        summary={"counts": {"high": 1}},
    )
    runs = store.recent_runs()
    assert len(runs) == 1
    assert runs[0]["run_id"] == "run-1"
    assert runs[0]["mode"] == "incremental"


def test_stats_and_reset(store):
    _emit(store, _finding())
    store.save_source("auth", signature="a", path="/a", findings=[], now=NOW)
    store.record_run(
        "run-1",
        started_at=NOW,
        finished_at=NOW,
        config_digest="d",
        mode="full",
        findings=0,
        suppressed=0,
        failed=0,
    )
    stats = store.stats()
    assert stats["fingerprints"] == 1
    assert stats["sources"] == 1
    assert stats["runs"] == 1

    store.reset()
    assert store.seen_count() == 0
    assert store.source_count() == 0
    assert store.run_count() == 0


# ---------------------------------------------------------------- 序列化
def test_finding_serialization_keeps_compliance_and_detail():
    finding = replace(_finding(), compliance=["8.1.4.1"], detail="补充说明")
    restored = finding_from_dict(finding_to_dict(finding))
    assert restored.compliance == ["8.1.4.1"]
    assert restored.detail == "补充说明"
    assert restored.evidence.reproduce == finding.evidence.reproduce


# ---------------------------------------------------------------- 指纹算法版本
def _emit_into(store, finding=None, *, window=60):
    finding = finding or _finding()
    return store.should_emit(
        finding.fingerprint,
        rule_id=finding.rule_id,
        level=finding.level,
        host=finding.host,
        subject=finding.subject,
        window_minutes=window,
        now=NOW,
    )


def test_stats_expose_fingerprint_algo():
    """C 的冷静期库要拿这个数判断"要不要清库"，所以它必须在运维可见的地方。"""
    with StateStore(":memory:") as store:
        assert store.stats()["fingerprint_algo"] == FINGERPRINT_ALGO_VERSION
        assert store.fingerprint_algo_changed is False


def test_reopening_the_same_db_is_not_an_algo_change(tmp_path):
    """同一版本反复开关：不能每次都判成"算法变了"，否则守护模式每轮都告警。"""
    db = tmp_path / "state.db"
    with StateStore(db) as store:
        _emit_into(store)
    with StateStore(db) as store:
        assert store.seen_count() == 1
        assert store.fingerprint_algo_changed is False


def test_old_db_without_algo_key_is_reported_once(tmp_path):
    """老库没记版本 → 指纹来源不可知，报一次；写完键后不再重复。"""
    db = tmp_path / "state.db"
    with StateStore(db) as store:
        _emit_into(store)
        store._conn.execute("DELETE FROM meta WHERE key = 'fingerprint_algo'")
        store._conn.commit()

    with StateStore(db) as store:
        assert store.fingerprint_algo_changed is True
    with StateStore(db) as store:
        assert store.fingerprint_algo_changed is False


def test_changed_algo_version_is_detected(tmp_path):
    db = tmp_path / "state.db"
    with StateStore(db) as store:
        _emit_into(store)
        store._conn.execute(
            "UPDATE meta SET value = ? WHERE key = 'fingerprint_algo'",
            (str(FINGERPRINT_ALGO_VERSION + 1),),
        )
        store._conn.commit()

    with StateStore(db) as store:
        assert store.fingerprint_algo_changed is True
        # 只记录不删：旧指纹留着无害，删了反而多一条"删数据"的代码路径
        assert store.seen_count() == 1


def test_garbage_algo_value_counts_as_changed(tmp_path):
    """meta 被手工改成乱码时，宁可多报一次，也不要静默当成同版本。"""
    db = tmp_path / "state.db"
    with StateStore(db) as store:
        store._conn.execute("UPDATE meta SET value = 'v3' WHERE key = 'fingerprint_algo'")
        store._conn.commit()

    with StateStore(db) as store:
        assert store.fingerprint_algo_changed is True


# ---------------------------------------------------------------- 巡检快照（M5）
def _payload(tag: str = "a") -> dict:
    return {"snapshot_schema": 1, "run": {"run_id": tag}, "findings": []}


def test_snapshot_roundtrip(store):
    store.save_snapshot("run-1", _payload("a"), created_at=NOW, config_digest="d1")
    assert store.load_snapshot("run-1") == _payload("a")
    assert store.latest_snapshot() == _payload("a")
    assert store.snapshot_count() == 1


def test_unknown_snapshot_returns_none(store):
    """没有这一轮 → ``None``（调用方据此给"先跑一轮"的提示），不是空 dict。"""
    assert store.load_snapshot("nope") is None
    assert store.latest_snapshot() is None


def test_latest_snapshot_orders_by_time_not_by_run_id(store):
    """按 ``created_at`` 取最新，不能按 ``run_id`` 的字典序。

    字典序在手工构造的 run_id、跨时区写入、同一秒两轮时都会失序；
    失序的后果是报告回放了**上一轮**却写着"最近一轮"。
    """
    store.save_snapshot("zzz-最早", _payload("old"), created_at=NOW)
    store.save_snapshot("aaa-最新", _payload("new"), created_at=NOW + timedelta(minutes=5))
    assert store.latest_snapshot() == _payload("new")

    runs = store.snapshot_runs()
    assert [row["run_id"] for row in runs] == ["aaa-最新", "zzz-最早"]
    # 索引不带 payload：列表页不该把每份快照的几十 KB 都读出来
    assert "payload_json" not in runs[0]
    assert runs[0]["bytes"] > 0


def test_corrupt_snapshot_is_reported_not_swallowed(store):
    """快照坏了要报错，不能返回 ``None``。

    ``None`` 的含义是"没有这一轮的记录"，处置是"重新跑一轮"；
    而"记录坏了"的处置是"查库为什么坏"。两者混为一谈会让人一直重跑。
    """
    store.save_snapshot("run-1", _payload(), created_at=NOW)
    store._conn.execute("UPDATE run_snapshot SET payload_json = '{不是 JSON' WHERE run_id = 'run-1'")
    store._conn.commit()

    with pytest.raises(EngineError, match="损坏"):
        store.load_snapshot("run-1")
    with pytest.raises(EngineError, match="损坏"):
        store.latest_snapshot()


def test_prune_snapshots_keeps_the_newest(store):
    for index in range(5):
        store.save_snapshot(
            f"run-{index}", _payload(str(index)), created_at=NOW + timedelta(minutes=index)
        )
    removed = store.prune_snapshots(2)
    assert removed == 3
    assert [row["run_id"] for row in store.snapshot_runs()] == ["run-4", "run-3"]


def test_prune_with_zero_means_keep_everything(store):
    """``keep=0`` 是"不清理"而不是"全删" —— 这条反了就是静默删库。"""
    store.save_snapshot("run-1", _payload(), created_at=NOW)
    assert store.prune_snapshots(0) == 0
    assert store.snapshot_count() == 1


def test_save_snapshot_prunes_inline_when_asked(store):
    """写的时候顺手裁到 ``keep``：守护模式跑一夜也不会把库撑爆。"""
    for index in range(4):
        store.save_snapshot(
            f"run-{index}",
            _payload(str(index)),
            created_at=NOW + timedelta(minutes=index),
            keep=2,
        )
    assert store.snapshot_count() == 2
    assert store.latest_snapshot() == _payload("3")


def test_snapshot_survives_reopen(tmp_path):
    """快照是给"另一个进程"用的，必须落盘可见 —— 只活在连接里就白存了。"""
    db = tmp_path / "state.db"
    with StateStore(db) as store:
        store.save_snapshot("run-1", _payload(), created_at=NOW, config_digest="d1")

    with StateStore(db) as store:
        assert store.latest_snapshot() == _payload()
        assert store.stats()["snapshots"] == 1


def test_reset_clears_snapshots(store):
    store.save_snapshot("run-1", _payload(), created_at=NOW)
    store.reset()
    assert store.snapshot_count() == 0
    assert store.latest_snapshot() is None


def test_latest_snapshot_breaks_ties_by_write_order(store):
    """同一时刻写入的两份要取**后写的那份**。

    不是防御性写法：``datetime.now()`` 在 Windows 上只有约 15ms 粒度，连跑两轮
    落在同一个 tick 里是常态。破了平手，"最近一轮"就是随机取一份 ——
    报告会回放上一轮却写着"最近一轮"。
    """
    store.save_snapshot("run-a", _payload("a"), created_at=NOW)
    store.save_snapshot("run-b", _payload("b"), created_at=NOW)
    assert store.latest_snapshot() == _payload("b")

    # 再写一份 id 字典序更小的，仍取它（顺序来自写入，不来自 id）
    store.save_snapshot("aaa", _payload("c"), created_at=NOW)
    assert store.latest_snapshot() == _payload("c")
