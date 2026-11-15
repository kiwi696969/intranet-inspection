"""引擎主流程（FR-1.1/1.3/1.4/1.6/1.7、FR-9.4、FR-10.4）。

跑的是**真实 checker + 真实日志样本**，只把配置换成构造出来的：
这样既能验证引擎的编排，又能顺带守住"内置规则在真实格式上仍然有效"。
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from tests.conftest import build_loaded, make_rule
from intranet_inspection.engine import InspectionEngine, StateStore
from intranet_inspection.engine import task as task_mod
from intranet_inspection.models import Severity

AUTH = "/var/log/auth.log"

BRUTE_FORCE_RULE = dict(
    checker="ssh_brute_force",
    level="high",
    params={
        "source": "auth",
        "failed_attempts": 10,
        "window_minutes": 5,
        "success_after_fail": True,
        "ignore_users": [],
    },
)

ROOT_LOGIN_RULE = dict(
    checker="log_pattern",
    level="medium",
    params={
        "source": "auth",
        "pattern": r"Accepted \S+ for root from (?P<ip>\S+)",
        "group_by": "ip",
    },
)


def _rules(*, extra=()):
    rules = [
        make_rule("ssh_brute_force", compliance=("8.1.4.1", "8.1.4.3"), **BRUTE_FORCE_RULE),
        make_rule("ssh_root_login", compliance=("8.1.4.1",), **ROOT_LOGIN_RULE),
    ]
    rules.extend(extra)
    return rules


def _engine(
    tmp_path,
    make_reader,
    *,
    files=None,
    log_sources=None,
    rules=None,
    digest="d1",
    resolver=None,
    **kwargs,
):
    text = files if files is not None else {}
    reader = make_reader(text)
    loaded = build_loaded(
        tmp_path,
        log_sources=log_sources
        if log_sources is not None
        else [{"name": "auth", "format": "syslog", "candidates": [AUTH]}],
        rules=rules if rules is not None else _rules(),
        digest=digest,
        **kwargs,
    )
    state = StateStore(":memory:")
    engine = InspectionEngine(loaded, reader=reader, state=state, resolver=resolver)
    return engine, reader, loaded


@pytest.fixture
def engine(tmp_path, make_reader, auth_log_text):
    instance, reader, _ = _engine(tmp_path, make_reader, files={AUTH: auth_log_text})
    yield instance
    reader.files.clear()


# ---------------------------------------------------------------- 基本执行
def test_run_produces_findings(engine):
    result = engine.run()
    rule_ids = {f.rule_id for f in result.findings}
    assert "ssh_brute_force" in rule_ids
    assert result.exit_code == 1
    assert result.dry_run is True


def test_compliance_is_attached(engine):
    result = engine.run()
    finding = next(f for f in result.findings if f.rule_id == "ssh_brute_force")
    assert finding.compliance == ["8.1.4.1", "8.1.4.3"]


def test_coverage_reports_lines(engine):
    result = engine.run()
    assert [c.format_line() for c in result.coverage] == [f"auth ✓ {AUTH} 27 行"]


def test_evidence_is_present(engine):
    """AC-5：抽查告警必须能复现 —— 原始行 + 位置 + 复现命令。"""
    result = engine.run()
    for finding in result.findings:
        assert finding.evidence.locations
        assert finding.evidence.is_complete()
        assert finding.evidence.reproduce


def test_every_task_is_accounted_for(engine):
    result = engine.run()
    assert len(result.tasks) == len(engine.loaded.rules.active)
    assert all(task.rule_id for task in result.tasks)


# ---------------------------------------------------------------- 并发与失败
def test_max_workers_is_honoured(tmp_path, make_reader):
    """并发数来自配置；写 1 也必须正常跑完（不要求并发提速，只要求不死锁）。"""
    engine, _, _ = _engine(tmp_path, make_reader, files={}, engine={"max_workers": 1})
    result = engine.run()
    assert result.mode in ("full", "incremental")
    assert result.coverage


def test_unimplemented_checker_lands_in_failure_list(tmp_path, make_reader):
    # 用真不存在的 checker 名：`suid_scan` 在 M6 已实现，拿它测"未实现"会失效
    rules = _rules(extra=[make_rule("not_implemented_rule", "not_implemented_checker", level="high")])
    engine, _, _ = _engine(tmp_path, make_reader, files={}, rules=rules)
    result = engine.run()
    assert [t.rule_id for t in result.failed_tasks] == ["not_implemented_rule"]
    assert result.unimplemented_tasks[0].status == task_mod.STATUS_UNIMPLEMENTED


def test_exception_in_one_rule_does_not_stop_others(tmp_path, make_reader, auth_log_text):
    """FR-1.6：一条崩了，其余照跑，并且失败清单里说得清是哪条、为什么。"""
    from intranet_inspection import registry

    class Boom:
        id = "boom_checker"

        def run(self, ctx):
            raise ValueError("故意炸")

    rules = _rules(extra=[make_rule("boom_rule", "boom_checker")])
    real_get = registry.get
    engine, _, _ = _engine(
        tmp_path,
        make_reader,
        files={AUTH: auth_log_text},
        rules=rules,
        resolver=lambda cid: Boom if cid == "boom_checker" else real_get(cid),
    )

    result = engine.run()
    assert [t.rule_id for t in result.failed_tasks] == ["boom_rule"]
    assert {f.rule_id for f in result.findings} >= {"ssh_brute_force"}


# ---------------------------------------------------------------- 数据源
def test_missing_source_yields_info_finding(tmp_path, make_reader):
    engine, _, _ = _engine(tmp_path, make_reader, files={})
    result = engine.run()
    missing = [f for f in result.findings if f.rule_id == "data_source_missing"]
    assert len(missing) == 1
    assert missing[0].level is Severity.INFO
    assert "auth" in missing[0].subject


def test_rules_on_missing_source_are_blocked_not_failed(tmp_path, make_reader):
    """读不到日志 ≠ 失败，但绝不能算"没问题"。"""
    engine, _, _ = _engine(tmp_path, make_reader, files={})
    result = engine.run()
    assert {t.rule_id for t in result.blocked_tasks} == {"ssh_brute_force", "ssh_root_login"}
    assert result.failed_tasks == []
    assert any("不等于「系统安全」" in line for line in result.lines())


def test_unconfigured_source_is_called_out(tmp_path, make_reader):
    """规则引用了没配置的日志源 —— 配置不一致，这条规则永远不会出结论。"""
    rules = _rules(
        extra=[
            make_rule(
                "web_scan_detect", "web_scan_detect", level="high", params={"source": "nginx_access", "min_hits": 3}
            )
        ]
    )
    engine, _, _ = _engine(tmp_path, make_reader, files={}, rules=rules)
    result = engine.run()
    blocked = {t.rule_id: t for t in result.blocked_tasks}
    assert "未在 targets.log_sources 中配置" in blocked["web_scan_detect"].message
    assert any("永远不会产出结论" in w for w in result.warnings)


def test_optional_source_missing_is_quiet(tmp_path, make_reader):
    engine, _, _ = _engine(
        tmp_path,
        make_reader,
        files={},
        log_sources=[
            {"name": "auth", "format": "syslog", "candidates": [AUTH]},
            {"name": "nginx", "format": "nginx", "candidates": ["/var/log/nginx/access.log"],
             "optional": True},
        ],
    )
    result = engine.run()
    nginx = next(c for c in result.coverage if c.name == "nginx")
    assert not nginx.triggers_missing_finding


# ---------------------------------------------------------------- 去重（冷静期）
def test_second_run_is_suppressed(engine):
    engine.run()
    second = engine.run()
    assert second.findings == []
    assert second.suppressed
    # 但问题仍在：退出码不能因此翻成 0
    assert second.exit_code == 1


def test_suppressed_high_is_explained(engine):
    engine.run()
    second = engine.run()
    assert any("冷静期内" in line for line in second.lines())


def test_zero_window_sends_every_time(tmp_path, make_reader, auth_log_text):
    engine, _, _ = _engine(
        tmp_path, make_reader, files={AUTH: auth_log_text}, alert={"dedup_window_minutes": 0}
    )
    engine.run()
    second = engine.run()
    assert second.findings
    assert second.suppressed == []


# ---------------------------------------------------------------- 增量
def test_incremental_reuses_unchanged_source(engine):
    engine.run()
    second = engine.run(mode="incremental")
    assert second.reused_sources == {"auth": True}
    assert all(t.status == task_mod.STATUS_REUSED for t in second.tasks)
    assert any("复用上轮结论" in line for line in second.lines())


def test_appended_log_breaks_reuse(engine, auth_log_text):
    engine.run()
    engine.reader.files[AUTH] = auth_log_text + (
        "2024-05-21T13:25:01.123456+00:00 lab-ubuntu sshd[3001]: "
        "Failed password for root from 192.168.96.1 port 50001 ssh2\n"
    )
    result = engine.run(mode="incremental")
    assert result.reused_sources == {"auth": False}
    assert next(c for c in result.coverage if c.name == "auth").lines == 28


def test_full_mode_ignores_cache(engine):
    engine.run()
    result = engine.run(mode="full")
    assert result.mode == "full"
    assert result.reused_sources == {"auth": False}
    assert all(t.status != task_mod.STATUS_REUSED for t in result.tasks)


def test_incremental_and_full_agree_on_fingerprints(tmp_path, make_reader, auth_log_text):
    """FR-9.4：增量与全量的结论必须一致，只允许"结论来自缓存还是现算"不同。

    冷静期关成 0，否则第二轮被拦下会让"模式差异"和"去重差异"混在一起，测不出东西。
    """
    kwargs = {"files": {AUTH: auth_log_text}, "alert": {"dedup_window_minutes": 0}}
    full_engine, _, _ = _engine(tmp_path, make_reader, **kwargs)
    incr_engine, _, _ = _engine(tmp_path, make_reader, **kwargs)

    incr_engine.run(mode="full")  # 先建立基线，增量才有东西可复用
    incremental = incr_engine.run(mode="incremental")
    full = full_engine.run(mode="full")

    assert incremental.reused_sources == {"auth": True}
    assert {f.fingerprint for f in incremental.findings} == {
        f.fingerprint for f in full.findings
    }
    assert incremental.counts == full.counts


def test_rule_change_invalidates_cache(tmp_path, make_reader, auth_log_text):
    """改了阈值必须重跑 —— 配置指纹（文件内容）不包含命令行覆盖。"""
    engine, _, _ = _engine(tmp_path, make_reader, files={AUTH: auth_log_text})
    engine.run()
    from dataclasses import replace

    rule = engine.loaded.rules.rules["ssh_brute_force"]
    engine.loaded.rules.rules["ssh_brute_force"] = replace(
        rule, params={**rule.params, "failed_attempts": 99}
    )
    result = engine.run(mode="incremental")
    assert result.reused_sources == {"auth": False}


# ---------------------------------------------------------------- 降级
def test_unusable_state_db_degrades_with_warning(tmp_path, make_reader, auth_log_text):
    """状态库不可用不能让巡检停摆：没有记忆只是"每次都会重发"，比不巡检轻得多。"""
    reader = make_reader({AUTH: auth_log_text})
    loaded = build_loaded(
        tmp_path,
        log_sources=[{"name": "auth", "format": "syslog", "candidates": [AUTH]}],
        rules=_rules(),
    )
    # 把 db_path 指到一个目录上 → sqlite 打不开
    loaded.app.cache.db_path = str(tmp_path)
    engine = InspectionEngine(loaded, reader=reader)

    result = engine.run()
    assert any("状态库不可用" in w for w in result.warnings)
    assert result.findings


def test_summary_shape(engine):
    summary = engine.run().summary()
    for key in ("run_id", "mode", "counts", "coverage", "tasks", "findings", "suppressed"):
        assert key in summary
# ---------------------------------------------------------------- level 配置生效性
# 说明：这三条原本测的是"引擎发现 level 被丢弃后告警"。B 已把那 6 个 checker
# 真正吃上 level（`checks/_common.resolve_levels`，保留 SUID→SGID 的梯度），
# 根因修掉之后告警路径与 `RuleDef.level_declared` 一起删了 —— 现在只剩
# "调级必须真的落到结论上"这一条仍然有意义。


def test_level_is_accepted_by_log_rules(tmp_path, make_reader, auth_log_text):
    """日志类 checker 的 params 有 level 字段，站点调级必须真的落到结论上。"""
    rules = [
        make_rule(
            "ssh_root_login",
            "log_pattern",
            level="low",
            params={
                "source": "auth",
                "pattern": r"Accepted \S+ for root from (?P<ip>\S+)",
                "group_by": "ip",
            },
        )
    ]
    engine, _, _ = _engine(tmp_path, make_reader, files={AUTH: auth_log_text}, rules=rules)
    result = engine.run()
    assert {f.level for f in result.findings if f.rule_id == "ssh_root_login"} == {Severity.LOW}


# ---------------------------------------------------------------- FR-1.7 耗时统计
def _timing_result(rows):
    """用给定的 (rule_id, status, ms) 造一个 RunResult，专测耗时视图。"""
    from datetime import datetime, timezone

    from intranet_inspection.engine import RunResult

    now = datetime(2026, 11, 15, 10, 0, tzinfo=timezone.utc)
    tasks = [
        task_mod.TaskResult(rule_id=rid, checker_id=rid, status=status, duration_ms=ms)
        for rid, status, ms in rows
    ]
    return RunResult(run_id="r-timing", started_at=now, finished_at=now, mode="full", tasks=tasks)


def test_timing_lines_puts_slowest_first():
    """先看最慢的那条 —— 它才是"这轮为什么慢"的答案。"""
    result = _timing_result([("fast", task_mod.STATUS_OK, 10), ("slow", task_mod.STATUS_OK, 90)])
    lines = result.timing_lines()
    assert lines[0].startswith("耗时（2 条规则")
    assert "0.10s" in lines[0]
    assert "slow" in lines[1]
    assert "fast" in lines[2]


def test_timing_lines_excludes_reused_from_total():
    """复用上轮的规则耗时是 0，按耗时排会沉底，看起来像"最快"，其实根本没跑。"""
    result = _timing_result(
        [("ran", task_mod.STATUS_OK, 50), ("cached", task_mod.STATUS_REUSED, 0)]
    )
    lines = result.timing_lines()
    assert "复用 1 条不计时" in lines[0]
    assert "0.05s" in lines[0]  # 合计只算真正跑过的
    assert not any("cached" in line for line in lines)


def test_timing_lines_reports_remaining_count():
    """只列前 8 条时必须给出剩余条数与合计，否则会以为"就这些"。"""
    rows = [(f"r{i}", task_mod.STATUS_OK, 100 - i) for i in range(10)]
    lines = _timing_result(rows).timing_lines(limit=8)
    assert any("其余 2 条合计" in line for line in lines)


def test_timing_lines_empty_when_no_tasks():
    assert _timing_result([]).timing_lines() == []


def test_summary_carries_timing_with_status():
    """报告层要按状态判断该不该把这条耗时当"真的跑了"来读。"""
    result = _timing_result(
        [("a", task_mod.STATUS_OK, 5), ("b", task_mod.STATUS_ERROR, 50)]
    )
    timing = result.summary()["timing"]
    assert [row["rule_id"] for row in timing] == ["b", "a"]
    assert timing[0]["status"] == task_mod.STATUS_ERROR


def test_rules_really_run_in_parallel(tmp_path, make_reader):
    """FR-1.4：并发不是"建了个线程池"，而是三条规则真的同时在跑。

    判定用 Barrier(3) 而不是比耗时：三个探针必须互相等到齐才能继续。
    串行执行时第三个永远到不了，前两个等超时后抛 BrokenBarrierError → 任务失败。
    这比"墙钟时间 < 串行时间之和"稳得多 —— 后者在慢机器上会假红，在快机器上会假绿。
    """
    import threading

    barrier = threading.Barrier(3, timeout=5.0)

    def _probe(name):
        class Probe:
            id = name
            requires: list[str] = []

            def run(self, ctx):
                barrier.wait()  # 只有三条同时在跑，这一行才能通过
                return []

        return Probe

    probes = {f"barrier_{i}": _probe(f"barrier_{i}") for i in range(3)}
    rules = [make_rule(rid, rid, level="info") for rid in probes]
    engine, _, _ = _engine(
        tmp_path,
        make_reader,
        files={},
        rules=rules,
        resolver=probes.get,
        engine={"max_workers": 3},
    )
    result = engine.run()

    assert [t.status for t in result.tasks] == [task_mod.STATUS_OK] * 3
    assert result.failed_tasks == []


def test_engine_warns_when_state_db_uses_another_fingerprint_algo(tmp_path, make_reader, auth_log_text):
    """升级后"告警全又报了一遍"最容易被当成回归，原因必须写在输出里。"""
    from intranet_inspection.engine import StateStore

    db = tmp_path / "inspect.db"
    with StateStore(db) as store:
        store._conn.execute("UPDATE meta SET value = '1' WHERE key = 'fingerprint_algo'")
        store._conn.commit()

    loaded = build_loaded(
        tmp_path,
        log_sources=[{"name": "auth", "format": "syslog", "candidates": [AUTH]}],
        rules=_rules(),
    )
    engine = InspectionEngine(loaded, reader=make_reader({AUTH: auth_log_text}))
    engine.run()

    assert any("另一版指纹算法" in w for w in engine.warnings)



# ---------------------------------------------------------------- 快照落盘（M5）
def test_every_run_writes_a_snapshot(engine):
    """跑完一轮就要留下可回放的记录 —— 这是 ``inspect report`` 不重跑的前提。"""
    result = engine.run()
    payload = engine._external_state.latest_snapshot()

    assert payload is not None
    assert payload["run"]["run_id"] == result.run_id
    # 明细而不只是汇总数：报告要写证据行
    assert len(payload["findings"]) == len(result.findings)
    assert payload["findings"][0]["evidence"]["locations"]


def test_snapshot_matches_the_result_it_came_from(engine):
    """回放出来的条数/任务状态与当时那一轮一致（含被冷静期压住的）。"""
    from intranet_inspection.engine.snapshot import payload_to_result

    result = engine.run()
    replayed = payload_to_result(engine._external_state.latest_snapshot())

    assert replayed.run_id == result.run_id
    assert len(replayed.findings) == len(result.findings)
    assert [t.status for t in replayed.tasks] == [t.status for t in result.tasks]
    assert replayed.exit_code == result.exit_code
    assert [c.format_line() for c in replayed.coverage] == [
        c.format_line() for c in result.coverage
    ]


def test_second_round_keeps_both_snapshots_and_suppresses_by_cooldown(engine):
    """第二轮起同一问题被冷静期压住，但快照把"压住了几条"也记下来。

    这正是旧实现会写错的地方：只把 emitted 的 findings 落库，第二轮的快照就会
    变成空的一份，报告写「0 条告警」——而问题一个没少。
    """
    engine.run()
    second = engine.run()
    state = engine._external_state

    assert state.snapshot_count() == 2
    payload = state.latest_snapshot()
    assert len(payload["suppressed"]) == len(second.suppressed) > 0
    assert payload["run"]["run_id"] == second.run_id


def test_snapshot_write_failure_does_not_fail_the_run(engine, monkeypatch):
    """快照写不进去只影响"事后能不能出报告"，不该让这一轮巡检作废。"""
    state = engine._external_state

    def boom(*args, **kwargs):
        raise RuntimeError("磁盘满了")

    monkeypatch.setattr(state, "save_snapshot", boom)
    result = engine.run()

    assert result.findings, "巡检本身必须照常完成"
    assert any("快照写入失败" in w for w in result.warnings)


def test_snapshot_keep_prunes_old_rounds(tmp_path, make_reader, auth_log_text):
    """``cache.snapshot_keep`` 真的生效：跑三轮只留两份，且留的是最近两份。"""
    engine, _, _ = _engine(
        tmp_path,
        make_reader,
        files={AUTH: auth_log_text},
        cache={"db_path": str(tmp_path / "inspect.db"), "snapshot_keep": 2},
    )
    runs = [engine.run().run_id for _ in range(3)]
    state = engine._external_state

    assert state.snapshot_count() == 2
    assert state.latest_snapshot()["run"]["run_id"] == runs[-1]
    assert state.load_snapshot(runs[0]) is None
