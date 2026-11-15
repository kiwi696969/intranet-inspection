"""巡检快照：``RunResult`` ↔ JSON 的往返（M5）。

这组用例守的是**一份报告可不可信**，所以盯的都是"往返之后会不会悄悄变样"：

1. **证据行的两个计数**（``raw_lines_total`` / ``raw_lines_shown``）。它们丢一次，
   报告里的「显示 5/37 行」就会退化成「总数未统计」—— 而退化后**看上去完全正常**，
   没人会去查。
2. **任务状态**。``findings`` 为空有三种含义（跑了没命中 / 超时放弃 / 日志源没读到），
   只存 findings 会把后两种读成"没问题"。
3. **不认识的结构要拒绝**，不许"猜着读" —— 读错的快照会产出一份像模像样但错误的报告，
   比直接报错恶劣得多。
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from intranet_inspection.engine import task as task_mod
from intranet_inspection.engine.errors import EngineError
from intranet_inspection.engine.runner import RunResult
from intranet_inspection.engine.snapshot import (
    SNAPSHOT_SCHEMA,
    payload_to_result,
    result_to_payload,
)
from intranet_inspection.models import FINGERPRINT_ALGO_VERSION, Evidence, Finding, Severity
from intranet_inspection.reader import SourceCoverage
from intranet_inspection.reader.sources import STATUS_MISSING, STATUS_OK

START = datetime(2026, 11, 15, 19, 30, 0, tzinfo=timezone.utc)
END = START + timedelta(seconds=4.2)


def _finding(subject: str = "192.168.96.1", *, level: Severity = Severity.HIGH) -> Finding:
    return Finding(
        rule_id="ssh_brute_force",
        level=level,
        title="SSH 暴力破解",
        subject=subject,
        evidence=Evidence(
            raw_lines=["Failed password for root from 192.168.96.1"],
            locations=["/var/log/auth.log:1221"],
            reproduce="grep -n 'Failed password' /var/log/auth.log",
            config_ref="rules.builtin.ssh_brute_force",
            raw_lines_total=37,
            raw_lines_shown=5,
        ),
        host="dmz-web-01",
        compliance=["8.1.4.1"],
        detail="5 分钟内失败 12 次",
    )


def _result(**overrides) -> RunResult:
    base = dict(
        run_id="20261115-193000-abcd",
        started_at=START,
        finished_at=END,
        mode="incremental",
        tasks=[
            task_mod.TaskResult(
                rule_id="ssh_brute_force",
                checker_id="ssh_brute_force",
                status=task_mod.STATUS_OK,
                findings=[_finding()],
                duration_ms=12.5,
                source="auth",
            ),
            task_mod.TaskResult(
                rule_id="log_pattern",
                checker_id="log_pattern",
                status=task_mod.STATUS_TIMEOUT,
                duration_ms=20.0,
                message="已放弃等待",
                source="auth",
            ),
            task_mod.TaskResult(
                rule_id="file_integrity",
                checker_id="file_integrity",
                status=task_mod.STATUS_BLOCKED,
                message="没有基线",
            ),
        ],
        findings=[_finding()],
        suppressed=[_finding("10.0.0.9")],
        coverage=[
            SourceCoverage(name="auth", path="/var/log/auth.log", status=STATUS_OK, lines=4412),
            SourceCoverage(
                name="syslog", path=None, status=STATUS_MISSING, reason="候选路径均不存在"
            ),
        ],
        warnings=["状态库不可用，本轮降级为内存模式"],
        reused_sources={"auth": False, "syslog": True},
        dry_run=False,
        config_digest="d1",
        checkpoints=[{"rule_id": "file_integrity", "status": "partial", "total": 100, "done": 37}],
    )
    base.update(overrides)
    return RunResult(**base)


# ------------------------------------------------------------------ 往返
def test_round_trip_keeps_evidence_counts() -> None:
    """``raw_lines_total/shown`` 丢一次，报告就会从「5/37」退化成「总数未统计」。"""
    back = payload_to_result(result_to_payload(_result()))
    evidence = back.findings[0].evidence
    assert evidence.raw_lines_total == 37
    assert evidence.raw_lines_shown == 5
    assert evidence.raw_lines == ["Failed password for root from 192.168.96.1"]
    assert evidence.reproduce.startswith("grep -n")
    assert evidence.config_ref == "rules.builtin.ssh_brute_force"


def test_round_trip_keeps_zero_apart_from_missing() -> None:
    """``0``（一条都没命中）与 ``None``（本轮没统计）不是一回事，往返后仍是两个值。"""
    zero = _finding()
    zero.evidence.raw_lines_total = 0
    zero.evidence.raw_lines_shown = 0
    unknown = _finding("10.0.0.1")
    unknown.evidence.raw_lines_total = None
    unknown.evidence.raw_lines_shown = None

    back = payload_to_result(result_to_payload(_result(findings=[zero, unknown])))
    assert back.findings[0].evidence.raw_lines_total == 0
    assert back.findings[1].evidence.raw_lines_total is None


def test_task_statuses_survive_so_blank_stays_distinguishable() -> None:
    """回放后三种"空结果"仍能分开 —— 否则「没查」会被读成「没问题」。"""
    back = payload_to_result(result_to_payload(_result()))
    assert [t.status for t in back.tasks] == [
        task_mod.STATUS_OK,
        task_mod.STATUS_TIMEOUT,
        task_mod.STATUS_BLOCKED,
    ]
    assert [t.rule_id for t in back.failed_tasks] == ["log_pattern"]
    assert [t.rule_id for t in back.blocked_tasks] == ["file_integrity"]
    # 失败/无结论的说明文字也要留住：报告里就靠这一句解释发生了什么
    assert "已放弃等待" in back.failed_tasks[0].message
    assert "基线" in back.blocked_tasks[0].message


def test_round_trip_keeps_run_metadata() -> None:
    back = payload_to_result(result_to_payload(_result()))
    assert back.run_id == "20261115-193000-abcd"
    assert back.mode == "incremental"
    assert back.config_digest == "d1"
    assert back.dry_run is False
    assert back.started_at == START
    assert back.finished_at == END
    # 时长是从起止时间算出来的，不是另存一份 —— 存了就会有两处可能不一致
    assert back.duration_ms == pytest.approx(4200.0, rel=1e-6)
    assert back.reused_sources == {"auth": False, "syslog": True}
    assert back.checkpoints[0]["done"] == 37
    assert back.warnings == ["状态库不可用，本轮降级为内存模式"]


def test_round_trip_keeps_coverage_and_missing_gap() -> None:
    """``coverage`` 丢了，报告里"读不到日志"那一段会整段消失，而结论看起来更干净。"""
    back = payload_to_result(result_to_payload(_result()))
    assert [c.format_line() for c in back.coverage] == [
        "auth ✓ /var/log/auth.log 4412 行",
        "syslog ✗ 候选路径均不存在",
    ]
    assert [c.name for c in back.missing_sources] == ["syslog"]


def test_round_trip_keeps_counts_and_exit_code() -> None:
    back = payload_to_result(result_to_payload(_result()))
    assert back.counts == {"high": 1, "medium": 0, "low": 0, "info": 0}
    # 高危即使被冷静期压住也要进退出码 —— 回放必须保持这条（FR-10.4）
    assert [f.subject for f in back.outstanding_high] == ["192.168.96.1", "10.0.0.9"]
    assert back.exit_code == 1


def test_payload_is_plain_json() -> None:
    """落库前只经过 ``json.dumps``，没有自定义编码器 —— 否则 state 层要跟着改。"""
    payload = result_to_payload(_result())
    assert json.loads(json.dumps(payload, ensure_ascii=False, default=str)) == payload
    assert payload["snapshot_schema"] == SNAPSHOT_SCHEMA


# ------------------------------------------------------------------ 拒绝坏输入
def test_unknown_schema_is_refused() -> None:
    payload = result_to_payload(_result())
    payload["snapshot_schema"] = SNAPSHOT_SCHEMA + 1
    with pytest.raises(EngineError, match="结构版本"):
        payload_to_result(payload)


def test_missing_run_section_is_refused() -> None:
    payload = result_to_payload(_result())
    payload.pop("run")
    with pytest.raises(EngineError, match="run 段"):
        payload_to_result(payload)


def test_bad_timestamp_is_refused_with_field_name() -> None:
    payload = result_to_payload(_result())
    payload["run"]["started_at"] = "昨天晚上"
    with pytest.raises(EngineError, match="started_at"):
        payload_to_result(payload)


def test_naive_timestamp_is_treated_as_utc() -> None:
    """没有时区的 ISO 串补 UTC 而不是本地时区 —— 否则同一份快照在别的机器上时长会变。"""
    payload = result_to_payload(_result())
    payload["run"]["started_at"] = "2026-11-15T19:30:00"
    payload["run"]["finished_at"] = "2026-11-15T19:30:02"
    back = payload_to_result(payload)
    assert back.duration_ms == pytest.approx(2000.0)


def test_fingerprint_algo_mismatch_is_announced_not_blocked() -> None:
    """算法版本对不上：照样回放（数据是完整的），但必须在 warnings 里说出来。"""
    payload = result_to_payload(_result())
    payload["fingerprint_algo"] = FINGERPRINT_ALGO_VERSION - 1
    back = payload_to_result(payload)
    assert any("指纹算法版本" in item for item in back.warnings)
    assert len(back.findings) == 1


def test_matching_algo_version_adds_no_noise() -> None:
    back = payload_to_result(result_to_payload(_result()))
    assert not any("指纹算法版本" in item for item in back.warnings)
