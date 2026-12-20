"""两次快照差异对比（FR-8.3）：五态分拣，重点是**什么不能算作差异**。

这份文件里真正的价值不在"能比出新增/消失"（那部分十行就写完了），而在下面三组用例：

- 指纹算法变了 → 整份**不可比**，而不是"全消失 + 全新增"
- 上一轮有、这一轮该规则 `timeout`/`blocked` → **未判定**，不是"已修复"
- 上一轮有、这一轮日志源 `missing` → **未判定**，不是"已修复"

后两组是这套工具最贵的错误来源：运维看到"已修复 3 条"不会去查，而实际是没跑到。
"""

from __future__ import annotations

import json

import pytest

from intranet_inspection.engine.diff import (
    STATUS_ADDED,
    STATUS_CHANGED,
    STATUS_RESOLVED,
    STATUS_UNDETERMINED,
    STATUS_UNCHANGED,
    diff_payloads,
    format_markdown,
    to_dict,
)

NOW = "2026-11-17T10:00:00+00:00"


def _finding(rule_id: str, subject: str, level: str = "high", host: str = "web-01") -> dict:
    return {
        "rule_id": rule_id,
        "checker_id": rule_id,
        "level": level,
        "subject": subject,
        "host": host,
        "stable_token": f"token:{subject}",
        "fingerprint": f"fp-{rule_id}-{subject}",
        "evidence": {"locations": [f"/etc/{subject}:1"], "raw_lines": ["x"]},
    }


def _payload(
    *,
    run_id: str,
    started_at: str = NOW,
    findings=(),
    suppressed=(),
    tasks=(),
    coverage=(),
    algo: int = 3,
    schema: int = 1,
) -> dict:
    return {
        "snapshot_schema": schema,
        "fingerprint_algo": algo,
        "run": {"run_id": run_id, "started_at": started_at},
        "tasks": [
            {"rule_id": rule, "status": status, "source": source, "checker_id": rule}
            for rule, status, source in tasks
        ],
        "findings": list(findings),
        "suppressed": list(suppressed),
        "coverage": [
            {"name": name, "status": status, "lines": 0, "reason": ""}
            for name, status in coverage
        ],
        "warnings": [],
    }


def _ok(rule_id: str, source: str = "auth"):
    return (rule_id, "ok", source)


# ---------------------------------------------------------------- 基本三态


def test_new_finding_is_added():
    old = _payload(run_id="r1", findings=[], tasks=[_ok("ssh_brute_force")])
    new = _payload(
        run_id="r2", findings=[_finding("ssh_brute_force", "203.0.113.9")], tasks=[_ok("ssh_brute_force")]
    )

    diff = diff_payloads(old, new)

    assert diff.comparable is True
    assert [item.status for item in diff.items] == [STATUS_ADDED]
    assert diff.counts["added"] == 1


def test_vanished_finding_is_resolved_when_rule_really_ran():
    old = _payload(run_id="r1", findings=[_finding("ssh_brute_force", "a")], tasks=[_ok("ssh_brute_force")])
    new = _payload(run_id="r2", findings=[], tasks=[_ok("ssh_brute_force")])

    diff = diff_payloads(old, new)

    assert [item.status for item in diff.items] == [STATUS_RESOLVED]
    assert diff.counts["resolved"] == 1


def test_level_change_is_reported_separately():
    old = _payload(run_id="r1", findings=[_finding("p", "a", level="low")], tasks=[_ok("p")])
    new = _payload(run_id="r2", findings=[_finding("p", "a", level="high")], tasks=[_ok("p")])

    diff = diff_payloads(old, new)

    assert [item.status for item in diff.items] == [STATUS_CHANGED]
    assert diff.items[0].level_before == "low" and diff.items[0].level_after == "high"


# ---------------------------------------------------------------- 闸门一：算法/结构


def test_fingerprint_algo_mismatch_makes_everything_incomparable():
    """不拦的话会输出「旧全消失 + 新全新增」，看起来像系统被改了一轮。"""
    old = _payload(run_id="r1", findings=[_finding("p", "a")], tasks=[_ok("p")], algo=2)
    new = _payload(run_id="r2", findings=[_finding("p", "b")], tasks=[_ok("p")], algo=3)

    diff = diff_payloads(old, new)

    assert diff.comparable is False
    assert diff.items == [], "不可比时不许产出任何明细"
    assert "指纹算法版本不同" in diff.reason


def test_schema_mismatch_makes_everything_incomparable():
    old = _payload(run_id="r1", findings=[_finding("p", "a")], tasks=[_ok("p")], schema=1)
    new = _payload(run_id="r2", findings=[], tasks=[_ok("p")], schema=2)

    diff = diff_payloads(old, new)

    assert diff.comparable is False
    assert "快照结构版本不同" in diff.reason


# ---------------------------------------------------------------- 闸门二：没跑 ≠ 修好


def test_vanished_finding_with_timed_out_rule_is_undetermined_not_resolved():
    """核心用例：上一轮有、本轮任务超时 → 不能算"已修复"。"""
    old = _payload(run_id="r1", findings=[_finding("p", "a")], tasks=[_ok("p")])
    new = _payload(run_id="r2", findings=[], tasks=[("p", "timeout", "auth")])

    diff = diff_payloads(old, new)

    assert [item.status for item in diff.items] == [STATUS_UNDETERMINED]
    assert diff.counts["resolved"] == 0, "超时被当成修复了 —— 这是漏报"
    assert "timeout" in diff.items[0].reason


def test_vanished_finding_with_missing_source_is_undetermined():
    """规则本身 `ok`，但它读的日志源不存在 → 同样是"没结论"，不是"修好了"。"""
    old = _payload(
        run_id="r1",
        findings=[_finding("p", "a")],
        tasks=[_ok("p", "auth")],
        coverage=[("auth", "ok")],
    )
    new = _payload(
        run_id="r2",
        findings=[],
        tasks=[_ok("p", "auth")],
        coverage=[("auth", "missing")],
    )

    diff = diff_payloads(old, new)

    assert [item.status for item in diff.items] == [STATUS_UNDETERMINED]
    assert "auth" in diff.items[0].reason
    assert any("auth" in warning for warning in diff.warnings)


def test_new_finding_on_blocked_rule_is_undetermined():
    """反向也一样：本轮没跑成，那些"新增"也可能只是噪声。"""
    old = _payload(run_id="r1", findings=[], tasks=[_ok("p")])
    new = _payload(run_id="r2", findings=[_finding("p", "a")], tasks=[("p", "blocked", "")])

    diff = diff_payloads(old, new)

    assert [item.status for item in diff.items] == [STATUS_UNDETERMINED]


# ---------------------------------------------------------------- 指纹对齐 / 抑制


def test_finding_moving_out_of_cooldown_is_not_counted_as_new():
    """上一轮在冷静期里（suppressed）、本轮又进 findings：同一指纹，不算新增。"""
    old = _payload(run_id="r1", suppressed=[_finding("p", "a")], tasks=[_ok("p")])
    new = _payload(run_id="r2", findings=[_finding("p", "a")], tasks=[_ok("p")])

    diff = diff_payloads(old, new)

    assert diff.items == [], "同一问题改变的是发送状态，不是存在与否"
    assert diff.counts["added"] == 0


def test_unchanged_hidden_by_default_but_available_on_request():
    payload = [_finding("p", "a")]
    old = _payload(run_id="r1", findings=payload, tasks=[_ok("p")])
    new = _payload(run_id="r2", findings=payload, tasks=[_ok("p")])

    assert diff_payloads(old, new).items == []

    full = diff_payloads(old, new, include_unchanged=True)
    assert [item.status for item in full.items] == [STATUS_UNCHANGED]


# ---------------------------------------------------------------- 渲染


def test_markdown_always_has_undetermined_section_and_never_mixes_it_into_resolved():
    old = _payload(run_id="r1", findings=[_finding("p", "a"), _finding("q", "b")], tasks=[_ok("p"), _ok("q")])
    new = _payload(run_id="r2", findings=[], tasks=[_ok("p"), ("q", "timeout", "")])

    text = format_markdown(diff_payloads(old, new))

    assert "消失 · 确认修复（1）" in text
    assert "未判定（1）" in text
    assert "不计入" in text


def test_json_matches_markdown_vocabulary():
    old = _payload(run_id="r1", findings=[], tasks=[_ok("p")])
    new = _payload(run_id="r2", findings=[_finding("p", "a")], tasks=[_ok("p")])

    data = to_dict(diff_payloads(old, new))

    assert data["counts"]["added"] == 1
    assert data["items"][0]["status"] == STATUS_ADDED
    assert data["old"]["run_id"] == "r1" and data["new"]["run_id"] == "r2"
    # 可 JSON 序列化（下游要直接落盘）
    json.dumps(data, ensure_ascii=False)
