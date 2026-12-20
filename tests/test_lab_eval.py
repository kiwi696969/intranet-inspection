"""靶场评分器（scripts/eval_lab.py）：检出率 / 误报率口径的单元测试。"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]


def _load_eval():
    spec = importlib.util.spec_from_file_location("eval_lab", REPO / "scripts" / "eval_lab.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


eval_lab = _load_eval()


def _finding(rule_id: str, subject: str, **extra):
    return {"rule_id": rule_id, "subject": subject, "title": extra.get("title", ""), **extra}


TRUTH = [
    {"id": "A-1", "expected_rule": "suid_unexpected", "match": "bs_payload", "defect": "suid"},
    {"id": "A-2", "expected_rule": "uid_zero_account", "match": "backdoor", "defect": "uid0"},
    {"id": "A-3", "expected_rule": "uid_zero_account", "match": "testuser", "defect": "empty pw"},
    {"id": "A-4", "expected_rule": None, "defect": "no rule yet"},
]


def test_all_matched_no_fp():
    findings = [
        _finding("suid_unexpected", "/tmp/bs_payload"),
        _finding("uid_zero_account", "backdoor"),
        _finding("uid_zero_account", "testuser"),
    ]
    report = eval_lab.evaluate(findings, TRUTH)
    assert report["planted_mapped"] == 3
    assert report["detected"] == 3
    assert report["detection_rate"] == 1.0
    assert report["false_positive_findings"] == 0
    assert report["false_positive_rate"] == 0.0
    assert report["missed"] == []
    # 没有 expected_rule 的条目不进分母，单独列出
    assert [x["id"] for x in report["unmapped"]] == ["A-4"]


def test_match_filters_same_rule_findings():
    """同一规则两条 defect：match 子串要能区分，不能随便撞上第一条就算命中。"""
    findings = [_finding("uid_zero_account", "testuser")]
    report = eval_lab.evaluate(findings, [TRUTH[1], TRUTH[2]])
    assert report["detected"] == 1
    assert report["detection_rate"] == 0.5
    assert [x["id"] for x in report["missed"]] == ["A-2"]


def test_duplicate_findings_for_same_defect_all_count_true_positive():
    """testuser 同时命中 passwd 空口令与 shadow 空口令 → 两条都应算真阳性，不算 1 条误报。"""
    findings = [_finding("uid_zero_account", "testuser"), _finding("uid_zero_account", "testuser")]
    report = eval_lab.evaluate(findings, [TRUTH[2]])
    assert report["true_positive_findings"] == 2
    assert report["false_positive_findings"] == 0
    assert report["total_findings"] == 2


def test_unrelated_finding_is_false_positive():
    findings = [_finding("suid_unexpected", "/tmp/bs_payload"), _finding("cron_suspicious", "x")]
    report = eval_lab.evaluate(findings, [TRUTH[0]])
    assert report["detected"] == 1
    assert report["false_positive_findings"] == 1
    assert report["false_positive_rate"] == 0.5
    assert report["false_positives"][0]["rule_id"] == "cron_suspicious"


def test_no_findings_gives_zero_rates_not_crash():
    report = eval_lab.evaluate([], TRUTH)
    assert report["detected"] == 0
    assert report["detection_rate"] == 0.0
    assert report["false_positive_rate"] == 0.0
    assert report["false_positive_findings"] == 0


def test_match_can_look_into_evidence_locations():
    findings = [
        _finding("world_writable_sensitive", "/x", evidence={"locations": ["/lab/etc/cron.d"]}),
    ]
    truth = [{"id": "P-1", "expected_rule": "world_writable_sensitive", "match": "cron.d"}]
    assert eval_lab.evaluate(findings, truth)["detected"] == 1


def test_load_latest_findings_reads_state_store(tmp_path):
    from intranet_inspection.engine import StateStore

    db = tmp_path / "inspect.db"
    store = StateStore(str(db))
    store.save_snapshot("run-a", {"findings": [_finding("ssh_root_login", "1.2.3.4")]})
    store.save_snapshot("run-b", {"findings": []})
    store.close()

    run_id, findings = eval_lab.load_latest_findings(db, "run-a")
    assert run_id == "run-a" and findings[0]["rule_id"] == "ssh_root_login"
    _, latest = eval_lab.load_latest_findings(db)
    assert latest == []

    with pytest.raises(LookupError):
        eval_lab.load_latest_findings(db, "no-such-run")


def test_main_gate_exit_codes(tmp_path):
    from intranet_inspection.engine import StateStore

    db = tmp_path / "inspect.db"
    store = StateStore(str(db))
    store.save_snapshot("r1", {"findings": [_finding("uid_zero_account", "testuser")]})
    store.close()

    truth = tmp_path / "truth.yaml"
    truth.write_text(
        "- id: X-1\n  expected_rule: uid_zero_account\n  match: testuser\n"
        "- id: X-2\n  expected_rule: suid_unexpected\n  match: bs_payload\n",
        encoding="utf-8",
    )
    assert eval_lab.main(["--db", str(db), "--truth", str(truth), "--json"]) == 1
    # 放宽检出阈值后同一轮应通过（误报率 0）
    assert eval_lab.main(["--db", str(db), "--truth", str(truth), "--min-detection", "0.5"]) == 0


def test_bad_truth_type_is_rejected(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("just a string\n", encoding="utf-8")
    assert eval_lab.main(["--db", str(tmp_path / "nope.db"), "--truth", str(bad)]) == 2
