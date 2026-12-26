"""End-to-end checks use independent temporary workspaces and sample logs only."""
import json
import sqlite3
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from intranet_inspection.cli import app
from intranet_inspection.cli_report import run_report
from intranet_inspection.config.loader import load_config
from intranet_inspection.evaluation import evaluate, metrics, wilson
from intranet_inspection.web import create_app
from intranet_inspection.web.review import Weights, score, verify_chain
from tests.test_report_replay import make_config

HOST = "http://127.0.0.1"
HEADERS = {"Origin": HOST, "X-Inspect-Review": "1"}


@pytest.fixture
def case(tmp_path):
    config = make_config(tmp_path)
    raw = yaml.safe_load(config.read_text(encoding="utf8"))
    files = raw["targets"]["log_sources"][0]["candidates"]
    log = tmp_path / "auth.log"
    log.write_bytes(Path(files[0]).read_bytes())
    files[0] = log.as_posix()
    config.write_text(yaml.safe_dump(raw), encoding="utf8")
    run = run_report(str(config), mode="full")
    loaded = load_config(str(config))
    with TestClient(create_app(loaded, review=True), base_url=HOST) as client:
        result = client.get("/api/report", params={"run_id": run.run_id}).json()
        fp = next(a["fingerprint"] for s in result["sections"] for a in s["alerts"]
                  if a["rule_id"] == "ssh_brute_force")
        change = dict(state="working", note="检查样本", fingerprint=fp, version=0, run_id=run.run_id)
        yield client, change, str(config), log


def send(client, change, expected=200):
    res = client.post("/api/reviews", headers=HEADERS, json=change)
    assert res.status_code == expected, res.text
    if expected == 200:
        change["version"] = res.json()["entries"][0]["version"]
    return res.json()


def test_review_guard(case, tmp_path):
    client, change, config, _ = case
    with TestClient(create_app(load_config(config)), base_url=HOST) as reader:
        send(reader, change, 403)
    assert client.post("/api/reviews", json=change).status_code == 403
    send(client, dict(change, note="   "), 422)
    send(client, dict(change, fingerprint="unknown"), 404)
    send(client, dict(change, state="resolved"), 409)
    assert not (tmp_path / "inspect.db.review.db").exists()


def test_journal_is_independent_and_reopenable(case, tmp_path):
    client, change, config, _ = case
    path = tmp_path / "inspect.db"
    original = path.read_bytes()
    send(client, change)
    send(client, dict(change, version=0), 409)
    change.update(state="false_positive")
    send(client, change)
    change.update(state="open")
    send(client, change)
    with TestClient(create_app(load_config(config)), base_url=HOST) as reader:
        log = reader.get("/api/reviews").json()
        assert not log["enabled"]
        assert [e["state"] for e in log["entries"]] == ["open", "false_positive", "working"]
    assert path.read_bytes() == original


def queue(client, change):
    send(client, change)
    change["state"] = "pending"
    send(client, change)
    change["state"] = "resolved"


def test_suppression_is_not_resolution(case):
    client, change, config, _ = case
    queue(client, change)
    first = client.get("/api/report", params={"run_id": change["run_id"]}).json()
    newer = run_report(config, mode="full")
    send(client, change, 409)
    change["run_id"] = newer.run_id
    second = client.get("/api/report", params={"run_id": newer.run_id}).json()
    assert any(a["fingerprint"] == change["fingerprint"] for a in second["suppressed"])
    assert first["score"]["value"] == second["score"]["value"]
    assert "仍命中" in send(client, change, 409)["detail"]


def test_close_after_new_clean_full_run(case):
    client, change, config, log = case
    queue(client, change)
    log.write_text("2026-11-08T13:21:02+08:00 lab service: OK\n", encoding="utf8")
    change["run_id"] = run_report(config, mode="full").run_id
    assert send(client, change)["entries"][0]["state"] == "resolved"
    change["state"] = "open"
    send(client, change)


@pytest.mark.parametrize("issue", ["incomplete", "changed", "incremental", "early", "unreadable", "algo"])
def test_unverifiable_snapshot_keeps_case_pending(case, tmp_path, issue):
    client, change, config, log = case
    queue(client, change)
    log.write_text("2026-11-08T13:21:02+08:00 lab service: OK\n", encoding="utf8")
    change["run_id"] = run_report(config, mode="full").run_id
    with sqlite3.connect(tmp_path / "inspect.db") as db:
        key = (change["run_id"],)
        raw = json.loads(db.execute("SELECT payload_json FROM run_snapshot WHERE run_id=?", key).fetchone()[0])
        if issue == "incomplete":
            next(t for t in raw["tasks"] if t["rule_id"] == "ssh_brute_force")["status"] = "timeout"
        elif issue == "changed":
            raw["run"]["config_digest"] = "other"
        elif issue == "incremental":
            raw["run"]["mode"] = issue
        elif issue == "early":
            raw["run"]["started_at"] = "2020-01-01T00:00:00+00:00"
        elif issue == "unreadable":
            raw["coverage"][0]["status"] = issue
        else:
            raw["fingerprint_algo"] = 1
        db.execute("UPDATE run_snapshot SET payload_json=? WHERE run_id=?", (json.dumps(raw), *key))
    send(client, change, 409)
    assert client.get("/api/reviews").json()["entries"][0]["state"] == "pending"


def test_score_limits_and_deduplication():
    row = dict(fingerprint="x", severity="medium")
    view = dict(sections=[dict(alerts=[row])], suppressed=[dict(row, severity="high")],
                rules=dict(rows=[dict(rule_id="test", verdict="已执行")]), undetermined=dict(total=2))
    assert score(view, Weights())["value"] == 91
    assert score(view, Weights(high=100))["value"] == 0
    view["rules"]["rows"] = []
    assert score(view, Weights())["value"] is None


def test_evaluate_offline():
    data = evaluate()
    assert data == json.loads(CliRunner().invoke(app, ["evaluate"]).stdout)
    assert len(data["groups"]) == 2
    assert [data["metrics"][k] for k in ("TP", "FP", "TN", "FN")] == [11, 1, 11, 1]
    assert data["metrics"]["recall"] == pytest.approx(11/12)
    assert metrics([])["precision"] is None
    assert metrics([{"result":"TN"}])["recall"] is None


def test_evaluation_without_database(tmp_path):
    loaded = load_config(str(make_config(tmp_path)))
    with TestClient(create_app(loaded), base_url=HOST) as client:
        assert client.get("/api/evaluation").json() == evaluate()
        assert not (tmp_path / "inspect.db").exists()


def test_evaluate_coverage_and_intervals():
    data = evaluate()
    assert data["version"] == "synthetic-v2"
    assert data["source"] == "synthetic"
    assert data["coverage"]["builtin_total"] == 12
    assert data["coverage"]["builtin_covered"] == ["file_integrity"]
    assert len(data["coverage"]["builtin_uncovered"]) == 11
    assert data["ci95"]["recall"][0] <= data["metrics"]["recall"] <= data["ci95"]["recall"][1]
    assert {(e["group"], e["label"], e["result"]) for e in data["errors"]} == {
        ("服务延迟日志", "计划维护期间的延迟", "FP"),
        ("服务延迟日志", "两次严重延迟已影响服务", "FN"),
    }
    assert wilson(0, 0) is None
    assert wilson(12, 12)[1] == 1.0
    assert wilson(0, 12)[0] == 0.0


def test_evaluate_external_dataset(tmp_path):
    dataset = {
        "name": "授权盲测样例",
        "groups": [
            {"name": "服务延迟盲测", "kind": "log_pattern", "cases": [
                {"id": "L1", "label": "持续延迟", "seconds": [0, 10, 20], "expected": True},
                {"id": "L2", "label": "孤立延迟", "seconds": [0], "expected": False},
                {"id": "L3", "label": "漏报样例", "seconds": [0, 15], "expected": True},
            ]},
            {"name": "文件变更盲测", "kind": "file_integrity", "cases": [
                {"label": "内容修改", "before": "a", "after": "b", "expected": True},
                {"label": "保持", "before": "a", "after": "a", "expected": False},
            ]},
        ],
    }
    path = tmp_path / "blind.json"
    path.write_text(json.dumps(dataset, ensure_ascii=False), encoding="utf-8")
    data = evaluate(path)
    assert data["version"] == "external-v1" and data["source"] == "external"
    assert data["dataset"] == "授权盲测样例"
    assert [data["metrics"][k] for k in ("TP", "FP", "TN", "FN")] == [2, 0, 2, 1]
    assert data["groups"][0]["metrics"]["recall"] == pytest.approx(1 / 2)
    assert data["groups"][1]["metrics"]["precision"] == 1
    assert data["errors"] == [{"group": "服务延迟盲测", "id": "L3", "label": "漏报样例",
                               "expected": True, "actual": False, "result": "FN"}]
    assert "未纳入盲测" in data["coverage"]["note"]
    result = CliRunner().invoke(app, ["evaluate", "--dataset", str(path)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == data


def test_evaluate_external_dataset_rejects_bad_file(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text('{"groups":[{"name":"坏样本","kind":"log_pattern","cases":[{"expected":true}]}]}',
                   encoding="utf-8")
    result = CliRunner().invoke(app, ["evaluate", "--dataset", str(bad)])
    assert result.exit_code == 1
    assert "无法读取标注样本" in result.output
    unknown = tmp_path / "unknown.json"
    unknown.write_text('{"groups":[{"name":"未知类型","kind":"dns","cases":[]}]}', encoding="utf-8")
    assert CliRunner().invoke(app, ["evaluate", "--dataset", str(unknown)]).exit_code == 1
    assert CliRunner().invoke(app, ["evaluate", "--dataset", str(tmp_path / "missing.json")]).exit_code == 1


def test_review_token_operator_and_chain(case, tmp_path):
    _, change, config, _ = case
    with TestClient(create_app(load_config(config), review=True, review_token="tok-123",
                               operator="alice"), base_url=HOST) as client:
        missing = client.post("/api/reviews", headers=HEADERS, json=change)
        assert missing.status_code == 403 and "令牌" in missing.json()["detail"]
        wrong = client.post("/api/reviews", headers={**HEADERS, "X-Inspect-Review-Token": "bad"},
                            json=change)
        assert wrong.status_code == 403
        assert client.get("/?token=wrong").cookies.get("inspect_review_token") is None
        assert client.get("/?token=tok-123").status_code == 200
        assert client.cookies.get("inspect_review_token") == "tok-123"
        token_headers = {**HEADERS, "X-Inspect-Review-Token": "tok-123"}
        # 页面带上正确 token 参数后可凭 HttpOnly Cookie 写入
        first = client.post("/api/reviews", headers=HEADERS, json=change)
        assert first.status_code == 200, first.text
        data = first.json()
        entry = data["entries"][0]
        assert entry["operator"] == "alice"
        assert len(entry["entry_hash"]) == 64 and entry["prev_hash"] == ""
        assert data["chain"] == {"ok": True, "entries": 1, "broken_at": None, "reason": ""}

        change["version"] = entry["version"]
        change["state"] = "false_positive"
        change["operator"] = "bob"
        second = client.post("/api/reviews", headers=token_headers, json=change)
        assert second.status_code == 200, second.text
        data2 = second.json()
        assert data2["entries"][0]["operator"] == "bob"
        rows = sorted(data2["entries"], key=lambda e: e["version"])
        assert rows[1]["prev_hash"] == rows[0]["entry_hash"]
        assert data2["chain"]["ok"] is True and data2["chain"]["entries"] == 2

    ledger = tmp_path / "inspect.db.review.db"
    assert verify_chain(ledger)["ok"] is True
    with sqlite3.connect(ledger) as db:
        db.execute("UPDATE review SET note = 'tampered' WHERE version = ?", (rows[0]["version"],))
    broken = verify_chain(ledger)
    assert broken["ok"] is False and broken["broken_at"] == rows[0]["version"]
    assert "哈希链" in broken["reason"]


def test_review_legacy_ledger_gets_columns_and_chain(case, tmp_path):
    """升级前没有 operator/哈希列的台账，写入时补列并只在有哈希的条目上校验链。"""
    _, change, config, _ = case
    ledger = tmp_path / "inspect.db.review.db"
    with sqlite3.connect(ledger) as db:
        db.execute("CREATE TABLE review (version INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL,"
                   " state TEXT NOT NULL, note TEXT NOT NULL, recorded TEXT NOT NULL,"
                   " run_id TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL,"
                   " digest TEXT NOT NULL, algo INTEGER NOT NULL)")
    with TestClient(create_app(load_config(config), review=True, operator="alice"),
                    base_url=HOST) as client:
        result = client.post("/api/reviews", headers=HEADERS, json=change)
        assert result.status_code == 200, result.text
        data = result.json()
        assert data["chain"]["ok"] is True and data["chain"]["entries"] == 1
        assert data["entries"][0]["operator"] == "alice"
