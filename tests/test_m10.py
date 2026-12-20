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
from intranet_inspection.evaluation import evaluate, metrics
from intranet_inspection.web import create_app
from intranet_inspection.web.review import Weights, score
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
