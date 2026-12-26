"""看板只读取保存的快照，状态库、冷静期和报告目录均保持不变。"""
import json
import re
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from intranet_inspection.cli import app
from intranet_inspection.cli_report import run_report, report_from_snapshot
from intranet_inspection.config.loader import load_config
from intranet_inspection.engine.snapshot import SUMMARY_VERSION
from intranet_inspection.web import create_app
from tests.test_report_replay import make_config


@pytest.fixture
def dashboard(tmp_path):
    config = str(make_config(tmp_path))
    with TestClient(create_app(load_config(config)), base_url="http://127.0.0.1") as client:
        yield config, client


def test_web_command_binds_loopback(dashboard, monkeypatch):
    config, _ = dashboard
    options = {}
    monkeypatch.setattr("uvicorn.run", lambda app, **kw: options.update(kw))
    result = CliRunner().invoke(app, ["web", "-c", config, "--port", "8123"])
    assert result.exit_code == 0, result.output
    assert options == {"host": "127.0.0.1", "port": 8123, "proxy_headers": False}


def test_empty_dashboard_does_not_initialize_database(dashboard, tmp_path):
    _, client = dashboard
    assert client.get("/api/runs").json() == []
    assert client.get("/api/report?run_id=missing").status_code == 404
    assert not (tmp_path / "inspect.db").exists()


def test_static_assets_are_local_and_present(dashboard):
    _, client = dashboard
    index = client.get("/")
    assert "巡安" in index.text and "https://" not in index.text
    for filename in ("dashboard.js", "index.css"):
        assert f"/assets/{filename}" in index.text
        asset = client.get("/assets/" + filename)
        assert asset.status_code == 200 and asset.content
    assert client.get("/openapi.json").status_code == 404
    assert client.post("/api/runs").status_code == 405
    assert client.get("/api/runs", headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert client.get("/api/runs", headers={"host": "other.invalid"}).status_code == 400


def test_history_matches_cli_without_side_effects(dashboard, tmp_path):
    config, client = dashboard
    first = run_report(config)
    second = run_report(config)
    expected = [report_from_snapshot(config, run_id=r.run_id) for r in (second, first)]

    def files():
        return {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in tmp_path.rglob("*")
                if p.is_file() and p.suffix not in (".db-shm", ".db-wal")}

    before = files()
    assert [r["run_id"] for r in client.get("/api/runs").json()] == [second.run_id, first.run_id]
    trend = client.get("/api/trend").json()
    assert [(r["run_id"], r["total"], r["suppressed"]) for r in trend] == [
        (r.run_id, r.total, r.suppressed) for r in reversed(expected)
    ]
    for replay in expected:
        response = client.get("/api/report", params={"run_id": replay.run_id})
        assert response.headers["cache-control"] == "no-store"
        data = response.json()
        assert data["meta"]["run_id"] == replay.run_id
        assert data["meta"]["total"] == replay.total
        assert len(data["suppressed"]) == replay.suppressed
        assert data["undetermined"]["total"] == replay.undetermined
        assert data["matrix"]["covered"] == replay.covered
        assert {s["key"]: s["count"] for s in data["sections"]} == replay.counts
        export = client.get("/api/report", params={"run_id": replay.run_id, "output": "json"})
        assert "attachment" in export.headers["content-disposition"]
        assert export.json()["meta"]["run_id"] == replay.run_id
        assert export.json()["extra"]["snapshot_replay"]
    assert files() == before


def test_bad_snapshot_is_not_an_empty_success(dashboard, tmp_path):
    config, client = dashboard
    run = run_report(config)
    with sqlite3.connect(tmp_path / "inspect.db") as db:
        db.execute("UPDATE run_snapshot SET payload_json = 'broken'")
    response = client.get("/api/report", params={"run_id": run.run_id})
    assert response.status_code == 422
    assert str(tmp_path) not in response.text
    assert client.get("/api/trend").json()[0]["total"] is None


def test_trend_uses_versioned_summary_without_replay(dashboard, tmp_path, monkeypatch):
    config, client = dashboard
    first = run_report(config)
    second = run_report(config)
    expected = [(first.run_id, first.total, first.suppressed), (second.run_id, second.total, second.suppressed)]
    with sqlite3.connect(tmp_path / "inspect.db") as db:
        rows = db.execute(
            "SELECT run_id, counts_version, total, suppressed FROM run_summary"
        ).fetchall()
    assert len(rows) == 2
    assert all(row[1] == SUMMARY_VERSION for row in rows)
    assert {row[0]: (row[2], row[3]) for row in rows} == {
        first.run_id: (first.total, first.suppressed),
        second.run_id: (second.total, second.suppressed),
    }

    import intranet_inspection.web as web_mod

    def boom(*args, **kwargs):
        raise AssertionError("摘要有效时不应回退逐轮回放")

    monkeypatch.setattr(web_mod, "_report", boom)
    trend = client.get("/api/trend").json()
    assert [(r["run_id"], r["total"], r["suppressed"]) for r in trend] == expected
    assert all(set(r) == {"run_id", "created_at", "config_digest", "total", "suppressed"} for r in trend)


def test_trend_falls_back_when_summary_stale_or_missing(dashboard, tmp_path, monkeypatch):
    config, client = dashboard
    first = run_report(config)
    second = run_report(config)
    with sqlite3.connect(tmp_path / "inspect.db") as db:
        db.execute("UPDATE run_summary SET counts_version = ? WHERE run_id = ?",
                   (SUMMARY_VERSION + 1, first.run_id))
        db.execute("DELETE FROM run_summary WHERE run_id = ?", (second.run_id,))

    import intranet_inspection.web as web_mod

    replayed = []
    original = web_mod._report

    def counting(loaded, payload):
        replayed.append(payload["run"]["run_id"])
        return original(loaded, payload)

    monkeypatch.setattr(web_mod, "_report", counting)
    trend = client.get("/api/trend").json()
    assert [(r["run_id"], r["total"], r["suppressed"]) for r in trend] == [
        (first.run_id, first.total, first.suppressed),
        (second.run_id, second.total, second.suppressed),
    ]
    assert set(replayed) == {first.run_id, second.run_id}


def test_trend_falls_back_on_legacy_database_without_summary_table(dashboard, tmp_path, monkeypatch):
    config, client = dashboard
    first = run_report(config)
    with sqlite3.connect(tmp_path / "inspect.db") as db:
        db.execute("DROP TABLE run_summary")

    import intranet_inspection.web as web_mod

    calls = []
    original = web_mod._report

    def counting(loaded, payload):
        calls.append(payload["run"]["run_id"])
        return original(loaded, payload)

    monkeypatch.setattr(web_mod, "_report", counting)
    trend = client.get("/api/trend").json()
    assert calls == [first.run_id]
    assert [(r["run_id"], r["total"], r["suppressed"]) for r in trend] == [
        (first.run_id, first.total, first.suppressed)
    ]


def test_report_json_optional_redaction(dashboard):
    config, client = dashboard
    run = run_report(config)
    full = client.get("/api/report", params={"run_id": run.run_id, "output": "json"}).json()
    redacted = client.get("/api/report", params={
        "run_id": run.run_id, "output": "json", "redact": 1
    }).json()
    assert redacted["extra"].get("redacted") is True
    assert "redacted" not in full["extra"]
    full_lines = [line for a in full["report"]["alerts"] for line in a["evidence"]["raw_lines"]]
    red_lines = [line for a in redacted["report"]["alerts"]
                 for line in a["evidence"]["raw_lines"]]
    assert full_lines and len(red_lines) == len(full_lines)
    assert all("已脱敏" in line for line in red_lines)
    full_text = json.dumps(full, ensure_ascii=False)
    red_text = json.dumps(redacted, ensure_ascii=False)
    assert re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", full_text)
    assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", red_text)
    for line in full_lines:
        assert line not in red_text
    assert [a["fingerprint"] for a in redacted["report"]["alerts"]] == [
        a["fingerprint"] for a in full["report"]["alerts"]
    ]


def test_package_excludes_frontend_dependencies(tmp_path: Path):
    from scripts.package import collect_files

    frontend = tmp_path / "frontend"
    (frontend / "node_modules").mkdir(parents=True)
    (frontend / "node_modules" / "ignore.js").touch()
    (frontend / "main.ts").touch()
    assert collect_files(tmp_path) == [frontend / "main.ts"]
