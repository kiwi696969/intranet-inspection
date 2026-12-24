"""看板只读取保存的快照，状态库、冷静期和报告目录均保持不变。"""
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from intranet_inspection.cli import app
from intranet_inspection.cli_report import run_report, report_from_snapshot
from intranet_inspection.config.loader import load_config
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


def test_package_excludes_frontend_dependencies(tmp_path: Path):
    from scripts.package import collect_files

    frontend = tmp_path / "frontend"
    (frontend / "node_modules").mkdir(parents=True)
    (frontend / "node_modules" / "ignore.js").touch()
    (frontend / "main.ts").touch()
    assert collect_files(tmp_path) == [frontend / "main.ts"]
