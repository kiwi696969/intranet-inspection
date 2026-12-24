"""Local case journal. Never writes to the inspection database."""
from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from ..models import FINGERPRINT_ALGO_VERSION


class Weights(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    high: int = Field(5, ge=1, le=100)
    medium: int = Field(3, ge=1, le=100)
    low: int = Field(1, ge=0, le=100)
    info: int = Field(0, ge=0, le=100)
    gap: int = Field(2, ge=1, le=100)


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    fingerprint: str = Field(min_length=1, max_length=128)
    run_id: str = Field(min_length=1, max_length=160)
    state: Literal["working", "pending", "resolved", "false_positive", "open"]
    note: str = Field(min_length=1, max_length=500)
    version: int = Field(ge=0)


TRANSITIONS = {
    "open": {"working", "false_positive"},
    "working": {"pending", "false_positive", "open"},
    "pending": {"working", "resolved", "false_positive"},
    "false_positive": {"open"},
    "resolved": {"open"},
}


def alerts(view):
    return [a for group in view["sections"] for a in group["alerts"]] + view["suppressed"]


def score(view, weights: Weights):
    rates = weights.model_dump()
    seen = {}
    for alert in alerts(view):
        key = alert["fingerprint"]
        if key not in seen or rates[alert["severity"]] > rates[seen[key]["severity"]]:
            seen[key] = alert
    lines = []
    for level in ("high", "medium", "low", "info"):
        ids = [key for key, a in seen.items() if a["severity"] == level]
        lines.append(dict(level=level, count=len(ids), weight=rates[level],
                          deduction=len(ids) * rates[level], fingerprints=ids))
    gaps = view["undetermined"]["total"]
    lines.append(dict(level="gap", count=gaps, weight=weights.gap, deduction=gaps * weights.gap,
                      fingerprints=[]))
    missing = [r["rule_id"] for r in view["rules"]["rows"] if r["verdict"] != "已执行"]
    valid = any(r["verdict"] == "已执行" for r in view["rules"]["rows"])
    deduction = sum(line["deduction"] for line in lines)
    return dict(value=max(0, 100 - deduction) if valid else None, deduction=deduction,
                provisional=bool(gaps or missing or not valid), missing=missing, lines=lines)


_SCHEMA = """CREATE TABLE IF NOT EXISTS review (
    version INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL, state TEXT NOT NULL,
    note TEXT NOT NULL, recorded TEXT NOT NULL, run_id TEXT NOT NULL,
    rule_id TEXT NOT NULL, title TEXT NOT NULL, digest TEXT NOT NULL, algo INTEGER NOT NULL
)"""


def journal(path: Path):
    if not path.exists():
        return []
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        return [dict(row) for row in db.execute("SELECT * FROM review ORDER BY version DESC")]


def check_resolution(change, prior, payload, view):
    """Require a later complete observation of this rule, including suppressed findings."""
    run = payload["run"]
    if any(a["fingerprint"] == change.fingerprint for a in alerts(view)):
        raise HTTPException(409, "本轮仍命中该指纹，抑制也不能认定为修复。")
    if (not prior["digest"] or run.get("config_digest") != prior["digest"]
            or payload.get("fingerprint_algo") != prior["algo"]
            or prior["algo"] != FINGERPRINT_ALGO_VERSION):
        raise HTTPException(409, "配置或指纹版本不一致，无法核实。")
    if (run["mode"] != "full" or run["run_id"] == prior["run_id"]
            or datetime.fromisoformat(run["started_at"]) <= datetime.fromisoformat(prior["recorded"])):
        raise HTTPException(409, "请在提交复核后再完成一轮全量巡检。")
    rule = prior["rule_id"]
    tasks = [t for t in payload["tasks"] if t["rule_id"] == rule]
    sources = {s["name"]: s["status"] for s in payload["coverage"]}
    verdicts = [r["verdict"] for r in view["rules"]["rows"] if r["rule_id"] == rule]
    if (not tasks or not verdicts or any(v != "已执行" for v in verdicts)
            or any(t["status"] != "ok" or (t["source"] and sources.get(t["source"]) != "ok")
                   for t in tasks)
            or any(rule in u.get("object", "") for u in view["undetermined"]["rows"])
            or any(c.get("status") == "pending" for c in payload.get("checkpoints", []))):
        raise HTTPException(409, "原规则未完整执行或数据源不可用，不能关闭。")


def record(path: Path, change: Change, payload, view):
    if payload["run"]["run_id"] != change.run_id:
        raise HTTPException(409, "快照标识不一致。")
    match = next((a for a in alerts(view) if a["fingerprint"] == change.fingerprint), None)
    if not path.exists():
        if not match:
            raise HTTPException(404, "未找到对应告警。")
        if change.version != 0 or change.state not in TRANSITIONS["open"]:
            raise HTTPException(409, "请先登记处置。")
    with closing(sqlite3.connect(path)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE")
        db.execute(_SCHEMA)
        db.execute("CREATE INDEX IF NOT EXISTS by_alert ON review(fingerprint,version)")
        prior = db.execute("SELECT * FROM review WHERE fingerprint=? ORDER BY version DESC LIMIT 1",
                           (change.fingerprint,)).fetchone()
        if change.version != (prior["version"] if prior else 0):
            raise HTTPException(409, "记录已更新，请刷新后重试。")
        if change.state not in TRANSITIONS[prior["state"] if prior else "open"]:
            raise HTTPException(409, "不能跳过处置与复核步骤。")
        if change.state == "resolved":
            check_resolution(change, prior, payload, view)
        if not match and not prior:
            raise HTTPException(404, "未找到对应告警。")
        # Preserve the original configuration while processing an existing case.
        new_cycle = prior is None or (change.state == "open" and match is not None)
        source = match if new_cycle else prior
        digest = payload["run"]["config_digest"] if new_cycle else prior["digest"]
        algo = payload.get("fingerprint_algo", -1) if new_cycle else prior["algo"]
        db.execute("""INSERT INTO review(fingerprint,state,note,recorded,run_id,rule_id,title,digest,algo)
                      VALUES(?,?,?,?,?,?,?,?,?)""",
                   (change.fingerprint, change.state, change.note, datetime.now(timezone.utc).isoformat(),
                    change.run_id, source["rule_id"], source["title"], digest, algo))
