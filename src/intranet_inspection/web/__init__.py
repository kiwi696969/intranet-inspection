"""巡检快照只读，处置记录按需写入独立台账。"""
from __future__ import annotations

import hmac
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from ..cli_report import _prepare_bundle
from ..compliance import build_matrix
from ..config.loader import LoadedConfig
from ..engine.errors import EngineError
from ..engine.snapshot import SUMMARY_VERSION, payload_to_result
from ..report import build_context, render_json
from ..evaluation import evaluate
from .review import Change, Weights, journal, record, score, verify_chain

STATIC = Path(__file__).with_name("static")
ORDER = " ORDER BY created_at DESC, rowid DESC"


def _read(path: Path, run_id: str | None):
    # StateStore 打开时会建表、升级库。看板只打开已有库，绝不初始化它。
    if not path.exists():
        return [] if run_id is None else None
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        if run_id is None:
            rows = db.execute(
                "SELECT run_id, created_at, config_digest FROM run_snapshot" + ORDER + " LIMIT 100"
            )
            return [dict(row) for row in rows]
        row = db.execute("SELECT payload_json FROM run_snapshot WHERE run_id = ?", (run_id,)).fetchone()
        return json.loads(row[0]) if row else None


def _trend_rows(path: Path, limit: int = 10):
    """趋势查询索引：带保存时预计算的计数摘要。

    老库没有 ``run_summary`` 表、或摘要缺失/版本不一致/长度对不上时，相关行不带摘要字段，
    由调用方回退逐轮完整回放；只在只读连接里查询，不建表、不写回。
    """
    if not path.exists():
        return []
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        try:
            rows = db.execute(
                "SELECT s.run_id, s.created_at, s.config_digest,"
                " LENGTH(CAST(s.payload_json AS BLOB)) AS bytes,"
                " m.counts_version AS summary_version, m.total AS summary_total,"
                " m.suppressed AS summary_suppressed, m.payload_bytes AS summary_bytes"
                " FROM run_snapshot s LEFT JOIN run_summary m ON m.run_id = s.run_id"
                " ORDER BY s.created_at DESC, s.rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
        except sqlite3.OperationalError as exc:
            if "run_summary" not in str(exc):
                raise
            rows = db.execute(
                "SELECT run_id, created_at, config_digest FROM run_snapshot" + ORDER + " LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]


def _report(loaded: LoadedConfig, payload: dict):
    result = payload_to_result(payload)
    bundle, pipeline, cmap, problems = _prepare_bundle(
        loaded, result, Path("rules/compliance.yaml"), replay=True
    )
    hits = [a.finding for a in (*bundle.alerts, *bundle.suppressed)]
    matrix = build_matrix(cmap, hits, enabled_rule_ids=pipeline.enabled_rule_ids)
    targets = loaded.app.targets
    context = build_context(
        bundle, matrix=matrix, cmap=cmap, host=targets.host or "localhost",
        baseline_paths=list(targets.baseline_paths or ()),
        extra={"snapshot_replay": "未重新巡检、未重新判定告警层冷静期、未投递告警通道",
               "compliance_problems": problems},
    )
    return bundle, context


def create_app(loaded: LoadedConfig, *, review: bool = False, weights: Weights | None = None,
               operator: str = "", review_token: str | None = None) -> FastAPI:
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    path = Path(loaded.app.cache.db_path)
    ledger = path.with_name(path.name + ".review.db")
    policy = weights or Weights()
    operator_name = operator or ""
    token_value = review_token or ""
    token_cookie = "inspect_review_token"

    @app.middleware("http")
    async def local_only(request: Request, call_next):
        if request.headers.get("sec-fetch-site") == "cross-site":
            return Response(status_code=403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    @app.get("/")
    def index(token: str | None = None):
        response = FileResponse(STATIC / "index.html")
        # 浏览器地址栏带上 ?token=… 换一个 HttpOnly 同站 Cookie，之后页面里的
        # POST /api/reviews 会自动携带；令牌不出现在接口 URL 里。
        if token_value and token and hmac.compare_digest(token, token_value):
            response.set_cookie(token_cookie, token, httponly=True, samesite="strict", path="/")
        return response

    @app.get("/api/evaluation")
    def evaluation():
        return evaluate()

    @app.get("/api/reviews")
    def reviews():
        try:
            return {"enabled": review, "entries": journal(ledger), "chain": verify_chain(ledger)}
        except sqlite3.Error:
            raise HTTPException(503, "处置台账暂不可读。") from None

    @app.post("/api/reviews")
    def update(change: Change, request: Request):
        if not review:
            raise HTTPException(403, "当前为只读模式。")
        if token_value:
            supplied = (request.headers.get("x-inspect-review-token")
                        or request.cookies.get(token_cookie) or "")
            if not hmac.compare_digest(supplied, token_value):
                raise HTTPException(403, "处置访问令牌缺失或错误。")
        if (request.headers.get("origin") != str(request.base_url).rstrip("/")
                or request.headers.get("x-inspect-review") != "1"):
            raise HTTPException(403, "仅接受当前页面的处置请求。")
        try:
            runs = _read(path, None)
            if not runs or runs[0]["run_id"] != change.run_id:
                raise HTTPException(409, "只能使用最新快照，请刷新。")
            payload = _read(path, change.run_id)
            if payload is None:
                raise HTTPException(404, "快照已不存在。")
            _, view = _report(loaded, payload)
            record(ledger, change, payload, view, operator=operator_name)
        except sqlite3.Error:
            raise HTTPException(503, "无法保存，请检查台账目录及写入权限。") from None
        except (EngineError, ValueError, TypeError, KeyError, AttributeError, OSError):
            raise HTTPException(422, "快照无法用于复核。") from None
        return reviews()

    @app.get("/api/runs")
    def runs():
        try:
            return _read(path, None)
        except sqlite3.Error:
            raise HTTPException(503, "无法读取快照索引，请检查状态库和配置。") from None

    @app.get("/api/trend")
    def trend():
        # 优先读保存时预计算的摘要（仅当口径版本一致且快照长度未变）；
        # 缺摘要/旧版本/疑似被改坏时回退逐轮完整回放，坏快照仍以断点呈现。
        try:
            rows = _trend_rows(path, 10)
            for row in rows:
                size = row.pop("bytes", None)
                version = row.pop("summary_version", None)
                total = row.pop("summary_total", None)
                suppressed = row.pop("summary_suppressed", None)
                saved_bytes = row.pop("summary_bytes", None)
                if (
                    version == SUMMARY_VERSION
                    and total is not None
                    and suppressed is not None
                    and saved_bytes == size
                ):
                    row.update(total=int(total), suppressed=int(suppressed))
                    continue
                row.update(total=None, suppressed=None)
                try:
                    payload = _read(path, row["run_id"])
                    if payload is not None:
                        bundle, _ = _report(loaded, payload)
                        row.update(total=bundle.total, suppressed=bundle.suppressed_count)
                except (EngineError, ValueError, TypeError, KeyError, AttributeError, OSError):
                    # 缺失或坏快照以断点呈现，不能填成零告警。
                    continue
            return rows[::-1]
        except sqlite3.Error:
            raise HTTPException(503, "无法读取趋势，请稍后重试。") from None

    @app.get("/api/report")
    def report(run_id: str, output: Literal["view", "json"] = "view", redact: bool = False):
        try:
            payload = _read(path, run_id)
            if payload is None:
                raise HTTPException(404, "快照已不存在，请刷新列表。")
            bundle, context = _report(loaded, payload)
            if output == "json":
                return Response(render_json(bundle, context, redact=redact), media_type="application/json",
                                headers={"Content-Disposition": 'attachment; filename="inspection.json"'})
            result = {k: context[k] for k in (
                "meta", "coverage", "rules", "sections", "suppressed", "matrix", "undetermined", "extra"
            )}
            result["score"] = score(context, policy)
            return result
        except sqlite3.Error:
            raise HTTPException(503, "状态库暂不可读，请稍后重试。") from None
        except (EngineError, ValueError, TypeError, KeyError, AttributeError, OSError):
            raise HTTPException(422, "快照或规则映射无法解析，请检查版本及配置。") from None

    app.mount("/assets", StaticFiles(directory=STATIC), name="assets")
    return app
