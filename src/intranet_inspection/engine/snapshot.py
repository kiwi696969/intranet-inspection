"""一轮巡检的**快照**：把 ``RunResult`` 变成可落库、可回放的 JSON（M5 / FR-8 引擎侧）。

为什么必须有它
--------------
``inspect report`` 曾经只能"现场跑一轮再出报告"，根因是 ``RunResult`` 只活在内存里：
引擎把指纹、源缓存、汇总数写进了状态库，**但每条 Finding 的证据行没落库**。
报告想读"这一轮到底报了什么"时，唯一办法是重新跑一遍 —— 而重跑会拿到新的
``run_id``、新的时间戳，冷静期还会把大部分告警压下去，最后报告被写成
「0 条告警」。那不是记录，那是**又发生了一件事**。

所以每轮结束写一份快照，报告默认从快照回放。

存什么、不存什么
----------------
存：run 元信息、``tasks``（含每条的 findings）、``findings``、``suppressed``、
``coverage``、``warnings``、``reused_sources``、``checkpoints``。

不存：``counts`` / ``exit_code`` / ``duration_ms`` / ``fingerprint`` —— 全都能由上面
这些重算。存派生值意味着同一份快照里可能存在两个互相矛盾的数，而"该信哪个"
没有答案。宁可每次重算。

``tasks.status`` 必须存，这一点尤其容易漏：``TaskResult.findings`` 为空有三种含义
——**跑了没命中** / **超时放弃等待** / **依赖的日志源本轮没读到**。只回放 findings
会把后两种读成第一种「没问题」，而它们其实是「没查」。这正是契约 §5.4
「读不到 ≠ 没问题」在检查项维度上的同一件事。

回放的保真度边界（说清楚，不含糊）
----------------------------------
快照回放的是**引擎层**的结论：哪些发现过了冷静期（``findings``），哪些被压住
（``suppressed``，原因统一写 "engine_cooldown"）。**告警层（C 的 ``AlertPipeline``）
自己的冷静期判定不在本快照里** —— 那一层是报告生成时才跑的，且它的状态在
``alert_state.json``。所以回放时**必须绕开那一层的去重**（否则对同一轮做第二次
报告会被自己的去重库全部压掉），代价是「告警层当时的抑制条数」无法逐条还原。
这不是遗漏，是分层的结果；报告里会显式写出「快照回放、未重新判定告警层冷静期」。
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from ..models import FINGERPRINT_ALGO_VERSION
from ..reader import SourceCoverage
from . import task as task_mod
from .errors import EngineError
from .state import finding_from_dict, finding_to_dict

#: 快照结构版本。**与 ``SCHEMA_VERSION``（状态库表结构）无关** ——
#: 加一列不影响快照，改快照字段才 +1。回放方只认自己认识的那一版，
#: 不认识的宁可拒绝，也不要"尽量猜着读"：读错的快照会写出一份像模像样但错误的报告。
SNAPSHOT_SCHEMA = 1

#: 趋势计数摘要（``run_summary``）的规则版本。受影响的口径包括：
#: 告警去重/抑制、未判定判定（``undetermined_reason``）、数据源缺失合成与
#: ``escalate_unreadable`` 合并。**口径一变就 +1** —— 趋势接口只采用版本一致的
#: 摘要，旧摘要自动回退逐轮完整回放（不会把旧口径的数字当新口径用）。
SUMMARY_VERSION = 1


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


def _as_datetime(value: Any, field_name: str) -> datetime:
    try:
        moment = datetime.fromisoformat(str(value))
    except (TypeError, ValueError) as exc:
        raise EngineError(
            f"快照字段 run.{field_name} 不是合法时间：{value!r}"
        ) from exc
    # 老快照/手写的 ISO 串可能没有时区。补 UTC 而不是本地时区：
    # 补本地会让同一份快照在不同机器上回放出不同的时长
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


# ------------------------------------------------------------------ 写
def _task_to_dict(task: Any) -> dict[str, Any]:
    return {
        "rule_id": str(getattr(task, "rule_id", "") or ""),
        "checker_id": str(getattr(task, "checker_id", "") or ""),
        "status": str(getattr(task, "status", "") or ""),
        "duration_ms": round(_float(getattr(task, "duration_ms", 0.0)), 3),
        "message": str(getattr(task, "message", "") or ""),
        "source": str(getattr(task, "source", "") or ""),
        "findings": [finding_to_dict(f) for f in (getattr(task, "findings", ()) or ())],
    }


def _coverage_to_dict(item: Any) -> dict[str, Any]:
    return {
        "name": str(getattr(item, "name", "") or ""),
        "path": getattr(item, "path", None),
        "status": str(getattr(item, "status", "") or ""),
        "lines": _int(getattr(item, "lines", 0)),
        "reason": str(getattr(item, "reason", "") or ""),
    }


def result_to_payload(result: Any) -> dict[str, Any]:
    """``RunResult`` → 可 JSON 序列化的快照。

    参数用鸭子类型（``Any``）而不是 ``RunResult``：本模块被 ``runner._persist``
    调用，而 ``runner`` 在模块级导入本模块。真写死类型就得反向导入，成环。
    """
    return {
        "snapshot_schema": SNAPSHOT_SCHEMA,
        # 指纹算法版本进快照：回放时若与当前程序不一致，报告必须说出来 ——
        # 否则"回放出来的指纹和库里对不上"会被当成 bug 排查半天
        "fingerprint_algo": FINGERPRINT_ALGO_VERSION,
        "run": {
            "run_id": str(getattr(result, "run_id", "") or ""),
            "started_at": _iso(result.started_at),
            "finished_at": _iso(result.finished_at),
            "mode": str(getattr(result, "mode", "") or ""),
            "dry_run": bool(getattr(result, "dry_run", True)),
            "config_digest": str(getattr(result, "config_digest", "") or ""),
        },
        "tasks": [_task_to_dict(t) for t in (getattr(result, "tasks", ()) or ())],
        "findings": [
            finding_to_dict(f) for f in (getattr(result, "findings", ()) or ())
        ],
        "suppressed": [
            finding_to_dict(f) for f in (getattr(result, "suppressed", ()) or ())
        ],
        "coverage": [
            _coverage_to_dict(c) for c in (getattr(result, "coverage", ()) or ())
        ],
        "warnings": [str(w) for w in (getattr(result, "warnings", ()) or ())],
        "reused_sources": {
            str(name): bool(flag)
            for name, flag in (getattr(result, "reused_sources", {}) or {}).items()
        },
        "checkpoints": [
            dict(item) for item in (getattr(result, "checkpoints", ()) or ())
        ],
    }


# ------------------------------------------------------------------ 读
def payload_to_result(payload: Mapping[str, Any]) -> Any:
    """快照 → ``RunResult``。结构不认识就抛 :class:`EngineError`，**不猜**。"""
    # 局部导入：``runner`` 在模块级导入本模块，顶层互相导入会成环
    from .runner import RunResult

    if not isinstance(payload, Mapping):
        raise EngineError(f"快照内容不是对象（收到 {type(payload).__name__}），无法回放")

    schema = payload.get("snapshot_schema")
    if schema != SNAPSHOT_SCHEMA:
        raise EngineError(
            f"快照结构版本为 {schema!r}，本程序只认 {SNAPSHOT_SCHEMA}；"
            "快照由更新版本的程序写入，请升级后再回放（不猜着读旧结构）"
        )

    run = payload.get("run")
    if not isinstance(run, Mapping):
        raise EngineError("快照缺少 run 段，无法回放")

    tasks: list[task_mod.TaskResult] = []
    for raw in payload.get("tasks") or ():
        if not isinstance(raw, Mapping):
            continue
        tasks.append(
            task_mod.TaskResult(
                rule_id=str(raw.get("rule_id") or ""),
                checker_id=str(raw.get("checker_id") or ""),
                status=str(raw.get("status") or task_mod.STATUS_OK),
                findings=[
                    finding_from_dict(item) for item in (raw.get("findings") or ())
                ],
                duration_ms=_float(raw.get("duration_ms")),
                message=str(raw.get("message") or ""),
                source=str(raw.get("source") or ""),
            )
        )

    coverage: list[SourceCoverage] = []
    for raw in payload.get("coverage") or ():
        if not isinstance(raw, Mapping):
            continue
        path = raw.get("path")
        coverage.append(
            SourceCoverage(
                name=str(raw.get("name") or ""),
                path=str(path) if path else None,
                status=str(raw.get("status") or ""),
                lines=_int(raw.get("lines")),
                reason=str(raw.get("reason") or ""),
            )
        )

    result = RunResult(
        run_id=str(run.get("run_id") or ""),
        started_at=_as_datetime(run.get("started_at"), "started_at"),
        finished_at=_as_datetime(run.get("finished_at"), "finished_at"),
        mode=str(run.get("mode") or ""),
        tasks=tasks,
        findings=[finding_from_dict(item) for item in (payload.get("findings") or ())],
        suppressed=[
            finding_from_dict(item) for item in (payload.get("suppressed") or ())
        ],
        coverage=coverage,
        warnings=[str(w) for w in (payload.get("warnings") or ())],
        reused_sources={
            str(name): bool(flag)
            for name, flag in (payload.get("reused_sources") or {}).items()
        },
        dry_run=bool(run.get("dry_run", True)),
        config_digest=str(run.get("config_digest") or ""),
        checkpoints=[dict(item) for item in (payload.get("checkpoints") or ())],
    )

    recorded_algo = payload.get("fingerprint_algo")
    if recorded_algo != FINGERPRINT_ALGO_VERSION:
        # 不拦，但必须说：指纹算法变了，回放出的指纹与库里/当初的可能不同
        result.warnings.append(
            f"快照的指纹算法版本是 {recorded_algo!r}，当前程序是 "
            f"{FINGERPRINT_ALGO_VERSION}：回放出的指纹与当初不完全可比"
        )
    return result


def summarize_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """从快照预计算趋势所需的计数摘要（写入 ``run_summary``）。

    口径与报告层回放（``web._report`` → ``bundle_from_result``）保持一致：
    - ``total``：计入告警数（不含未判定项），含数据源缺失合成与 unreadable 聚合后的条目；
    - ``suppressed``：被引擎冷静期抑制的条数（同样不含未判定项）。
    算法只读快照本身，不读当前配置、不写状态库；容易过期或依赖配置的字段（等级、
    合规矩阵）不放进摘要。
    """
    # 局部导入：alert 层依赖 models，engine 平时不反向依赖 alert；只给摘要用这两个函数，
    # 且 summarize_payload 由 save_snapshot 在运行期调用，避免模块加载期成环。
    from ..alert.pipeline import (
        RULE_ID_DATA_SOURCE_MISSING,
        coverage_findings,
        escalate_unreadable,
    )
    from ..models import undetermined_reason

    result = payload_to_result(payload)
    items = list(result.findings)
    if not any(f.rule_id == RULE_ID_DATA_SOURCE_MISSING for f in items):
        items.extend(coverage_findings(result.coverage))
    items = escalate_unreadable(items, result.coverage)
    total = sum(1 for f in items if undetermined_reason(f) is None)
    suppressed = sum(1 for f in result.suppressed if undetermined_reason(f) is None)
    return {"counts_version": SUMMARY_VERSION, "total": total, "suppressed": suppressed}


__all__ = [
    "SNAPSHOT_SCHEMA",
    "SUMMARY_VERSION",
    "payload_to_result",
    "result_to_payload",
    "summarize_payload",
]
