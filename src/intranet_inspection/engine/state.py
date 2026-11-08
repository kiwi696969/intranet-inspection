"""状态库：去重冷静期 + 增量结论缓存（FR-9.1 / FR-9.2 / NFR-2.3）。

为什么必须有这个库，而不是每轮从零开始：

**去重的本质是记忆。** 没有记忆，同一台机器上同一个 SSH 暴力破解每天都会被当成
新问题：日志一天长 3 万行，结论一模一样，报告一天比一天厚。运维第三天就会把告警
关掉 —— 这不是"误报率高"，这是工具自己把自己废了。

**增量的本质也是记忆。** 日志文件一晚上没动过，却要重新解析 12 万行才能得出
和昨天一样的结论，纯属浪费（NFR-1.3 要求二次巡检 ≤ 首次的 30%）。

两个刻意的设计决定：

1. **等级升高必须突破冷静期。** ``medium`` 升到 ``high`` 时不发，等于把
   "情况变严重了"这个最有价值的信息静默吞掉。所以冷静期只抑制"同等级重复"。
2. **结论缓存按日志源分片，不存整轮。** 一个源变了只重跑依赖它的规则，
   其它源的结论直接复用；否则"auth.log 追加了几行"会让全量重跑。

并发安全（NFR-2.3）：WAL 模式 + ``busy_timeout``。引擎的写入集中在主线程收尾阶段，
另外加一把进程内锁兜住多线程调用；单进程多线程场景下这样就够了，跨进程靠 WAL 的
写锁与 ``busy_timeout`` 重试。
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..models import Evidence, Finding, Severity
from .errors import EngineError

SCHEMA_VERSION = 1

#: 冷静期判定结果。写进告警记录，事后能解释"为什么这条没发"
EMIT_NEW = "new"
EMIT_EXPIRED = "expired"
EMIT_ESCALATED = "escalated"
EMIT_SUPPRESSED = "suppressed"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_seen (
    fingerprint TEXT PRIMARY KEY,
    rule_id     TEXT NOT NULL,
    level       TEXT NOT NULL,
    host        TEXT NOT NULL,
    subject     TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    last_run    TEXT
);

CREATE TABLE IF NOT EXISTS source_state (
    name          TEXT PRIMARY KEY,
    signature     TEXT NOT NULL,
    path          TEXT,
    inode         INTEGER,
    size          INTEGER,
    mtime         REAL,
    lines         INTEGER NOT NULL DEFAULT 0,
    findings_json TEXT NOT NULL DEFAULT '[]',
    checked_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS run (
    run_id        TEXT PRIMARY KEY,
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    config_digest TEXT NOT NULL DEFAULT '',
    mode          TEXT NOT NULL DEFAULT 'full',
    findings      INTEGER NOT NULL DEFAULT 0,
    suppressed    INTEGER NOT NULL DEFAULT 0,
    failed        INTEGER NOT NULL DEFAULT 0,
    summary_json  TEXT
);
"""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


def _parse_iso(text: str) -> datetime:
    return datetime.fromisoformat(text)


# ---------------------------------------------------------------- Finding 序列化
def finding_to_dict(finding: Finding) -> dict[str, Any]:
    """复用 :meth:`Finding.to_dict`，不另造一套字段（两套早晚会漂移）。"""
    return finding.to_dict()


def finding_from_dict(data: Mapping[str, Any]) -> Finding:
    """从状态库还原 Finding。

    放在引擎层而不是 ``models.py``：``models`` 属契约层，动它要全员评审；
    而"怎么持久化"是实现细节，不该污染契约。
    """
    evidence_data = data.get("evidence") or {}
    evidence = Evidence(
        raw_lines=list(evidence_data.get("raw_lines") or []),
        locations=list(evidence_data.get("locations") or []),
        reproduce=str(evidence_data.get("reproduce") or ""),
        hash_diff=evidence_data.get("hash_diff"),
        config_ref=evidence_data.get("config_ref"),
    )
    found_at = data.get("found_at")
    kwargs: dict[str, Any] = {}
    if found_at:
        try:
            kwargs["found_at"] = _parse_iso(str(found_at))
        except ValueError:
            pass
    return Finding(
        rule_id=str(data["rule_id"]),
        level=Severity(str(data["level"])),
        title=str(data.get("title") or ""),
        subject=str(data.get("subject") or ""),
        evidence=evidence,
        host=str(data.get("host") or "localhost"),
        compliance=[str(c) for c in (data.get("compliance") or [])],
        detail=str(data.get("detail") or ""),
        **kwargs,
    )


class StateStore:
    """SQLite 状态库。``path=":memory:"`` 时用于测试与只读环境降级。"""

    def __init__(self, path: str | Path | None, *, busy_timeout: float = 5.0) -> None:
        self.path = str(path) if path is not None else ":memory:"
        self._lock = threading.RLock()
        target = self.path
        if target != ":memory:":
            parent = Path(target).expanduser().resolve().parent
            try:
                parent.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise EngineError(f"状态库目录不可创建：{parent}（{exc}）") from exc

        try:
            self._conn = sqlite3.connect(
                target, timeout=busy_timeout, check_same_thread=False
            )
        except sqlite3.Error as exc:
            raise EngineError(f"状态库无法打开：{target}（{exc}）") from exc

        self._conn.row_factory = sqlite3.Row
        with self._lock:
            # WAL：读写不互斥，守护进程边跑边查不会互相卡死（NFR-2.3）
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute(f"PRAGMA busy_timeout={int(busy_timeout * 1000)}")
            self._conn.executescript(_SCHEMA)
            self._conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            self._conn.commit()

    # ---------------------------------------------------------------- 基础设施
    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:  # pragma: no cover - 关闭失败无需打断巡检
                pass

    def __enter__(self) -> "StateStore":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # ---------------------------------------------------------------- 去重
    def should_emit(
        self,
        fingerprint: str,
        *,
        rule_id: str,
        level: Severity,
        host: str,
        subject: str,
        window_minutes: int,
        now: datetime | None = None,
        run_id: str = "",
    ) -> tuple[bool, str]:
        """这条发现现在该不该发出去。

        返回 ``(是否发送, 原因)``，原因取值见模块常量。``window_minutes <= 0``
        表示关闭去重：仍然记录，但每次都发。
        """
        moment = (now or _utcnow()).astimezone(timezone.utc)
        stamp = _iso(moment)

        with self._tx() as conn:
            row = conn.execute(
                "SELECT level, last_seen, occurrences FROM finding_seen WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()

            if row is None:
                conn.execute(
                    "INSERT INTO finding_seen"
                    "(fingerprint, rule_id, level, host, subject, first_seen, last_seen,"
                    " occurrences, last_run) VALUES(?,?,?,?,?,?,?,1,?)",
                    (fingerprint, rule_id, level.value, host, subject, stamp, stamp, run_id),
                )
                return True, EMIT_NEW

            previous_level = _safe_severity(row["level"])
            occurrences = int(row["occurrences"]) + 1
            escalated = level.rank > previous_level.rank

            if window_minutes <= 0:
                emit, reason = True, EMIT_EXPIRED
            elif escalated:
                # 变严重了必须发：冷静期的目的是"别重复打扰"，不是"别让人知道更糟了"
                emit, reason = True, EMIT_ESCALATED
            else:
                try:
                    last_seen = _parse_iso(row["last_seen"])
                except ValueError:
                    last_seen = moment - timedelta(days=3650)
                expired = moment - last_seen >= timedelta(minutes=window_minutes)
                emit = expired
                reason = EMIT_EXPIRED if expired else EMIT_SUPPRESSED

            conn.execute(
                "UPDATE finding_seen SET last_seen = ?, occurrences = ?, last_run = ?,"
                " level = ?, rule_id = ?, host = ?, subject = ? WHERE fingerprint = ?",
                (stamp, occurrences, run_id, level.value, rule_id, host, subject, fingerprint),
            )
            return emit, reason

    def seen_count(self) -> int:
        with self._tx() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM finding_seen").fetchone()[0])

    def forget(self, fingerprint: str) -> bool:
        """把一条发现从记忆里删掉（``inspect state reset`` 的单条版）。"""
        with self._tx() as conn:
            cur = conn.execute("DELETE FROM finding_seen WHERE fingerprint = ?", (fingerprint,))
            return cur.rowcount > 0

    # ---------------------------------------------------------------- 增量缓存
    def load_source(self, name: str) -> dict[str, Any] | None:
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM source_state WHERE name = ?", (name,)).fetchone()
        if row is None:
            return None
        data = dict(row)
        try:
            data["findings"] = json.loads(data.pop("findings_json") or "[]")
        except json.JSONDecodeError:
            # 缓存坏了就当没缓存：重跑一遍总比崩掉强，且不会给出错误的"没问题"
            data["findings"] = []
            data["signature"] = ""
        return data

    def save_source(
        self,
        name: str,
        *,
        signature: str,
        path: str | None,
        inode: int = 0,
        size: int = 0,
        mtime: float = 0.0,
        lines: int = 0,
        findings: Iterable[Finding] = (),
        now: datetime | None = None,
    ) -> None:
        payload = json.dumps(
            [finding_to_dict(f) for f in findings], ensure_ascii=False
        )
        stamp = _iso((now or _utcnow()).astimezone(timezone.utc))
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO source_state(name, signature, path, inode, size, mtime, lines,"
                " findings_json, checked_at) VALUES(?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT(name) DO UPDATE SET signature=excluded.signature,"
                " path=excluded.path, inode=excluded.inode, size=excluded.size,"
                " mtime=excluded.mtime, lines=excluded.lines,"
                " findings_json=excluded.findings_json, checked_at=excluded.checked_at",
                (name, signature, path, inode, size, mtime, lines, payload, stamp),
            )

    def source_count(self) -> int:
        with self._tx() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM source_state").fetchone()[0])

    # ---------------------------------------------------------------- 巡检记录
    def record_run(
        self,
        run_id: str,
        *,
        started_at: datetime,
        finished_at: datetime,
        config_digest: str,
        mode: str,
        findings: int,
        suppressed: int,
        failed: int,
        summary: Mapping[str, Any] | None = None,
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO run(run_id, started_at, finished_at, config_digest,"
                " mode, findings, suppressed, failed, summary_json) VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    run_id,
                    _iso(started_at),
                    _iso(finished_at),
                    config_digest,
                    mode,
                    findings,
                    suppressed,
                    failed,
                    json.dumps(dict(summary or {}), ensure_ascii=False),
                ),
            )

    def recent_runs(self, limit: int = 5) -> list[dict[str, Any]]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT * FROM run ORDER BY started_at DESC LIMIT ?", (max(1, limit),)
            ).fetchall()
        return [dict(row) for row in rows]

    def run_count(self) -> int:
        with self._tx() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM run").fetchone()[0])

    # ---------------------------------------------------------------- 运维
    def stats(self) -> dict[str, Any]:
        return {
            "db": self.path,
            "schema_version": SCHEMA_VERSION,
            "fingerprints": self.seen_count(),
            "sources": self.source_count(),
            "runs": self.run_count(),
        }

    def reset(self) -> None:
        """清空全部记忆。

        演示"去重把告警吞了"的场景要能一键复原，否则每次都得手工删库。
        注意：清空后下一轮会把所有现存问题当"新问题"重发一遍。
        """
        with self._tx() as conn:
            conn.execute("DELETE FROM finding_seen")
            conn.execute("DELETE FROM source_state")
            conn.execute("DELETE FROM run")


def _safe_severity(value: Any) -> Severity:
    try:
        return Severity(str(value))
    except ValueError:
        return Severity.INFO


__all__ = [
    "EMIT_ESCALATED",
    "EMIT_EXPIRED",
    "EMIT_NEW",
    "EMIT_SUPPRESSED",
    "SCHEMA_VERSION",
    "StateStore",
    "finding_from_dict",
    "finding_to_dict",
]
