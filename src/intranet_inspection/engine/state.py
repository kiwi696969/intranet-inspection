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

还有一张 ``run_snapshot`` 表（M5）：存每轮**完整结论**（含证据行），供
``inspect report`` 回放。它不参与去重，纯粹是"当时发生了什么"的记录 ——
序列化与还原在 :mod:`engine.snapshot`，这里只管存取。
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from ..models import FINGERPRINT_ALGO_VERSION, Evidence, Finding, Severity
from .errors import EngineError

SCHEMA_VERSION = 5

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

-- M5 快照：一轮巡检的**完整结论**（含每条 Finding 的证据行）。
-- ``run`` 表只存汇总数，报告要的是"当时到底报了什么"，靠汇总数写不出来。
-- 没有这张表时 ``inspect report`` 只能现场重跑一轮 —— 那是另一件事，不是记录。
CREATE TABLE IF NOT EXISTS run_snapshot (
    run_id        TEXT PRIMARY KEY,
    created_at    TEXT NOT NULL,
    config_digest TEXT NOT NULL DEFAULT '',
    payload_json  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_run_snapshot_created ON run_snapshot(created_at);

-- 趋势查询用的计数摘要（保存快照时预计算；口径版本见 engine.snapshot.SUMMARY_VERSION）。
-- 只存与配置无关的两个整数；等级/合规矩阵等会随配置变化的字段不缓存。
-- payload_bytes 用于识别保存后被改坏/替换的快照：长度不符就回退完整回放。
-- 老库没有本表时，趋势接口整体回退逐轮回放，不要求先升级库。
CREATE TABLE IF NOT EXISTS run_summary (
    run_id         TEXT PRIMARY KEY,
    counts_version INTEGER NOT NULL,
    total          INTEGER NOT NULL,
    suppressed     INTEGER NOT NULL,
    payload_bytes  INTEGER NOT NULL,
    created_at     TEXT NOT NULL
);

-- FR-9.3 断点续检：一次大范围哈希校验 = 一个 session，逐个文件记录进度。
-- 会话键只覆盖 roots / 算法 / 目标主机：这三者决定"算的是哪些文件、用什么算"。
-- 基线或白名单变化**不进**会话键 —— 它们只影响比对阶段，不影响哈希本身，
-- 把已算好的 digest 因为一次 accept 就全部作废，纯属浪费。
CREATE TABLE IF NOT EXISTS hash_session (
    session     TEXT PRIMARY KEY,
    algorithm   TEXT NOT NULL,
    host        TEXT NOT NULL DEFAULT '',
    roots_json  TEXT NOT NULL DEFAULT '[]',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    finished_at TEXT,
    total       INTEGER NOT NULL DEFAULT 0,
    done        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS hash_progress (
    session TEXT NOT NULL,
    path    TEXT NOT NULL,
    digest  TEXT NOT NULL,
    size    INTEGER NOT NULL DEFAULT 0,
    mtime   REAL NOT NULL DEFAULT 0,
    -- FR-9.1 的第三项判据。只比 size+mtime 会漏掉 `cp -p` / `touch -d` 这类
    -- "内容换了、外表没换"的改动，续检就会拿旧 digest 交差 —— 那是漏报。
    -- 0 表示"未知"（旧库迁移上来的行、快照回放场景），此时退回只比 size+mtime。
    inode   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (session, path)
);
"""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat()


def _parse_iso(text: str) -> datetime:
    return datetime.fromisoformat(text)


def _opt_int(value: Any) -> int | None:
    """状态库里读回的可选整数。旧行没有这一列 → ``None``（未知），不当 0 用。

    0 与 ``None`` 在这里语义不同：``raw_lines_total=0`` 断言"一条都没命中"，
    而 ``None`` 只说"这轮没统计"。混为一个值会让报告写出「显示 5/0 行」。
    """
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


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
        raw_lines_total=_opt_int(evidence_data.get("raw_lines_total")),
        raw_lines_shown=_opt_int(evidence_data.get("raw_lines_shown")),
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
        #: 库里旧指纹是否来自别的算法版本（打开时判定，见 _check_fingerprint_algo）
        self.fingerprint_algo_changed = False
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
            self._migrate()
            self._record_schema_version()
            self.fingerprint_algo_changed = self._check_fingerprint_algo()
            self._conn.commit()

    def _migrate(self) -> None:
        """把旧库补到当前 schema。

        v1→v2 只是加表，``CREATE TABLE IF NOT EXISTS`` 本身就把活干完了；v2→v3
        给 ``hash_progress`` **加了一列**，建表语句对已存在的表不生效，必须显式
        ``ALTER TABLE``。所以这里不能只靠"改版本号就够"。v3→v4（``run_snapshot``）
        是纯加表，不需要在这里补任何东西。

        失败不抛出：加列失败（例如库文件只读）时，进度查询会退回只比 size+mtime，
        断点续检仍然可用，只是少一层校验 —— 比让巡检整体起不来强。
        """
        columns = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(hash_progress)")
        }
        if "inode" not in columns:
            try:
                self._conn.execute(
                    "ALTER TABLE hash_progress ADD COLUMN inode INTEGER NOT NULL DEFAULT 0"
                )
            except sqlite3.Error:  # pragma: no cover - 只读库/极端并发
                pass

    def _record_schema_version(self) -> None:
        """记录 schema 版本。

        建表一律用 ``CREATE TABLE IF NOT EXISTS``，所以 v1→v2 这种"只加表"的
        升级不需要迁移脚本，改个版本号就够；**加列不行**，见 :meth:`_migrate`。

        库比程序新（降级运行）时保留原版本号不动：程序不认识新表，但不该把
        版本号改小，否则下次升级找不到该走的迁移。
        """
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key = 'schema_version'"
        ).fetchone()
        if row is None:
            self._conn.execute(
                "INSERT INTO meta(key, value) VALUES('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
            return
        try:
            current = int(row["value"])
        except (TypeError, ValueError):
            current = 0
        if current < SCHEMA_VERSION:
            self._conn.execute(
                "UPDATE meta SET value = ? WHERE key = 'schema_version'",
                (str(SCHEMA_VERSION),),
            )

    def _check_fingerprint_algo(self) -> bool:
        """记录/校验指纹算法版本，返回"库里的旧指纹是否来自别的算法"。

        为什么只记录不清库：算法一换，旧指纹本来就不会再被命中，现存问题会
        重新通知一遍 —— 这正是应该发生的事。清库省的那点空间不值得为它
        多一条"删数据"的代码路径。

        但**必须让人知道为什么**。升级后"所有告警又报了一遍"是最容易被误判成
        回归的现象，所以这里留一个标记，由引擎写进 warnings 里说明原因。

        老库没有这个键：那时还没记版本，库里指纹的来源无从判断 —— 有旧指纹就
        当作"可能不兼容"，警告一次（写完键后就不再重复）。
        """
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key = 'fingerprint_algo'"
        ).fetchone()
        if row is not None:
            try:
                return int(row["value"]) != FINGERPRINT_ALGO_VERSION
            except (TypeError, ValueError):
                return True
        seen = self._conn.execute("SELECT COUNT(*) AS n FROM finding_seen").fetchone()["n"]
        self._conn.execute(
            "INSERT INTO meta(key, value) VALUES('fingerprint_algo', ?)",
            (str(FINGERPRINT_ALGO_VERSION),),
        )
        return bool(seen)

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

    # ---------------------------------------------------------------- 巡检快照
    def save_snapshot(
        self,
        run_id: str,
        payload: Mapping[str, Any],
        *,
        created_at: datetime | None = None,
        config_digest: str = "",
        keep: int = 0,
    ) -> None:
        """写入一轮的完整结论快照。``keep > 0`` 时顺手只留最近 ``keep`` 份。

        为什么默认不清理（``keep=0``）：快照是"当时发生了什么"的唯一记录，
        删掉就再也回放不出来。保留策略由配置显式给出，不在这里替人做主。

        ``config_digest`` 单独列一栏而不是只埋在 JSON 里：``inspect state`` 列表
        要能一眼看出"这几轮之间配置改过"，翻 JSON 看不出来。
        """
        stamp = _iso((created_at or _utcnow()).astimezone(timezone.utc))
        text = json.dumps(payload, ensure_ascii=False, default=str)
        # 保存时顺手算摘要。算不出来不能拖垮快照本身（坏数据不该写进库，但
        # 快照写入失败意味着这一轮没法回放）；摘要缺失时趋势会自动回退完整回放。
        try:
            from .snapshot import summarize_payload

            summary = summarize_payload(payload)
        except Exception:  # noqa: BLE001 - 摘要只是派生缓存
            summary = None
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO run_snapshot"
                "(run_id, created_at, config_digest, payload_json) VALUES(?,?,?,?)",
                (run_id, stamp, config_digest, text),
            )
            if summary is None:
                conn.execute("DELETE FROM run_summary WHERE run_id = ?", (run_id,))
            else:
                conn.execute(
                    "INSERT OR REPLACE INTO run_summary"
                    "(run_id, counts_version, total, suppressed, payload_bytes, created_at)"
                    " VALUES(?,?,?,?,?,?)",
                    (
                        run_id,
                        int(summary["counts_version"]),
                        int(summary["total"]),
                        int(summary["suppressed"]),
                        len(text.encode("utf-8")),
                        stamp,
                    ),
                )
        if keep > 0:
            self.prune_snapshots(keep)

    def _decode_snapshot(self, row: sqlite3.Row) -> dict[str, Any]:
        try:
            payload = json.loads(row["payload_json"])
        except (json.JSONDecodeError, TypeError) as exc:
            # **不返回 None**：那会让调用方以为"没有记录"，而真相是"记录坏了"。
            # 两者对应的处置完全不同（重新跑一轮 vs 查库为什么坏）。
            raise EngineError(
                f"快照 {row['run_id']} 已损坏（{exc}）：无法回放，请重新跑一轮"
            ) from exc
        if not isinstance(payload, dict):
            raise EngineError(f"快照 {row['run_id']} 内容不是对象，无法回放")
        return payload

    def load_snapshot(self, run_id: str) -> dict[str, Any] | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM run_snapshot WHERE run_id = ?", (run_id,)
            ).fetchone()
        return None if row is None else self._decode_snapshot(row)

    def latest_snapshot(self) -> dict[str, Any] | None:
        """最近一轮的快照。

        排序是 ``created_at DESC, rowid DESC``，两层各有原因：

        1. **按时间而不是按 ``run_id``**。``run_id`` 形如 ``20261115-193239-a1b2``，
           字典序近似时间序但不值得依赖 —— 手工构造的 id、跨时区写入都会让它失序。
        2. **必须用 ``rowid`` 兜同时刻**。这不是防御性写法：``datetime.now()`` 在
           Windows 上只有约 15ms 粒度，两轮快照跑在同一个 tick 里是**常态**（实测
           连跑两轮约 1/3 概率完全同刻）。破了平手就等于"最近一轮"随机取一份，
           报告会回放上一轮却写着"最近一轮"。
           ``rowid`` 天然递增，等价于"谁最后写入"，这正是"最近"的定义。
        """
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM run_snapshot"
                " ORDER BY created_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
        return None if row is None else self._decode_snapshot(row)

    def snapshot_runs(self, limit: int = 10) -> list[dict[str, Any]]:
        """快照索引（不含 payload）：给"都有哪几轮可以回放"用。"""
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT run_id, created_at, config_digest,"
                " LENGTH(payload_json) AS bytes FROM run_snapshot"
                " ORDER BY created_at DESC, rowid DESC LIMIT ?",
                (max(1, limit),),
            ).fetchall()
        return [dict(row) for row in rows]

    def snapshot_count(self) -> int:
        with self._tx() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM run_snapshot").fetchone()[0])

    def prune_snapshots(self, keep: int) -> int:
        """只留最近 ``keep`` 份，返回删除条数。``keep <= 0`` 时什么都不删。

        保留顺序与 :meth:`latest_snapshot` 一致（时间 + rowid），否则"留下的 N 份"
        和"报告会回放的那一份"会指向不同的集合。
        """
        if keep <= 0:
            return 0
        with self._tx() as conn:
            cur = conn.execute(
                "DELETE FROM run_snapshot WHERE rowid NOT IN ("
                " SELECT rowid FROM run_snapshot"
                " ORDER BY created_at DESC, rowid DESC LIMIT ?)",
                (int(keep),),
            )
            conn.execute(
                "DELETE FROM run_summary WHERE run_id NOT IN"
                " (SELECT run_id FROM run_snapshot)"
            )
            return cur.rowcount

    # ---------------------------------------------------------------- 断点续检
    def hash_session_begin(
        self,
        session: str,
        *,
        algorithm: str,
        roots: Sequence[str],
        host: str = "localhost",
        total: int = 0,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """建立或续用一次哈希校验会话。

        已存在的会话**保留** ``created_at`` 与 ``done``，只刷新 ``updated_at`` ——
        "续检"和"新开"的区别就在这里，不能被一次 INSERT 抹平。
        """
        stamp = _iso((now or _utcnow()).astimezone(timezone.utc))
        with self._tx() as conn:
            old = conn.execute(
                "SELECT finished_at FROM hash_session WHERE session = ?", (session,)
            ).fetchone()
            # 上一轮**已完成**的任务重新开跑：旧明细必须作废。
            # 留着它会让本轮所有文件都"命中缓存"，一个哈希都不算 ——
            # 看起来很快，实际把缓存当成了结果。
            restarted = old is not None and old["finished_at"] is not None
            if restarted:
                conn.execute("DELETE FROM hash_progress WHERE session = ?", (session,))

            conn.execute(
                "INSERT INTO hash_session(session, algorithm, host, roots_json,"
                " created_at, updated_at, finished_at, total, done)"
                " VALUES(?,?,?,?,?,?,NULL,?,0)"
                " ON CONFLICT(session) DO UPDATE SET updated_at = excluded.updated_at,"
                " finished_at = NULL, total = COALESCE(NULLIF(excluded.total, 0), total)",
                (
                    session,
                    algorithm,
                    host,
                    json.dumps(list(roots), ensure_ascii=False),
                    stamp,
                    stamp,
                    total,
                ),
            )
            row = conn.execute(
                "SELECT * FROM hash_session WHERE session = ?", (session,)
            ).fetchone()
        data = dict(row)
        data["_restarted"] = restarted
        return data

    def hash_session_load(self, session: str) -> dict[str, Any] | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM hash_session WHERE session = ?", (session,)
            ).fetchone()
        return dict(row) if row is not None else None

    def hash_session_update(
        self,
        session: str,
        *,
        done: int | None = None,
        total: int | None = None,
        finished: bool = False,
        now: datetime | None = None,
    ) -> None:
        stamp = _iso((now or _utcnow()).astimezone(timezone.utc))
        sets = ["updated_at = ?"]
        args: list[Any] = [stamp]
        if done is not None:
            sets.append("done = ?")
            args.append(int(done))
        if total is not None:
            sets.append("total = ?")
            args.append(int(total))
        if finished:
            sets.append("finished_at = ?")
            args.append(stamp)
        args.append(session)
        with self._tx() as conn:
            conn.execute(f"UPDATE hash_session SET {', '.join(sets)} WHERE session = ?", args)

    def hash_progress_load(self, session: str) -> dict[str, tuple[str, int, float, int]]:
        """一次全取某个会话已完成文件的 ``path -> (digest, size, mtime, inode)``。

        逐条查库在五万文件量级会慢一个数量级；整表载入约 10 MB，在 NFR-1.4 的
        300 MB 预算内。真到了百万文件量级再换分页，现在没必要提前复杂化。

        ``inode`` 是第四项判据（FR-9.1）：只比 size+mtime 会漏掉 ``cp -p`` 这类
        "内容换了、外表没换"的改动。旧库迁上来的行为 0，即"未知"。
        """
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT path, digest, size, mtime, inode FROM hash_progress WHERE session = ?",
                (session,),
            ).fetchall()
        return {
            row["path"]: (
                row["digest"],
                int(row["size"]),
                float(row["mtime"]),
                int(row["inode"] or 0),
            )
            for row in rows
        }

    def hash_progress_save(self, session: str, rows: Iterable[Sequence[Any]]) -> int:
        """批量写入进度，返回写入条数。空批次直接返回，不产生空事务。

        每行是 ``(path, digest, size, mtime)`` 或 ``(path, digest, size, mtime, inode)``
        —— 四元组按"inode 未知"存 0，兼容只实现了旧四参数的外部进度对象。
        """
        payload: list[tuple[str, str, str, int, float, int]] = []
        for row in rows:
            path, digest, size, mtime = row[0], row[1], row[2], row[3]
            inode = int(row[4]) if len(row) > 4 else 0
            payload.append((session, str(path), str(digest), int(size), float(mtime), inode))
        if not payload:
            return 0
        with self._tx() as conn:
            conn.executemany(
                "INSERT INTO hash_progress(session, path, digest, size, mtime, inode)"
                " VALUES(?,?,?,?,?,?) ON CONFLICT(session, path) DO UPDATE SET"
                " digest = excluded.digest, size = excluded.size, mtime = excluded.mtime,"
                " inode = excluded.inode",
                payload,
            )
        return len(payload)

    def hash_progress_count(self, session: str) -> int:
        with self._tx() as conn:
            return int(
                conn.execute(
                    "SELECT COUNT(*) FROM hash_progress WHERE session = ?", (session,)
                ).fetchone()[0]
            )

    def hash_progress_clear(self, session: str) -> int:
        with self._tx() as conn:
            cur = conn.execute("DELETE FROM hash_progress WHERE session = ?", (session,))
            return cur.rowcount

    def hash_session_delete(self, session: str) -> bool:
        """删掉一个会话及其进度。只用于清理已完成且过期的记录。"""
        with self._tx() as conn:
            conn.execute("DELETE FROM hash_progress WHERE session = ?", (session,))
            cur = conn.execute("DELETE FROM hash_session WHERE session = ?", (session,))
            return cur.rowcount > 0

    def hash_sessions(self, *, unfinished_only: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM hash_session"
        if unfinished_only:
            sql += " WHERE finished_at IS NULL AND done < CASE WHEN total > 0 THEN total ELSE done + 1 END"
        sql += " ORDER BY updated_at DESC"
        with self._tx() as conn:
            rows = conn.execute(sql).fetchall()
        return [dict(row) for row in rows]

    # ---------------------------------------------------------------- 运维
    def stats(self) -> dict[str, Any]:
        return {
            "db": self.path,
            "schema_version": SCHEMA_VERSION,
            "fingerprint_algo": FINGERPRINT_ALGO_VERSION,
            "fingerprints": self.seen_count(),
            "sources": self.source_count(),
            "runs": self.run_count(),
            "snapshots": self.snapshot_count(),
            "hash_sessions": len(self.hash_sessions()),
            "unfinished_hash_sessions": len(self.hash_sessions(unfinished_only=True)),
        }

    def reset(self) -> None:
        """清空全部记忆。

        演示"去重把告警吞了"的场景要能一键复原，否则每次都得手工删库。
        注意：清空后下一轮会把所有现存问题当"新问题"重发一遍。

        快照也一起清：它同样是"巡检记录"，而 ``reset`` 的语义是**回到没有历史**。
        代价说清楚 —— 清完 ``inspect report`` 回放不出任何东西，得先跑一轮。
        """
        with self._tx() as conn:
            conn.execute("DELETE FROM finding_seen")
            conn.execute("DELETE FROM source_state")
            conn.execute("DELETE FROM run")
            conn.execute("DELETE FROM run_snapshot")
            conn.execute("DELETE FROM run_summary")
            # 断点也属"记忆"：不清的话，reset 之后下一轮会接着旧进度续算，
            # 运维会以为"重置了却没重算"
            conn.execute("DELETE FROM hash_progress")
            conn.execute("DELETE FROM hash_session")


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
