"""断点续检：大范围哈希校验中断后从断点继续（FR-9.3）。

**问题**：`/etc` + `/usr/bin` 动辄几万个文件，算一遍 SHA-256 要几十秒到几分钟。
中途被 Ctrl-C、被 `task_timeout` 打断、或者机器重启，下次只能从头再算一遍。
文件没变、哈希没变，纯粹白干。

**做法**：把"算过哪个文件、结果是什么"逐条记进状态库。下次同样的任务进来时，
已完成的文件直接取回 digest，只算剩下的。

四个刻意的决定：

1. **复用的是 digest，不是结论。** 哈希是文件内容的纯函数，可安全复用；
   但"与基线是否有差异"必须每次重算 —— 基线可能在这期间更新过。

2. **会话键包含 roots / 算法 / 基线指纹 / 配置指纹。** 任一变化即视为新会话，
   旧进度作废。复用旧配置下的哈希，正是最危险的情况：文件改了却报"没变"。

3. **只有正常完成才清空进度行。** 中断时保留，这正是断点的意义；完成后
   清掉明细只留会话统计，避免状态库无限增长。

4. **批量提交，不逐文件 commit。** 每文件一次 fsync 会把哈希校验拖慢一个数量级；
   攒够 ``batch_size`` 条或超过 ``flush_interval`` 秒才落盘。代价是极端情况下
   丢掉最后不到一批的进度 —— 重算几百个文件，比每文件写盘便宜得多。
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Sequence

DEFAULT_BATCH_SIZE = 200
DEFAULT_FLUSH_SECONDS = 1.0

#: 进度查询结果：``(digest, size, mtime)``。不返回对象，避免引擎反向依赖 checks 层。
#: 这是**对外的协议形状**（`checks/baseline.py` 按此解包）；带 inode 的四元组走
#: :meth:`HashCheckpoint.get_full`，外部只实现这三个字段也不会被打断。
ProgressRow = tuple[str, int, float]
#: 库内行：``(digest, size, mtime, inode)``
StoredRow = tuple[str, int, float, int]


def session_key(*, roots: Sequence[str], algorithm: str, host: str = "localhost") -> str:
    """一次哈希校验的任务身份：**只由 roots / 算法 / 目标主机决定**。

    刻意不把基线指纹和配置指纹算进来。它们只影响"比对阶段怎么判"，
    不改变"这个文件的哈希是多少"；把已算好的 digest 因为一次 baseline accept
    就全部作废，属于白扔。

    真正的风险不是"配置变了还要复用哈希"，而是"文件在中途被改了，却拿旧
    digest 交差"—— 那个由命中前的 stat 校验兜住（见 ``checks/baseline.py``）。
    """
    payload = json.dumps(
        {"roots": sorted(roots), "algorithm": algorithm, "host": host},
        ensure_ascii=False,
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


class HashCheckpoint:
    """一次哈希校验的进度句柄。实现 ``checks.baseline`` 需要的进度协议。

    只依赖 :class:`~intranet_inspection.engine.state.StateStore` 的四个方法
    （``hash_session_begin / hash_progress_load / hash_progress_save /
    hash_session_update``），不 import checks 层，依赖方向保持 engine → state。
    """

    def __init__(
        self,
        state: Any,
        *,
        session: str,
        algorithm: str,
        roots: Sequence[str],
        host: str = "localhost",
        total_hint: int = 0,
        batch_size: int = DEFAULT_BATCH_SIZE,
        flush_seconds: float = DEFAULT_FLUSH_SECONDS,
    ) -> None:
        self.state = state
        self.session = session
        self.algorithm = algorithm
        self.host = host
        self.roots = list(roots)
        self.batch_size = max(1, int(batch_size))
        self.flush_seconds = max(0.0, float(flush_seconds))

        info = state.hash_session_begin(
            session,
            algorithm=algorithm,
            roots=self.roots,
            host=host,
            total=total_hint,
        )
        self.total = int(info.get("total") or 0)
        #: 上次已完成、这次重新开始（旧明细已被 StateStore 作废）
        self.restarted = bool(info.get("_restarted"))

        #: 库里已有的进度（上一轮中断留下的）—— 这才是"断点续检"复用到的部分
        self._stored: dict[str, StoredRow] = state.hash_progress_load(session)
        self._initial_done = len(self._stored)
        #: 本轮算过、尚未落盘。用 dict 而不是 list：同一个 path 只留最新一条，
        #: 否则"算完又重算"会让进度条出现 7/5 这种数字
        self._pending: dict[str, StoredRow] = {}
        self._last_flush = time.monotonic()
        #: 本轮真正新算的文件数（用来回答"这次省了多少"）
        self.new_hashes = 0
        #: 本轮从**上次**进度里复用到的文件（按 path 去重）。
        #: 采集基线与比对各查一次进度，同一个文件会命中两次 —— 报"复用 6 个"
        #: 而文件只有 3 个，用户会立刻不信这个数字
        self._reused_paths: set[str] = set()

    # ------------------------------------------------------------ 进度协议
    def get(self, path: str) -> ProgressRow | None:
        """命中返回 ``(digest, size, mtime)``，未命中返回 ``None``（调用方去算哈希）。

        先查上一轮遗留，再查本轮已算 —— 后者能省掉"采集基线刚算完、比对阶段又算一遍"。
        本轮命中的那一份同样要过 stat 复核（调用方做），所以不存在"用旧值冒充新值"。
        """
        row = self.get_full(path)
        return None if row is None else (row[0], row[1], row[2])

    def get_full(self, path: str) -> StoredRow | None:
        """同 :meth:`get`，但多给一个 ``inode``（第四项判据，FR-9.1）。

        单独开一个方法而不是把 ``get`` 改成四元组：``get`` 是已经对外公布的协议
        形状，别人按三个字段解包；改形状会让对方在解包处直接崩。调用方用
        ``getattr(progress, "get_full", None)`` 探测，探测不到就退回三项比较。
        """
        row = self._stored.get(path)
        if row is not None:
            self._reused_paths.add(path)
            return row
        return self._pending.get(path)

    def put(
        self, path: str, digest: str, size: int = 0, mtime: float = 0.0, inode: int = 0
    ) -> None:
        self._pending[path] = (digest, int(size), float(mtime), int(inode))
        self.new_hashes += 1
        if len(self._pending) >= self.batch_size or self._due():
            self.flush()

    def set_total(self, total: int) -> None:
        """告诉进度"这轮一共多少个文件"，用于算百分比。"""
        self.total = max(0, int(total))
        self.state.hash_session_update(self.session, total=self.total)

    # ------------------------------------------------------------ 落盘
    def _due(self) -> bool:
        return self.flush_seconds > 0 and (time.monotonic() - self._last_flush) >= self.flush_seconds

    def flush(self) -> int:
        """把待写进度落盘，返回写入条数。"""
        if not self._pending:
            self._last_flush = time.monotonic()
            return 0
        # 库里按 (path, digest, size, mtime, inode) 存；内存里用 path 做键，落盘时才补回去
        batch: list[tuple[str, str, int, float, int]] = [
            (path, row[0], row[1], row[2], row[3]) for path, row in self._pending.items()
        ]
        self._pending.clear()
        written = self.state.hash_progress_save(self.session, batch)
        for path, digest, size, mtime, inode in batch:
            self._stored[path] = (digest, size, mtime, inode)
        self.state.hash_session_update(self.session, done=len(self._stored), total=self.total or None)
        self._last_flush = time.monotonic()
        return written

    def finish(self) -> None:
        """正常完成：落盘、标记完成、清掉明细。

        明细必须清：不清的话，下一次同配置巡检会"一路命中"，看起来很快，
        实际上一个哈希都没算 —— 那是把缓存当成了结果。
        """
        self.flush()
        self.state.hash_session_update(
            self.session, done=len(self._stored), total=self.total or None, finished=True
        )
        self.state.hash_progress_clear(self.session)
        self._stored.clear()

    def abort(self) -> int:
        """中断收尾：只落盘，不标记完成、不清明细 —— 下次从这里接着走。"""
        return self.flush()

    # ------------------------------------------------------------ 观测
    @property
    def done(self) -> int:
        return len(self._stored) + len(self._pending)

    @property
    def reused_hashes(self) -> int:
        """跨轮复用到的**文件数**（去重，不是命中次数）。"""
        return len(self._reused_paths)

    @property
    def resumed(self) -> bool:
        """本轮开始时是否已存在未完成的断点。"""
        return self._initial_done > 0

    @property
    def remaining(self) -> int | None:
        if self.total <= 0:
            return None
        return max(0, self.total - self.done)

    def stats(self) -> dict[str, Any]:
        return {
            "session": self.session,
            "algorithm": self.algorithm,
            "host": self.host,
            "total": self.total,
            "done": self.done,
            "remaining": self.remaining,
            "new_hashes": self.new_hashes,
            "reused_hashes": self.reused_hashes,
            "resumed": self.resumed,
            "restarted": self.restarted,
        }


def prune_sessions(
    state: Any, *, keep_days: int = 7, now: float | None = None, dry_run: bool = False
) -> int:
    """清理过期的**已完成**会话记录。未完成的断点永不自动删 —— 那正是要保留的东西。

    ``dry_run`` 只数不删，用于"先看看会删掉什么"。定时任务里也该先跑一次 dry-run
    再上线：`keep_days` 配错时，删掉的是"还能回答『上次什么时候检的』"的历史。
    """
    from datetime import datetime as _datetime

    cutoff = (now or time.time()) - keep_days * 86400
    removed = 0
    for row in state.hash_sessions():
        if row.get("finished_at") is None:
            continue
        try:
            finished = _datetime.fromisoformat(str(row["finished_at"])).timestamp()
        except ValueError:
            continue
        if finished < cutoff:
            removed += 1
            if not dry_run:
                state.hash_session_delete(row["session"])
    return removed


__all__ = [
    "DEFAULT_BATCH_SIZE",
    "DEFAULT_FLUSH_SECONDS",
    "HashCheckpoint",
    "ProgressRow",
    "prune_sessions",
    "session_key",
]
