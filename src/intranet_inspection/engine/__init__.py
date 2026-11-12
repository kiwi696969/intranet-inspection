"""A · 巡检引擎（FR-1 巡检执行、FR-9 增量与状态）。

对外只暴露这些：

- :class:`InspectionEngine` —— 跑一轮巡检
- :class:`RunResult` —— 这一轮的全部结论（CLI、报告、守护模式都只读它）
- :class:`StateStore` —— 状态库（去重记忆 + 增量缓存），CLI 的 ``state`` 命令用

分层：

| 模块 | 职责 |
|---|---|
| ``params`` | 规则参数 → checker 构造参数（未知键报错） |
| ``coverage`` | 日志源探测与"覆盖情况"（契约 §5.4） |
| ``task`` | 单条规则执行、超时放弃、异常隔离 |
| ``state`` | SQLite WAL：冷静期去重、按源分片的结论缓存、巡检记录 |
| ``checkpoint`` | 断点续检：哈希进度会话、批量落盘、中断恢复（FR-9.3） |
| ``runner`` | 串起以上四者：预处理共享 → 并发 → 去重 → 汇总 |
"""

from .checkpoint import HashCheckpoint, prune_sessions, session_key
from .errors import CheckerTimeout, EngineError, ParamError
from .runner import MODE_AUTO, MODE_FULL, MODE_INCREMENTAL, InspectionEngine, RunResult
from .state import StateStore
from .task import TaskResult

__all__ = [
    "CheckerTimeout",
    "EngineError",
    "HashCheckpoint",
    "InspectionEngine",
    "MODE_AUTO",
    "MODE_FULL",
    "MODE_INCREMENTAL",
    "ParamError",
    "RunResult",
    "StateStore",
    "TaskResult",
    "prune_sessions",
    "session_key",
]
