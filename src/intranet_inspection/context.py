"""Context 与数据获取抽象。

铁律：checker 内禁止直接读文件，一律通过 ctx.reader。
这是快照回放（SnapshotReader 替换 FileReader）与增量巡检（拦截文件指纹）
能够实现的技术前提，详见 docs/contract.md 铁律 1。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterator, Protocol, runtime_checkable


@dataclass(frozen=True)
class FileStat:
    """文件状态快照。增量巡检的缓存 key 由此计算。"""

    path: str
    size: int
    mtime: float
    inode: int
    mode: int = 0

    @property
    def cache_key(self) -> str:
        return f"{self.path}:{self.inode}:{self.size}:{self.mtime}"


@runtime_checkable
class Reader(Protocol):
    """数据获取抽象。FileReader 读真实文件，SnapshotReader 读历史快照。"""

    def exists(self, path: str) -> bool: ...

    def stat(self, path: str) -> FileStat: ...

    def read_text(self, path: str, encoding: str | None = None) -> str: ...

    def read_bytes(self, path: str) -> bytes:
        """原始字节，不做解码与换行归一化。哈希校验必须走这里。

        ``read_text().encode()`` 不成立：GBK/UTF-16-BOM 文件读成 str 再
        encode 成 UTF-8，字节已经变了，SHA-256 必然算错。
        压缩归档返回解压后的字节——要算的是内容哈希，不是压缩包哈希。
        """
        ...

    def iter_lines(self, path: str) -> Iterator[tuple[int, str]]:
        """按行迭代，返回 (行号, 内容)。大文件必须流式，禁止 readlines。"""
        ...

    def glob(self, pattern: str) -> list[str]: ...

    # ---- 日志源（契约 v1.5 增补；`docs/proposals/contract-track-source.md` 的落地）
    #
    # 这两个方法原来是"靠鸭子类型巧合维持的依赖"：`preprocess/pipeline.py` 直接
    # `reader.track_source(source)`，而协议里没有它。任何新写的 Reader（含测试替身）
    # 只要漏了，就是 AttributeError 炸在预处理深处 —— 报错看起来像"这个 Reader 坏了"，
    # 不像"协议缺一条"。B 于 2026-11-15 确认写入。
    def resolve_source(self, source: "LogSource") -> "SourceCoverage":
        """解析逻辑源 → 实际路径与覆盖状态（不读内容，不改计数）。"""
        ...

    def track_source(self, source: "LogSource") -> "SourceCoverage":
        """解析并把覆盖情况记入本轮 ``coverage``。

        与 ``resolve_source`` 的分工：预处理流水线要"先解析、再决定怎么读"
        （例如 W3C 要先读头部），所以解析这一步必须能单独暴露。
        """
        ...


@dataclass
class Context:
    """checker 与外界交互的唯一通道。"""

    reader: Reader
    config: Any = None
    cache: Any = None
    logger: Any = None
    dry_run: bool = True
    extras: dict[str, Any] = field(default_factory=dict)
