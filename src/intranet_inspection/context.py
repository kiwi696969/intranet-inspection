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


@dataclass
class Context:
    """checker 与外界交互的唯一通道。"""

    reader: Reader
    config: Any = None
    cache: Any = None
    logger: Any = None
    dry_run: bool = True
    extras: dict[str, Any] = field(default_factory=dict)
