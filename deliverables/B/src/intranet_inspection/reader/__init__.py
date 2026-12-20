"""B · 文件日志读取层（契约 §三 Reader 协议的真实文件系统实现）。

对外暴露：

- :class:`FileReader` —— 实现 ``Reader`` 协议，checker 只通过它取数据
- :class:`ReaderError` —— 读取层可预期错误（缺失/权限），调用方按"记录未读取"处理
- :class:`ReadStats` —— 每轮读取的统计，用于报告与自检
- :class:`LogSource` / :class:`SourceCoverage` —— 契约 v1 §5.3 的逻辑日志源，
  以及 §5.4 要求的"数据源覆盖"呈现

>>> from intranet_inspection.reader import FileReader, LogSource
>>> reader = FileReader()
>>> source = LogSource(name="auth", candidates=("/var/log/auth.log", "/var/log/secure"))
>>> for lineno, line in reader.read_source(source):
...     ...
>>> print(reader.format_coverage())
"""

from .encoding import DEFAULT_ENCODING_CHAIN, DecodeReport, decode_bytes, detect_encoding
from .file_reader import FileReader, ReaderError, ReadStats
from .rotation import RotationInfo, RotationWatcher, group_rotations
from .snapshot import (
    MANIFEST_NAME,
    SNAPSHOT_VERSION,
    SnapshotEntry,
    SnapshotError,
    SnapshotFileMissing,
    SnapshotFileMissing,
    SnapshotManifest,
    SnapshotReader,
    create_snapshot,
)
from .sources import (
    STATUS_MISSING,
    STATUS_OK,
    STATUS_SKIPPED,
    STATUS_UNREADABLE,
    LogSource,
    SourceCoverage,
    format_coverage,
    resolve_candidates,
)

__all__ = [
    "DEFAULT_ENCODING_CHAIN",
    "DecodeReport",
    "FileReader",
    "LogSource",
    "ReadStats",
    "ReaderError",
    "RotationInfo",
    "RotationWatcher",
    "MANIFEST_NAME",
    "SNAPSHOT_VERSION",
    "SnapshotEntry",
    "SnapshotError",
    "SnapshotFileMissing",
    "SnapshotFileMissing",
    "SnapshotManifest",
    "SnapshotReader",
    "create_snapshot",
    "SourceCoverage",
    "STATUS_MISSING",
    "STATUS_OK",
    "STATUS_SKIPPED",
    "STATUS_UNREADABLE",
    "decode_bytes",
    "detect_encoding",
    "format_coverage",
    "group_rotations",
    "resolve_candidates",
]
