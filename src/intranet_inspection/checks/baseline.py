"""SHA-256 基线：生成、比对、持久化（FR-3.1/3.2/3.4）。

三态判定是这一层的核心，也是最容易被做糊的地方：

| 状态 | 判据 | 为什么不能合并成"变更了" |
|---|---|---|
| 新增 | 当前有、基线没有 | 新增的 SUID 程序 vs 新增的日志文件，处置动作完全不同 |
| 删除 | 基线有、当前没有 | `/etc/shadow` 消失比它被改更严重 |
| 修改 | 两边都有但哈希不同 | 只有这一类需要 `hash_diff` 证据 |

两个约定：

1. **哈希按字节算**，走 `reader.read_bytes()`（不能用 `read_text().encode()`，
   GBK 文件会被转成 UTF-8 字节，哈希必错）
2. **白名单在比对阶段生效**，不在采集阶段 —— 基线要保留全量，否则以后想放宽白名单
   得重新跑一遍采集
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Sequence

from ..reader.file_reader import FileReader, ReaderError

UTC = timezone.utc
SUPPORTED_ALGORITHMS = ("sha256", "sha1", "md5")


@dataclass(frozen=True)
class BaselineEntry:
    """一个文件的基线记录。``size`` / ``mtime`` 只作参考，**判定只看哈希**。"""

    path: str
    digest: str
    size: int = 0
    mtime: float = 0.0

    def to_dict(self) -> dict:
        return {"path": self.path, "digest": self.digest, "size": self.size, "mtime": self.mtime}


@dataclass
class Baseline:
    """一份基线。可存成 JSON，便于离线比对与归档（FR-3.4）。"""

    entries: dict[str, BaselineEntry] = field(default_factory=dict)
    algorithm: str = "sha256"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    version: int = 1

    def __len__(self) -> int:
        return len(self.entries)

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "created_at": self.created_at.isoformat(),
            "entries": {path: entry.to_dict() for path, entry in sorted(self.entries.items())},
        }

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, ensure_ascii=False, indent=2, sort_keys=True)

    @classmethod
    def from_dict(cls, data: dict) -> "Baseline":
        entries = {
            path: BaselineEntry(
                path=item.get("path", path),
                digest=item["digest"],
                size=int(item.get("size", 0)),
                mtime=float(item.get("mtime", 0.0)),
            )
            for path, item in (data.get("entries") or {}).items()
        }
        created = data.get("created_at")
        return cls(
            entries=entries,
            algorithm=data.get("algorithm", "sha256"),
            created_at=datetime.fromisoformat(created) if created else datetime.now(UTC),
            version=int(data.get("version", 1)),
        )

    @classmethod
    def load(cls, path: str) -> "Baseline":
        with open(path, "r", encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))


@dataclass
class DiffResult:
    """三态差异。空集合表示"与基线一致"。"""

    #: ``(路径, 当前哈希)``。带上哈希是为了让 Finding 的 ``hash_diff`` 有内容可写 ——
    #: 契约铁律 2 要求每条 Finding 的 Evidence 非空，只有路径是不够的。
    added: list[tuple[str, str]] = field(default_factory=list)
    #: ``(路径, 基线哈希)``。删除类证据写成 ``旧哈希 -> <missing>``。
    deleted: list[tuple[str, str]] = field(default_factory=list)
    #: ``(路径, 旧哈希, 新哈希)``。
    modified: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.added or self.deleted or self.modified)

    @property
    def total(self) -> int:
        return len(self.added) + len(self.deleted) + len(self.modified)

    def describe(self) -> str:
        return f"added={len(self.added)} deleted={len(self.deleted)} modified={len(self.modified)}"


def is_whitelisted(path: str, patterns: Sequence[str]) -> bool:
    return any(fnmatch.fnmatch(path, pattern) for pattern in patterns)


def hash_file(reader: FileReader, path: str, *, algorithm: str = "sha256") -> BaselineEntry:
    """算单个文件的哈希。**必须**走 ``reader.read_bytes``，理由见模块注释。"""
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(f"不支持的哈希算法：{algorithm}；可选 {SUPPORTED_ALGORITHMS}")
    data = reader.read_bytes(path)
    digest = hashlib.new(algorithm, data).hexdigest()
    try:
        stat = reader.stat(path)
        size, mtime = stat.size, stat.mtime
    except ReaderError:
        size, mtime = len(data), 0.0
    return BaselineEntry(path=path, digest=digest, size=size, mtime=mtime)


def collect_paths(
    reader: FileReader,
    roots: Iterable[str],
    *,
    whitelist: Sequence[str] = (),
) -> list[str]:
    """把文件/目录/通配符展开成文件清单（目录递归）。白名单在**采集阶段不生效**。"""
    collected: list[str] = []
    seen: set[str] = set()
    for root in roots:
        for path in reader.expand_sources([root]):
            if path not in seen:
                seen.add(path)
                collected.append(path)
    return collected


def build_baseline(
    reader: FileReader,
    roots: Iterable[str],
    *,
    algorithm: str = "sha256",
    whitelist: Sequence[str] = (),
) -> Baseline:
    """采集基线。读不到的单个文件跳过并计数，不让一个权限问题毁掉整份基线。"""
    baseline = Baseline(algorithm=algorithm)
    for path in collect_paths(reader, roots, whitelist=whitelist):
        try:
            entry = hash_file(reader, path, algorithm=algorithm)
        except (ReaderError, OSError):
            continue
        baseline.entries[path] = entry
    return baseline


def diff_baseline(
    baseline: Baseline,
    reader: FileReader,
    roots: Iterable[str] | None = None,
    *,
    whitelist: Sequence[str] = (),
) -> DiffResult:
    """当前状态 vs 基线，给出三态差异。白名单在这里生效。"""
    roots = list(roots) if roots is not None else list(baseline.entries)
    current: dict[str, BaselineEntry] = {}
    for path in collect_paths(reader, roots):
        try:
            current[path] = hash_file(reader, path, algorithm=baseline.algorithm)
        except (ReaderError, OSError):
            continue

    result = DiffResult()
    for path, entry in current.items():
        if is_whitelisted(path, whitelist):
            continue
        old = baseline.entries.get(path)
        if old is None:
            result.added.append((path, entry.digest))
        elif old.digest != entry.digest:
            result.modified.append((path, old.digest, entry.digest))

    for path, entry in baseline.entries.items():
        if path in current or is_whitelisted(path, whitelist):
            continue
        result.deleted.append((path, entry.digest))

    result.added.sort()
    result.deleted.sort()
    result.modified.sort()
    return result
