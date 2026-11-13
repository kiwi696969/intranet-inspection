"""快照与快照回放（FR-8.1/8.2/8.4，契约 §三 的第二个 Reader 实现）。

**为什么要它**：巡检结论必须可复盘。三个月后监管问"3 月 12 日为什么报这条高危"，
拿今天的日志翻是错的 —— 日志早就轮转掉了。快照把"当次巡检看到的原始输入"固定下来，
回放时用 :class:`SnapshotReader` 替换 :class:`FileReader`，同一份 checker 代码跑出同样的结论。

**目录结构**（一个快照就是一个目录，可打包/归档/离线比对）::

    snapshots/20261108-160000/
      manifest.json          # 清单：逻辑路径 → 存储文件 + 哈希 + 元数据
      files/
        0a1b2c3d...           # 原样字节（.gz 已解压，保证回放与首轮读到的一致）
        ...

三个刻意的设计：

1. **存"读出来的字节"，不存"磁盘上的字节"**：`.gz` 归档在首轮就被解压读取，
   快照里也存解压后的内容 —— 否则回放要重新解压，压缩参数一变就不一致了。
2. **清单里带 sha256**：回放前可校验快照有没有被改过（`:meth:`verify""）。
   巡检工具自己的证据链被人动了，比漏报更严重。
3. **路径必须在快照目录内**：清单是纯文本，若被篡改成 `../../etc/shadow`，
   回放就成了任意文件读取。这里的路径校验是安全边界，不是洁癖。
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Sequence

from ..context import FileStat
from .encoding import DEFAULT_ENCODING_CHAIN, decode_bytes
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

UTC = timezone.utc
#: 2 = 清单条目增加 ``mode``（权限位）。读 v1 清单仍兼容，此时 mode=0 表示"未知"。
SNAPSHOT_VERSION = 2
MANIFEST_NAME = "manifest.json"
FILES_DIR = "files"


class SnapshotError(RuntimeError):
    """快照损坏、缺清单或校验失败。属于"必须让人看到"的错误，不做降级。"""


class SnapshotFileMissing(SnapshotError, FileNotFoundError):
    """快照里**没有**这个逻辑路径。

    与"快照损坏"必须分开：巡检时 checker 常常会 stat 一个未采集的路径
    （目录本身、发行版里不存在的文件）。这属于正常情况，调用方按"文件不存在"
    处理就行；若当成完整性错误往上抛，一个目录缺失就能让整轮巡检中断。

    所以它同时继承 ``FileNotFoundError`` —— ``except FileNotFoundError`` 的
    调用方（含 ``checks/`` 里遍历目录的代码）无需知道自己面对的是哪种 Reader。
    """


@dataclass(frozen=True)
class SnapshotEntry:
    """清单里的一条：逻辑路径 ↔ 存储文件。"""

    logical_path: str
    stored_name: str
    sha256: str
    size: int
    mtime: float = 0.0
    inode: int = 0
    #: 文件权限位（含 S_IFxxx）。**v2 才加**，v1 清单没有这个字段 → 读到 0 = 未知。
    #: 为什么必须存：`suid_scan` / `perm_scan` 靠它判定，缺失时早期实现直接返回
    #: 0o644，回放就变成"全部合规"——假阴性比误报危险得多。未知要走"判不了"通道。
    mode: int = 0

    def to_dict(self) -> dict:
        return {
            "logical_path": self.logical_path,
            "stored_name": self.stored_name,
            "sha256": self.sha256,
            "size": self.size,
            "mtime": self.mtime,
            "inode": self.inode,
            "mode": self.mode,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SnapshotEntry":
        return cls(
            logical_path=str(data["logical_path"]),
            stored_name=str(data["stored_name"]),
            sha256=str(data["sha256"]),
            size=int(data.get("size", 0)),
            mtime=float(data.get("mtime", 0.0)),
            inode=int(data.get("inode", 0)),
            mode=int(data.get("mode", 0)),
        )


@dataclass
class SnapshotManifest:
    """快照清单。对应契约 §二 的 `Snapshot`。"""

    id: str
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    tool_version: str = ""
    config_digest: str = ""
    version: int = SNAPSHOT_VERSION
    entries: dict[str, SnapshotEntry] = field(default_factory=dict)
    #: 采集时被跳过的路径（不存在/不可读），回放报告要能说明"当时就没读到"
    missing: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "id": self.id,
            "created_at": self.created_at.isoformat(),
            "tool_version": self.tool_version,
            "config_digest": self.config_digest,
            "missing": list(self.missing),
            "entries": {p: e.to_dict() for p, e in sorted(self.entries.items())},
        }

    @classmethod
    def from_dict(cls, data: dict) -> "SnapshotManifest":
        created = data.get("created_at")
        return cls(
            id=str(data.get("id") or ""),
            created_at=datetime.fromisoformat(created) if created else datetime.now(UTC),
            tool_version=str(data.get("tool_version") or ""),
            config_digest=str(data.get("config_digest") or ""),
            version=int(data.get("version", SNAPSHOT_VERSION)),
            missing=list(data.get("missing") or []),
            entries={
                path: SnapshotEntry.from_dict(item)
                for path, item in (data.get("entries") or {}).items()
            },
        )


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _norm(path: str) -> str:
    """清单里的逻辑路径统一用正斜杠。

    Windows 上采集、Linux 上回放是很正常的使用方式；清单里若存 `tests\\a.log`，
    到 Linux 就一条都匹配不上，回放会"什么都没读到"却看不出原因。
    """
    return path.replace("\\", "/")


def create_snapshot(
    reader,
    paths: Sequence[str],
    dest: str | Path,
    *,
    snapshot_id: str | None = None,
    tool_version: str = "",
    config_digest: str = "",
) -> SnapshotManifest:
    """把若干路径的**当前内容**固化成一个快照目录。

    ``reader`` 传 :class:`FileReader` 即可；采集用 ``missing="skip"``，
    不存在的路径记进 ``manifest.missing`` 而不是让整次快照失败。
    """
    root = Path(dest)
    files_dir = root / FILES_DIR
    files_dir.mkdir(parents=True, exist_ok=True)

    manifest = SnapshotManifest(
        id=snapshot_id or datetime.now(UTC).strftime("%Y%m%d-%H%M%S"),
        tool_version=tool_version,
        config_digest=config_digest,
    )

    for requested in paths:
        expanded = reader.expand_sources([requested], missing="skip")
        if not expanded:
            # 路径不存在、或通配符一条没匹配到 —— 都要留痕：
            # 回放时才能说清"当时就没这份日志"，而不是让人以为漏采了
            manifest.missing.append(_norm(requested))
            continue
        for logical in expanded:
            try:
                data = reader.read_bytes(logical)
                stat = reader.stat(logical)
            except Exception:  # noqa: BLE001 - 单个文件读不到不该毁掉整次快照
                manifest.missing.append(_norm(logical))
                continue

            digest = _sha256(data)
            # 存储名用摘要前 32 位 + 原扩展名：内容相同则同名（天然去重），
            # 内容变了自然换名，不会出现"同名但内容不同"的覆盖事故
            stored_name = f"{digest[:32]}{Path(logical).suffix or '.bin'}"
            (files_dir / stored_name).write_bytes(data)

            manifest.entries[_norm(logical)] = SnapshotEntry(
                logical_path=_norm(logical),
                stored_name=stored_name,
                sha256=digest,
                size=len(data),
                mtime=getattr(stat, "mtime", 0.0),
                inode=getattr(stat, "inode", 0),
                mode=getattr(stat, "mode", 0),
            )

    (root / MANIFEST_NAME).write_text(
        json.dumps(manifest.to_dict(), ensure_ascii=False, indent=2, sort_keys=True),
        encoding="utf-8",
    )
    return manifest


class SnapshotReader:
    """读快照的 Reader 实现。接口与 :class:`FileReader` 一致，checker 无感知。

    与 `FileReader` 的差别只有一处：所有路径都通过 ``manifest.json`` 解析，
    读不到就是"快照里没有"，**不会**穿透到真实文件系统。
    """

    def __init__(
        self,
        root: str | Path,
        *,
        encoding_chain: Sequence[str] = DEFAULT_ENCODING_CHAIN,
        max_line_bytes: int = 1024 * 1024,
        verify: bool = True,
    ) -> None:
        self.root = Path(root)
        manifest_path = self.root / MANIFEST_NAME
        if not manifest_path.is_file():
            raise SnapshotError(f"快照缺少清单文件：{manifest_path}")
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise SnapshotError(f"快照清单不是合法 JSON：{manifest_path}（{exc}）") from exc

        self.manifest = SnapshotManifest.from_dict(data)
        self.encoding_chain = tuple(encoding_chain)
        self.max_line_bytes = max_line_bytes
        self._coverage: list[SourceCoverage] = []
        if verify:
            self.verify()

    # ------------------------------------------------------------ 校验

    def verify(self) -> None:
        """逐条校验存储文件是否存在、哈希是否与清单一致。"""
        for logical, entry in self.manifest.entries.items():
            stored = self._stored_path(entry)
            if not stored.is_file():
                raise SnapshotError(f"快照缺少文件：{logical} → {entry.stored_name}")
            actual = _sha256(stored.read_bytes())
            if actual != entry.sha256:
                raise SnapshotError(
                    f"快照文件被改动：{logical}（清单 {entry.sha256[:12]}，实际 {actual[:12]}）"
                )

    def _stored_path(self, entry: SnapshotEntry) -> Path:
        """把存储名解析成绝对路径，并**强制**它落在快照目录内。

        清单是纯文本，若被改成 `../../etc/shadow`，回放就变成任意文件读取 ——
        这条校验是安全边界。
        """
        candidate = (self.root / FILES_DIR / entry.stored_name).resolve()
        root_real = (self.root / FILES_DIR).resolve()
        if not str(candidate).startswith(str(root_real)):
            raise SnapshotError(f"清单里的存储路径越界：{entry.stored_name}")
        return candidate

    # -------------------------------------------------- Reader 协议

    def exists(self, path: str) -> bool:
        return _norm(path) in self.manifest.entries

    def stat(self, path: str) -> FileStat:
        entry = self._entry(path)
        return FileStat(
            path=path,
            size=entry.size,
            mtime=entry.mtime,
            inode=entry.inode,
            # 回放真实权限位；v1 清单没有该字段 → 0 = 未知。
            # **不能**给个 0o644 的假默认值：权限类检查会据此得出"全部合规"。
            mode=entry.mode,
        )

    def read_bytes(self, path: str) -> bytes:
        entry = self._entry(path)
        return self._stored_path(entry).read_bytes()

    def read_text(self, path: str, encoding: str | None = None) -> str:
        data = self.read_bytes(path)
        if encoding is not None:
            try:
                return data.decode(encoding)
            except UnicodeDecodeError:
                pass
        text, _report = decode_bytes(data, self.encoding_chain)
        return text

    def iter_lines(self, path: str) -> Iterator[tuple[int, str]]:
        """按行迭代。截断行为与 `FileReader` 保持一致（超长行截断、不整行驻留）。"""
        data = self.read_bytes(path)
        # 与 FileReader 相同：先按编码链整体解码再切行（快照文件是已解压的定长内容）
        text, _report = decode_bytes(data, self.encoding_chain)
        for index, line in enumerate(text.splitlines(), start=1):
            if len(line.encode("utf-8", "ignore")) > self.max_line_bytes:
                line = line[: self.max_line_bytes] + "…（超长行已截断）"
            yield index, line

    def glob(self, pattern: str) -> list[str]:
        import fnmatch

        return sorted(p for p in self.manifest.entries if fnmatch.fnmatch(p, _norm(pattern)))

    # ------------------------------------------- 逻辑日志源（与 FileReader 同口径）

    def resolve_source(self, source: LogSource) -> SourceCoverage:
        path = resolve_candidates(source.candidates, self.exists)
        if path is not None:
            return SourceCoverage(name=source.name, path=path, status=STATUS_OK)
        if source.optional:
            return SourceCoverage(name=source.name, path=None, status=STATUS_SKIPPED, reason="optional")
        tried = "、".join(source.candidates)
        return SourceCoverage(
            name=source.name, path=None, status=STATUS_MISSING, reason=f"快照中没有：{tried}"
        )

    def track_source(self, source: LogSource) -> SourceCoverage:
        coverage = self.resolve_source(source)
        self._coverage.append(coverage)
        return coverage

    def read_source(self, source: LogSource) -> Iterator[tuple[int, str]]:
        coverage = self.track_source(source)
        if coverage.path is None:
            return
        try:
            for lineno, line in self.iter_lines(coverage.path):
                coverage.lines += 1
                yield lineno, line
        except (SnapshotError, OSError) as exc:
            coverage.status = STATUS_UNREADABLE
            coverage.reason = str(exc)

    def read_sources(self, sources: Sequence[LogSource]) -> Iterator[tuple[str, int, str]]:
        for source in sources:
            for lineno, line in self.read_source(source):
                yield source.name, lineno, line

    @property
    def coverage(self) -> tuple[SourceCoverage, ...]:
        return tuple(self._coverage)

    def format_coverage(self) -> str:
        return format_coverage(self._coverage)

    def reset_coverage(self) -> None:
        self._coverage.clear()

    # ------------------------------------------------------------ 内部

    def _entry(self, path: str) -> SnapshotEntry:
        try:
            return self.manifest.entries[_norm(path)]
        except KeyError as exc:
            raise SnapshotFileMissing(f"快照中没有该文件：{path}") from exc
