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
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Sequence

from ..context import FileStat
from .encoding import DEFAULT_ENCODING_CHAIN, decode_bytes
from .file_reader import ReaderError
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
#: 版本史（读旧清单一律兼容，只是"能回答的问题"变少）：
#:
#: - 1 → 只有文件字节 + sha256
#: - 2 → 条目增加 ``mode``（权限位）。缺失时 mode=0 = "未知"，走"判不了"通道
#: - 3 → 增加**目录条目**（``kind="dir"``）。为什么必须加：快照原本只存文件，
#:   于是"``/etc`` 被改成 777"这类问题真机报得出、回放报不出 —— 目录权限位从来没被采集。
#:   v3 起目录也进清单（不存字节，只存 mode/mtime/inode），回放才能复核目录本身。
SNAPSHOT_VERSION = 3
MANIFEST_NAME = "manifest.json"
FILES_DIR = "files"

#: 与 :mod:`intranet_inspection.reader.file_reader` 同口径：出现这些字符按通配符处理。
_GLOB_CHARS = frozenset("*?[")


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
    #: ``"file"``（默认）或 ``"dir"``。**v3 才加**。
    #: 目录条目没有字节（``stored_name`` / ``sha256`` 为空、``size=0``），
    #: 但 ``mode`` 是真的 —— 这正是它存在的意义：目录权限位可回放复核。
    kind: str = "file"

    def to_dict(self) -> dict:
        return {
            "logical_path": self.logical_path,
            "stored_name": self.stored_name,
            "sha256": self.sha256,
            "size": self.size,
            "mtime": self.mtime,
            "inode": self.inode,
            "mode": self.mode,
            "kind": self.kind,
        }

    @property
    def is_dir(self) -> bool:
        return self.kind == "dir"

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
            # v1/v2 没有这个键 → 一律按文件处理，行为与加字段之前一致
            kind=str(data.get("kind") or "file"),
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
    """清单里的逻辑路径统一：**正斜杠 + 吃掉 `./` `..` 与重复分隔符**。

    两条都是踩过的：

    - 正斜杠：Windows 上采集、Linux 上回放很正常；清单里若存 `tests\\a.log`，
      到 Linux 就一条都匹配不上，回放"什么都没读到"却看不出原因。
    - normpath：`./target/etc/passwd` 与 `target/etc/passwd` 是同一处，
      不归一的话它们会是清单里两条不同的键（2026-11-14：目录条目因此与文件条目
      前缀不一致，回放按 `target/etc/cron.d` 查不到 `./target/etc/cron.d`）。
    """
    normalized = os.path.normpath(path)
    return normalized.replace("\\", "/")


def _glob_to_regex(pattern: str) -> "re.Pattern[str]":
    """把 glob 模式翻译成正则，语义对齐 :func:`glob.glob`。

    - ``**`` → ``.*``（跨目录）
    - ``*``  → ``[^/]*``（**不跨目录**，这是与 ``fnmatch`` 的关键差别）
    - ``?``  → ``[^/]``
    - ``[...]`` 原样保留（``[!a]`` 翻成 ``[^a]``）
    """
    out: list[str] = []
    index, size = 0, len(pattern)
    while index < size:
        char = pattern[index]
        if char == "*":
            if index + 1 < size and pattern[index + 1] == "*":
                # ``**/`` 与 glob 一致：可以匹配"零层目录"，所以 ``etc/**/*`` 也要命中
                # ``etc/passwd``；单独的 ``**`` 才是"跨任意层"。
                if index + 2 < size and pattern[index + 2] == "/":
                    out.append("(?:.*/)?")
                    index += 3
                    continue
                out.append(".*")
                index += 2
                continue
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        elif char == "[":
            end = pattern.find("]", index + 1)
            if end == -1:  # 没闭合，按普通字符处理
                out.append(re.escape(char))
            else:
                body = pattern[index + 1 : end]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append(f"[{body}]")
                index = end
        else:
            out.append(re.escape(char))
        index += 1
    return re.compile("".join(out) + r"\Z")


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

        # v3：被请求的路径**本身是目录**时，额外记一条目录条目。
        #
        # 优先问 Reader 的 `is_dir`（显式能力，不猜）；没有这个能力的 Reader
        # 退回"展开结果里不包含请求路径本身 ⇒ 是目录"的判断 —— 但比较必须用
        # normpath 归一，否则 `./target/etc/passwd` 与 `target/etc/passwd` 会被当成两个东西，
        # 把一个**文件**误记成目录条目（2026-11-14 实测踩过）。
        if not any(ch in requested for ch in _GLOB_CHARS) and _looks_like_dir(
            reader, requested, expanded
        ):
            _record_dir(reader, requested, manifest)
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


def _same_path(left: str, right: str) -> bool:
    """两个逻辑路径是否指同一处（吃掉 `./`、`..`、重复分隔符的差异）。"""
    return os.path.normpath(_norm(left)) == os.path.normpath(_norm(right))


def _looks_like_dir(reader, requested: str, expanded: Sequence[str]) -> bool:
    """请求的路径是不是目录：先问 Reader，问不到再按展开结果推。"""
    probe = getattr(reader, "is_dir", None)
    if callable(probe):
        try:
            return bool(probe(requested))
        except Exception:  # noqa: BLE001 - 探不到就当"不是目录"，宁可少记一条
            return False
    return not any(_same_path(requested, item) for item in expanded)


def _record_dir(reader, path: str, manifest: "SnapshotManifest") -> None:
    """把目录的**元数据**记进清单（v3）。不存字节 —— 目录没有内容。

    只记"被请求的目录"，不级联记父目录：审计对象就是配置里写的那些根，
    把 `/etc` 的每一级祖先都记上只会把清单撑大，而没有任何 checker 会去看它们。
    """
    try:
        stat = reader.stat(path)
    except Exception:  # noqa: BLE001 - 取不到元数据就不记，清单里保持"没有这条"
        return
    logical = _norm(path)
    manifest.entries[logical] = SnapshotEntry(
        logical_path=logical,
        stored_name="",
        sha256="",
        size=0,
        mtime=float(getattr(stat, "mtime", 0.0)),
        inode=int(getattr(stat, "inode", 0)),
        mode=int(getattr(stat, "mode", 0)),
        kind="dir",
    )


class SnapshotReader:
    """读快照的 Reader 实现。接口与 :class:`FileReader` 一致，checker 无感知。

    与 `FileReader` 的差别只有一处：所有路径都通过 ``manifest.json`` 解析，
    读不到就是"快照里没有"，**不会**穿透到真实文件系统。
    """

    #: **回放态标记。** 读的是"当时看到了什么"，不是"现在是什么"。
    #:
    #: 为什么必须能区分（2026-11-14 实测）：
    #:
    #: 1. 引擎的增量源缓存按 ``配置摘要|规则摘要|路径|inode|size|mtime`` 判"内容没变就复用"。
    #:    快照清单里**原样记录了采集时的 inode/size/mtime**，于是"先在真机跑一轮、
    #:    再回放同一份快照"会命中缓存 —— 实测 ``reused_sources={'auth': True}`` 且
    #:    ``iter_lines`` 被调用 **0 次**。也就是说：报告写着"复现成功"，实际一个字都没读。
    #: 2. 哈希断点按 ``(roots, algorithm, host)`` 存 digest。同一台机器上回放，
    #:    会话键与真机那轮完全相同 → 断点里存的是**真机文件的哈希**，不是快照里的。
    #:    而清单里的 size/mtime **不在 sha256 覆盖范围内**（``verify()`` 只校验字节），
    #:    一次 ``cp -p``、一次归档还原，就能让"size/mtime 没变"这个推断成立而内容已不同。
    #:
    #: 结论：回放态**不参与**增量复用，也不**复用**哈希断点。宁可变慢，不能把
    #: "没读"包装成"没变"。checker 侧已按这个标记处理（见 ``checks/file_integrity.py``）；
    #: 引擎侧的源缓存还没接（``engine/runner.py`` 的复用分支），已报 A。
    is_replay: bool = True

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
            if entry.is_dir:
                # 目录条目没有字节，无从校验哈希；它的可信度来自"清单未被篡改"这一层，
                # 与文件字节无关。
                continue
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
        """文件存在，或其下还有条目 —— **目录在快照里是隐式的**。

        快照只存文件，没有"目录条目"这回事。若这里严格按"清单里有这个键"回答，
        ``/etc/cron.d`` 这类**目录型配置**在回放里会答"不存在"，而
        ``checks/cron_scan.py::iter_cron_files`` 的第一句就是
        ``if not reader.exists(path): continue`` —— 于是定时任务检查在回放里静默变成 0 条
        （2026-11-14 实测：真机 13 条 / 回放 11 条，少的正是 ``cron.d`` 里那两个）。

        ``tests/conftest.py::FakeReader.exists`` 早就是这个口径（"目录本身不在 files 里、
        但有子文件 → 视作存在"），这里只是让真实 Reader 与测试替身对齐。
        """
        logical = _norm(path)
        if logical in self.manifest.entries:
            return True
        prefix = logical.rstrip("/") + "/"
        return any(key.startswith(prefix) for key in self.manifest.entries)

    def stat(self, path: str) -> FileStat:
        entry = self.manifest.entries.get(_norm(path))
        if entry is not None and entry.is_dir:
            # v3：目录的权限位是**采集时真采到的**，可以直接用于判定
            # （`perm_scan` 会据此报"/etc 对所有人可写"）。
            return FileStat(path=path, size=0, mtime=entry.mtime, inode=entry.inode, mode=entry.mode)
        if entry is None:
            if not self._is_implicit_dir(path):
                raise SnapshotFileMissing(f"快照中没有该文件：{path}")
            # **隐式目录**：清单里没有目录条目，只知"当时它下面有文件"。
            # 除"存在"以外的字段一律填 0 = 未知 —— 不编造 0o755：
            # 权限类检查会据此判"合规"，那是在替历史数据编结论。
            # 但也不能直接抛错：`iter_entries` 会把目录本身当成审计对象
            # （统计 /etc 的 mode 就有意义），抛错会让真机/回放的结论对不上
            # （2026-11-14：真机"3 个路径无法判定"、回放"2 个"）。
            return FileStat(path=path, size=0, mtime=0.0, inode=0, mode=0)
        return FileStat(
            path=path,
            size=entry.size,
            mtime=entry.mtime,
            inode=entry.inode,
            # 回放真实权限位；v1 清单没有该字段 → 0 = 未知。
            # **不能**给个 0o644 的假默认值：权限类检查会据此得出"全部合规"。
            mode=entry.mode,
        )

    def _is_implicit_dir(self, path: str) -> bool:
        prefix = _norm(path).rstrip("/") + "/"
        return any(key.startswith(prefix) for key in self.manifest.entries)

    def read_bytes(self, path: str) -> bytes:
        entry = self._entry(path)
        if entry.is_dir:
            # 明确报错而不是返回空字节：返回空会让调用方以为"读到 0 字节"，
            # 进而把它当成一份空文件继续解析 —— 又是一次"看起来成功"。
            raise SnapshotFileMissing(f"快照里这是目录条目，不能按文件读：{path}")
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

    def expand_sources(self, sources: Sequence[str], *, missing: str = "warn") -> list[str]:
        """把单文件 / 目录 / 通配符展开成快照内的文件清单（与 ``FileReader`` 同语义）。

        这个方法必须存在，不是"顺手补齐"：``checks/baseline.py::collect_paths`` 直接调
        ``reader.expand_sources(...)``，缺了它，**文件完整性检查在回放里会直接
        ``AttributeError``**（2026-11-14 实测）。而 AttributeError 会被引擎的
        "单条任务失败不中断整轮"接住 —— 报告上那条规则表现为"失败"，很容易被读成
        "这台机器没有这类问题"。

        三个分支与 `FileReader` 一一对应：

        - 含通配符 → 按 ``fnmatch`` 在清单里匹配（快照没有真实目录，只能匹配清单）
        - 目录 → 清单里以 ``目录/`` 开头的条目（排序，保证两次回放顺序一致）
        - 单文件 → 命中即返回

        ``missing`` 的三种取值沿用同一套约定：``skip`` 静默、``warn`` 也静默
        （快照没有 logger，且"当时就没有这份文件"已经记在 ``manifest.missing`` 里）、
        ``raise`` 抛 :class:`ReaderError`。
        """
        if missing not in {"warn", "skip", "raise"}:
            raise ValueError(f"missing 只能是 warn/skip/raise，收到 {missing!r}")

        collected: list[str] = []
        for source in sources:
            for resolved in self._expand_one(source, missing=missing):
                if resolved not in collected:
                    collected.append(resolved)
        return collected

    def _expand_one(self, source: str, *, missing: str = "warn") -> list[str]:
        logical = _norm(source)
        if any(ch in source for ch in _GLOB_CHARS):
            return self.glob(source)
        entry = self.manifest.entries.get(logical)
        if entry is not None and not entry.is_dir:
            return [logical]
        # 目录条目（v3）不能按"单文件"返回：`expand_sources` 的调用方
        # 拿到的必须是文件，否则会把目录当文件读。落在下面走前缀展开。
        prefix = logical.rstrip("/") + "/"
        under = sorted(
            path
            for path, entry in self.manifest.entries.items()
            if path.startswith(prefix) and not entry.is_dir
        )
        if under:
            return under
        if missing == "raise":
            raise ReaderError(f"快照中没有该路径：{source}")
        return []

    def glob(self, pattern: str) -> list[str]:
        """按 glob 语义匹配清单里的路径。

        **不能用 ``fnmatch``**：``fnmatch`` 里 ``*`` 会跨过路径分隔符，于是
        ``/etc/*`` 连 ``/etc/cron.d/backdoor`` 一起匹配 —— 相当于把**非递归**扫描
        悄悄变成递归。实测后果（2026-11-14，`suid_unexpected`）：真机"3 个路径无法判定"
        对回放"5 个路径"，一条 INFO 的指纹因此不同；在 Linux 上同样会发生，不是 Windows 特有。

        ``glob.glob``（``FileReader`` 用的那个）语义是 ``*`` **不跨**分隔符、``**`` 才跨，
        这里按同一口径把模式翻译成正则。
        """
        rx = _glob_to_regex(_norm(pattern))
        # 只返回文件：与 `FileReader.glob` 同口径（它靠 `os.path.isfile` 过滤）。
        # 目录条目漏进结果的话，`cron_scan` 会把目录当文件读，直接抛错。
        return sorted(
            path for path, entry in self.manifest.entries.items() if not entry.is_dir and rx.match(path)
        )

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
