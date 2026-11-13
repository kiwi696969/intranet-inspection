"""FileReader —— 真实文件系统实现（契约 §三 Reader 协议）。

**这一层是 B 的核心交付物**：checker 一律通过 ``ctx.reader.iter_lines()`` 拿数据
（铁律 1），所以"读取是否可靠"决定了后面所有检查项的检出率。本模块负责四件事：

1. **日志源展开** —— 单文件 / 目录 / 通配符三种写法统一成文件列表（FR-2.1）
2. **流式读取** —— 分块读 + 逐行切分，10 万行日志峰值内存只跟单行长度有关（FR-2.9）
3. **编码容错** —— 先探后读，单行失败再逐行兜底，绝不抛 UnicodeDecodeError（FR-2.7）
4. **归档与轮转** —— ``.gz``/``.bz2``/``.xz`` 按其真实格式直读（按魔数，不只看后缀，FR-2.8）；
   读取过程中 inode 变化 / 文件变短能被发现并上报（FR-2.6）

只读约束（铁律 3）：全程 ``open(..., "rb")``，没有任何写操作。
"""

from __future__ import annotations

import bz2
import glob as globlib
import gzip
import lzma
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Iterator, Sequence

from ..context import FileStat
from .encoding import (
    DEFAULT_ENCODING_CHAIN,
    DecodeReport,
    decode_bytes,
    detect_encoding,
)
from .rotation import RotationInfo, RotationWatcher, group_rotations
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

#: 压缩格式魔数。按内容判断而非后缀 —— 现场见过 ``access.log.1.gz`` 实际是未压缩文本
#: （运维手动改名），也见过压缩包被去掉后缀。按魔数走不会读错。
_COMPRESSED_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"\x1f\x8b", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
)

_DEFAULT_CHUNK_SIZE = 64 * 1024
_DEFAULT_SAMPLE_SIZE = 64 * 1024
_DEFAULT_MAX_LINE_BYTES = 1024 * 1024
_GLOB_CHARS = frozenset("*?[")


class ReaderError(Exception):
    """读取层可预期的错误基类（文件缺失、权限不足等，不包含编码问题）。"""


@dataclass
class ReadStats:
    """一轮读取的统计。报告里"读了哪些文件、多少行、有没有降级"就靠它。"""

    path: str = ""
    encoding: str = ""
    lines: int = 0
    decode_fallbacks: int = 0
    truncated_lines: int = 0
    rotation_events: list[str] = field(default_factory=list)

    @property
    def degraded(self) -> bool:
        return bool(self.decode_fallbacks or self.truncated_lines or self.rotation_events)

    def describe(self) -> str:
        bits = [f"encoding={self.encoding}", f"lines={self.lines}"]
        if self.decode_fallbacks:
            bits.append(f"decode_fallbacks={self.decode_fallbacks}")
        if self.truncated_lines:
            bits.append(f"truncated_lines={self.truncated_lines}")
        if self.rotation_events:
            bits.append(f"rotation_events={len(self.rotation_events)}")
        return " ".join(bits)


def _detect_compression(head: bytes) -> str | None:
    for magic, kind in _COMPRESSED_MAGIC:
        if head.startswith(magic):
            return kind
    return None


#: 当前平台是否提供真正的 POSIX 权限位。
#:
#: Windows 的 ``st_mode`` 是**合成值**：能写就报 ``0o666``（目录 ``0o777``），
#: 只有只读位是真的。把它当真值用的后果是灾难性的 ——
#: ``perm_scan`` 会把**每一个文件**都判成"对所有用户可写"、
#: C 的样例报告里就因此多了三条假告警（``/etc/passwd`` 0o666、``/etc/shadow`` 0o666、
#: ``/etc`` 0o777）。这些不是漏洞，是平台差异。
#:
#: 所以非 POSIX 平台上 ``mode`` 一律返回 ``0`` = **未知**，
#: 由 checker 走"判不了"的 INFO 通道，而不是编一个 HIGH 出来。
_POSIX_PERMISSION_BITS = os.name != "nt"


def _platform_mode(st_mode: int) -> int:
    """返回可信的权限位；当前平台不提供则返回 0（未知）。"""
    return st_mode if _POSIX_PERMISSION_BITS else 0


class FileReader:
    """读真实文件系统。

    ``root`` 给定时，相对路径按 ``root`` 解析，返回的路径也保持相对形式，
    这样 ``locator``（``file:line``）在快照回放时不会因为挂载点不同而对不上。
    """

    def __init__(
        self,
        root: str | os.PathLike[str] | None = None,
        *,
        encoding_chain: Sequence[str] = DEFAULT_ENCODING_CHAIN,
        chunk_size: int = _DEFAULT_CHUNK_SIZE,
        sample_size: int = _DEFAULT_SAMPLE_SIZE,
        max_line_bytes: int = _DEFAULT_MAX_LINE_BYTES,
        logger: object | None = None,
    ) -> None:
        self.root = Path(root).resolve() if root is not None else None
        self.encoding_chain = tuple(encoding_chain)
        self.chunk_size = chunk_size
        self.sample_size = sample_size
        self.max_line_bytes = max_line_bytes
        self.logger = logger
        self.last_stats = ReadStats()
        self._coverage: list[SourceCoverage] = []
        self._rotation_hook: Callable[[str, str], None] | None = None

    # ------------------------------------------------------------------ 路径

    def _resolve(self, path: str | os.PathLike[str]) -> Path:
        candidate = Path(path)
        if self.root is not None and not candidate.is_absolute():
            candidate = self.root / candidate
        return candidate

    def _logical(self, absolute: Path) -> str:
        if self.root is not None:
            try:
                return absolute.resolve().relative_to(self.root).as_posix()
            except (ValueError, OSError):
                return str(absolute)
        return str(absolute)

    # ------------------------------------------------------- Reader 协议实现

    def exists(self, path: str) -> bool:
        try:
            return self._resolve(path).exists()
        except OSError:
            return False

    def stat(self, path: str) -> FileStat:
        real = self._resolve(path)
        try:
            st = os.stat(real)
        except OSError as exc:
            raise ReaderError(f"无法读取文件状态：{path}（{exc.strerror}）") from exc
        return FileStat(
            path=self._logical(real),
            size=st.st_size,
            mtime=st.st_mtime,
            inode=getattr(st, "st_ino", 0),
            mode=_platform_mode(st.st_mode),
        )

    def read_bytes(self, path: str) -> bytes:
        """按字节读取（哈希校验用，FR-3.x）。

        **不能用 ``read_text().encode()`` 顶替**：文本读取会做编码归一化，
        GBK / UTF-16 文件重新编码后字节就变了，SHA-256 必然算错。

        ``.gz`` 等归档会先解压再返回字节 —— 哈希要算的是"日志内容的哈希"，
        而不是压缩包的哈希（后者每次重新压缩都会变，无法做基线）。
        需要压缩包自身哈希时用 ``stat()`` 拿路径后单独处理，不走本方法。

        注：本方法目前**尚未写入契约 §三 的 Reader 协议**（属向后兼容的扩展，
        不影响 ``isinstance(reader, Reader)``），是否正式入契约见
        `docs/proposals/contract-read-bytes.md`。
        """
        real = self._resolve(path)
        chunks: list[bytes] = []
        with self._open_binary(real) as stream:
            while True:
                chunk = stream.read(self.chunk_size)
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks)

    def read_text(self, path: str, encoding: str | None = None) -> str:
        real = self._resolve(path)
        with self._open_binary(real) as stream:
            data = stream.read()
        if encoding is not None:
            try:
                return data.decode(encoding)
            except UnicodeDecodeError:
                pass
        text, _report = decode_bytes(data, self.encoding_chain)
        return text

    def glob(self, pattern: str) -> list[str]:
        real_pattern = str(self._resolve(pattern))
        matches = sorted(globlib.glob(real_pattern, recursive=True))
        return [self._logical(Path(m)) for m in matches if os.path.isfile(m)]

    def iter_lines(
        self,
        path: str,
        *,
        encoding: str | None = None,
        start_line: int = 1,
        watch_rotation: bool = True,
        follow_rotation: bool = False,
    ) -> Iterator[tuple[int, str]]:
        """流式按行迭代，返回 ``(行号, 内容)``，行号从 1 开始。

        额外关键字参数是对契约的**向后兼容扩展**（协议只要求 ``path``），
        契约本身不用改：

        - ``encoding``：强制编码，跳过探测（快照回放时用于保持一致）
        - ``start_line``：断点续读时接着上次的行号
        - ``follow_rotation``：文件被轮转后是继续读新文件（类 ``tail -F``）还是到此为止
        """
        real = self._resolve(path)
        stats = ReadStats(path=self._logical(real))
        self.last_stats = stats

        stream = self._open_binary(real)
        try:
            stats.encoding = encoding or detect_encoding(self._peek(stream, self.sample_size), self.encoding_chain)
            chain = self.encoding_chain
            watcher = RotationWatcher(str(real)) if watch_rotation else None
            lineno = start_line
            buffer = bytearray()
            discarding = False  # 超长行已截断产出，剩余部分丢弃到下一个换行

            while True:
                chunk = stream.read(self.chunk_size)
                if not chunk:
                    if buffer and not discarding:
                        yield lineno, self._decode(bytes(buffer), stats, chain).rstrip("\r")
                        stats.lines += 1
                    break

                buffer.extend(chunk)
                while True:
                    newline = buffer.find(b"\n")
                    if newline < 0:
                        break
                    segment = bytes(buffer[:newline])
                    del buffer[: newline + 1]
                    if discarding:
                        discarding = False
                        continue
                    if len(segment) > self.max_line_bytes:
                        segment = segment[: self.max_line_bytes]
                        stats.truncated_lines += 1
                    yield lineno, self._decode(segment, stats, chain).rstrip("\r")
                    lineno += 1
                    stats.lines += 1

                if not discarding and len(buffer) > self.max_line_bytes:
                    truncated = bytes(buffer[: self.max_line_bytes])
                    buffer.clear()
                    discarding = True
                    stats.truncated_lines += 1
                    yield lineno, self._decode(truncated, stats, chain).rstrip("\r")
                    lineno += 1
                    stats.lines += 1

                if watcher is None:
                    continue
                event = watcher.check()
                if event is None:
                    continue
                stats.rotation_events.append(event)
                if self._rotation_hook is not None:
                    self._rotation_hook(self._logical(real), event)
                if not follow_rotation:
                    return
                # 跟随模式：关掉旧句柄，从新文件第 1 行接着读
                stream.close()
                stream = self._open_binary(real)
                watcher = RotationWatcher(str(real))
                buffer.clear()
                discarding = False
        finally:
            stream.close()

    # --------------------------------------------------------- 扩展能力

    def expand_sources(self, sources: Sequence[str], *, missing: str = "warn") -> list[str]:
        """把单文件 / 目录 / 通配符三种写法统一展开成文件列表（FR-2.1）。

        ``missing`` 决定"路径不存在"时怎么办，三种取值各有明确用途：

        - ``"warn"``（默认）：记一条告警后跳过。日志源用它 —— 缺一份日志要留痕
        - ``"skip"``：**静默**跳过。基线采集用它 —— Ubuntu 22.04 没有
          ``/etc/rc.local``、最小化安装没有 ``/var/spool/cron``、容器里没有
          ``/etc/crontab``，这些是发行版差异，不是故障，每轮刷警告会淹没真正的告警
        - ``"raise"``：抛 :class:`ReaderError`。仅用于"这份文件必须有"的显式场景
        """
        if missing not in {"warn", "skip", "raise"}:
            raise ValueError(f"missing 只能是 warn/skip/raise，收到 {missing!r}")
        collected: list[str] = []
        seen: set[str] = set()
        for source in sources:
            for resolved in self._expand_one(source, missing=missing):
                if resolved not in seen:
                    seen.add(resolved)
                    collected.append(resolved)
        return collected

    def _expand_one(self, source: str, *, missing: str = "warn") -> list[str]:
        real = self._resolve(source)
        if any(ch in source for ch in _GLOB_CHARS):
            return self.glob(source)
        if real.is_dir():
            files = sorted(str(p) for p in real.rglob("*") if p.is_file())
            return [self._logical(Path(f)) for f in files]
        if real.is_file():
            return [self._logical(real)]
        if missing == "raise":
            raise ReaderError(f"路径不存在或不可读：{source}")
        if missing == "warn":
            self._warn(f"路径不存在或不可读，已跳过：{source}")
        return []

    def iter_sources(self, sources: Sequence[str]) -> Iterator[tuple[str, int, str]]:
        """按源批量读取，产出 ``(路径, 行号, 内容)``。M3 预处理层的入口。"""
        for path in self.expand_sources(sources):
            try:
                for lineno, line in self.iter_lines(path):
                    yield path, lineno, line
            except ReaderError as exc:
                self._warn(str(exc))

    # ------------------------------------------- 逻辑日志源（契约 v1 §5.3/§5.4）

    def resolve_source(self, source: LogSource) -> SourceCoverage:
        """按候选顺序解析出真实路径，并给出覆盖状态。

        顺序取第一个存在的候选，找到即停；全都没有时 ``optional`` 决定是
        "静默跳过"还是"记为 missing 由报告层产出 data_source_missing"。
        """
        path = resolve_candidates(source.candidates, self.exists)
        if path is not None:
            return SourceCoverage(name=source.name, path=path, status=STATUS_OK)
        if source.optional:
            return SourceCoverage(
                name=source.name, path=None, status=STATUS_SKIPPED, reason="optional"
            )
        tried = "、".join(source.candidates)
        return SourceCoverage(
            name=source.name, path=None, status=STATUS_MISSING, reason=f"候选路径均不存在：{tried}"
        )

    def track_source(self, source: LogSource) -> SourceCoverage:
        """解析逻辑源并把覆盖情况记入本轮 ``coverage``（不读取内容）。

        ``read_source`` 是"解析 + 读取"的便捷版；预处理流水线需要先拿到路径
        再决定怎么读（例如 W3C 要先读头部），所以单独暴露解析这一步。
        """
        coverage = self.resolve_source(source)
        self._coverage.append(coverage)
        if coverage.status == STATUS_MISSING:
            self._warn(f"数据源缺失：{coverage.format_line()}")
        return coverage

    def read_source(self, source: LogSource) -> Iterator[tuple[int, str]]:
        """读一条逻辑日志源，同时把覆盖情况记到 ``self.coverage``。

        读不到不抛异常：状态记为 missing/unreadable，由报告层决定怎么呈现。
        """
        coverage = self.track_source(source)
        if coverage.path is None:
            return
        try:
            for lineno, line in self.iter_lines(coverage.path):
                coverage.lines += 1
                yield lineno, line
        except (ReaderError, OSError) as exc:
            coverage.status = STATUS_UNREADABLE
            coverage.reason = str(exc)
            self._warn(f"数据源不可读：{coverage.format_line()}")

    def read_sources(self, sources: Sequence[LogSource]) -> Iterator[tuple[str, int, str]]:
        """按逻辑源批量读取，产出 ``(源名, 行号, 内容)``。M3 预处理的主入口。"""
        for source in sources:
            for lineno, line in self.read_source(source):
                yield source.name, lineno, line

    @property
    def coverage(self) -> tuple[SourceCoverage, ...]:
        """本轮所有逻辑源的覆盖情况，供报告层渲染 §5.4 的"数据源覆盖"区块。"""
        return tuple(self._coverage)

    def format_coverage(self) -> str:
        return format_coverage(self._coverage)

    def reset_coverage(self) -> None:
        self._coverage.clear()

    def rotation_group(self, path: str) -> RotationInfo:
        """返回同一条日志的轮转视图（归档链旧 → 新），用于补读轮转期间的内容。

        返回的路径仍是"逻辑路径"（相对 root 的形式），与 ``locator`` 保持一致。
        """
        info = group_rotations(str(self._resolve(path)))
        return RotationInfo(
            active=self._logical(Path(info.active)),
            archived=tuple(self._logical(Path(p)) for p in info.archived),
            has_active=info.has_active,
        )

    # ------------------------------------------------------------- 内部实现

    def _open_binary(self, path: Path):
        try:
            with open(path, "rb") as probe:
                head = probe.read(8)
        except FileNotFoundError as exc:
            raise ReaderError(f"日志文件不存在：{self._logical(path)}") from exc
        except PermissionError as exc:
            raise ReaderError(f"无权限读取：{self._logical(path)}（请确认巡检账号权限）") from exc
        except OSError as exc:
            raise ReaderError(f"打开失败：{self._logical(path)}（{exc.strerror}）") from exc

        kind = _detect_compression(head)
        if kind == "gzip":
            return gzip.open(path, "rb")
        if kind == "bzip2":
            return bz2.open(path, "rb")
        if kind == "xz":
            return lzma.open(path, "rb")
        return open(path, "rb")

    @staticmethod
    def _peek(stream, size: int) -> bytes:
        head = stream.read(size)
        try:
            stream.seek(0)
        except (OSError, ValueError):
            pass
        return head

    def _decode(self, raw: bytes, stats: ReadStats, chain: tuple[str, ...]) -> str:
        try:
            return raw.decode(stats.encoding)
        except UnicodeDecodeError:
            stats.decode_fallbacks += 1
            text, report = decode_bytes(raw, chain)
            if not report.strict:
                self._warn(f"第 {stats.lines + 1} 行编码无法识别，已按 {report.encoding} 替换非法字节")
            return text

    def _warn(self, message: str) -> None:
        logger = self.logger
        if logger is None:
            return
        for name in ("warning", "warn"):
            method = getattr(logger, name, None)
            if callable(method):
                method(message)
                return


__all__ = ["FileReader", "ReaderError", "ReadStats", "DecodeReport"]
