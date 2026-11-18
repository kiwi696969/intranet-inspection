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
import os
import inspect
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
    #: 文件系统对象号。**不进基线 JSON**（换文件系统、还原备份都会让它变，而内容
    #: 一个字没变），只作断点进度的第四项校验依据（FR-9.1）。0 = 未知。
    inode: int = 0

    def to_dict(self) -> dict:
        return {"path": self.path, "digest": self.digest, "size": self.size, "mtime": self.mtime}


@dataclass
class Baseline:
    """一份基线。可存成 JSON，便于离线比对与归档（FR-3.4）。"""

    entries: dict[str, BaselineEntry] = field(default_factory=dict)
    algorithm: str = "sha256"
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    version: int = 1
    #: 本机不存在的基线路径。**采集时静默跳过，但必须留痕** ——
    #: 不记下来的话，报告里"0 条高危"就分不清"没问题"还是"根本没查"。
    missing_roots: list[str] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.entries)

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "created_at": self.created_at.isoformat(),
            "missing_roots": list(self.missing_roots),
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
            missing_roots=list(data.get("missing_roots") or []),
        )

    @classmethod
    def load(cls, path: str) -> "Baseline":
        """读基线文件。**文件不存在返回空基线**（首次运行属正常，不该崩）。"""
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return cls.from_dict(json.load(fh))
        except FileNotFoundError:
            return cls()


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
    #: ``(路径, 旧 mtime, 新 mtime)``：**内容没变、只有 mtime 变了**。
    #: 单独一列而不是并进 ``modified``：mtime 变化可能只是 touch / 包管理器重装 /
    #: 备份还原，按"被篡改"报会淹没真告警。默认不采集（``ignore_mtime=True``），
    #: 只有规则里显式写 ``ignore_mtime: false`` 才填。
    touched: list[tuple[str, float, float]] = field(default_factory=list)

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
        size, mtime, inode = stat.size, stat.mtime, int(getattr(stat, "inode", 0) or 0)
    except ReaderError:
        size, mtime, inode = len(data), 0.0, 0
    return BaselineEntry(path=path, digest=digest, size=size, mtime=mtime, inode=inode)


#: mtime 比较容差（秒）。REAL 存 double 往返无损，但不同文件系统的时间戳精度
#: 不同，留一点余量，否则断点会永远命中不了。
_MTIME_TOLERANCE = 1e-6


def diff_key(path: object) -> str:
    """比较用的路径键：**正斜杠 + normpath**。

    基线在真机上建（Windows 上键是 `C:////etc////passwd`），快照回放的 Reader 返回清单里的
    写法（`C:/etc/passwd`）。直接用原始字符串比，同一份文件会同时被判成"基线里已消失"
    与"基线外新增"—— 2026-11-15 `inspect selfcheck` 的「回放一致」项因此红过
    （真机 13 条 / 回放 16 条，多出的 3 条全是这种假删除）。

    只用于**比对**，不改写基线里存的原始路径：报告要显示用户当初配置的那个写法。
    """
    return os.path.normpath(str(path)).replace("\\", "/")


def _unchanged_since(
    reader: FileReader, path: str, size: int, mtime: float, inode: int = 0
) -> bool:
    """断点命中的安全校验：文件可能在"上次中断"和"这次续检"之间被改过。

    不复用旧 digest 的代价是多算一次哈希；复用错 digest 的代价是**漏报**——
    攻击者只要在巡检中断的窗口里改文件，就能让续检报"与基线一致"。
    所以 size / mtime / inode 任何一项对不上，一律重算。

    ``inode`` 是第三项判据，专门对付"外表没换"的改动：``cp -p important.sh``
    或 ``touch -d`` 能让新文件与原文件的 size + mtime 完全一致，只比这两项时
    续检会拿旧 digest 交差。任一侧为 0（旧库迁移上来的行、快照回放）则跳过这项
    —— 拿不准就不比，退回两项判据，不能因为缺 inode 而整片不复用。
    """
    try:
        stat = reader.stat(path)
    except (ReaderError, OSError):
        return False
    if stat.size != size:
        return False
    if abs(float(stat.mtime) - float(mtime)) > _MTIME_TOLERANCE:
        return False
    current_inode = int(getattr(stat, "inode", 0) or 0)
    if inode and current_inode and current_inode != inode:
        return False
    return True


def _progress_row(progress: object | None, path: str) -> tuple[str, int, float, int] | None:
    """取进度行，统一成 ``(digest, size, mtime, inode)``。

    优先 ``get_full``（带 inode）。协议里公布的只有 ``get``，三元组；老实现
    直接退回三项、inode 记 0 —— 少一层校验，但不会因为缺方法就整片不复用。
    """
    if progress is None:
        return None
    getter = getattr(progress, "get_full", None)
    row = getter(path) if callable(getter) else None
    if row is None:
        getter = getattr(progress, "get", None)
        row = getter(path) if callable(getter) else None
    if row is None or len(row) < 3:
        return None
    inode = int(row[3]) if len(row) > 3 else 0
    return (str(row[0]), int(row[1]), float(row[2]), inode)


def _put_accepts_inode(putter: object) -> bool:
    """``put`` 是否收 ``inode``。按签名判断，不靠 try/except TypeError ——
    后者会把 put 内部的真 bug 一起吞掉。"""
    try:
        params = inspect.signature(putter).parameters  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return True
    return "inode" in params


def _progress_put(progress: object | None, path: str, entry: BaselineEntry, *, with_inode: bool) -> None:
    if progress is None:
        return
    putter = getattr(progress, "put", None)
    if not callable(putter):
        return
    if with_inode:
        putter(path, entry.digest, entry.size, entry.mtime, entry.inode)
    else:
        putter(path, entry.digest, entry.size, entry.mtime)


def collect_paths(
    reader: FileReader,
    roots: Iterable[str],
    *,
    whitelist: Sequence[str] = (),
    on_missing: str = "skip",
    missing_out: list[str] | None = None,
) -> list[str]:
    """把文件/目录/通配符展开成文件清单（目录递归）。白名单在**采集阶段不生效**。

    ``on_missing="skip"``（默认）：路径不存在就静默跳过，只把根路径记进
    ``missing_out``。基线路径天然跨发行版不同 —— Ubuntu 22.04 没有
    ``/etc/rc.local``、最小化安装没有 ``/var/spool/cron``、容器里没有
    ``/etc/crontab``。按"缺失即报错"实现的话，工具在大部分机器上直接起不来。
    """
    collected: list[str] = []
    seen: set[str] = set()
    for root in roots:
        before = len(collected)
        for path in reader.expand_sources([root], missing=on_missing):
            if path not in seen:
                seen.add(path)
                collected.append(path)
        if missing_out is not None and len(collected) == before:
            # 展开后一个文件都没有 → 这个根要么不存在，要么是空目录，都记下来
            if not reader.exists(root):
                missing_out.append(root)
    return collected


def build_baseline(
    reader: FileReader,
    roots: Iterable[str],
    *,
    algorithm: str = "sha256",
    whitelist: Sequence[str] = (),
    progress: object | None = None,
) -> Baseline:
    """采集基线。读不到的单个文件跳过并计数，不让一个权限问题毁掉整份基线。

    ``progress`` 是 FR-9.3 断点续检的接入点（A 提供、引擎注入）。只要求两个方法：

    - ``get(path) -> (digest, size, mtime) | None``：命中则直接复用，不再读文件；
    - ``put(path, digest, size, mtime)``：算完一个文件回报一次。

    默认 ``None`` 时行为与之前完全一致，B 的独立使用方式不受影响。
    """
    baseline = Baseline(algorithm=algorithm)
    missing: list[str] = []
    paths = collect_paths(reader, roots, whitelist=whitelist, on_missing="skip", missing_out=missing)

    set_total = getattr(progress, "set_total", None)
    if callable(set_total):
        set_total(len(paths))

    putter = getattr(progress, "put", None)
    with_inode = callable(putter) and _put_accepts_inode(putter)

    for path in paths:
        cached = _progress_row(progress, path)
        if cached is not None:
            digest, size, mtime, inode = cached
            if _unchanged_since(reader, path, size, mtime, inode):
                baseline.entries[path] = BaselineEntry(
                    path=path, digest=digest, size=size, mtime=mtime, inode=inode
                )
                continue
            # 文件在中断期间变过：旧 digest 不能再用，落到下面重算
        try:
            entry = hash_file(reader, path, algorithm=algorithm)
        except (ReaderError, OSError):
            continue
        baseline.entries[path] = entry
        _progress_put(progress, path, entry, with_inode=with_inode)
    baseline.missing_roots = missing
    return baseline


def diff_baseline(
    baseline: Baseline,
    reader: FileReader,
    roots: Iterable[str] | None = None,
    *,
    whitelist: Sequence[str] = (),
    progress: object | None = None,
    ignore_mtime: bool = True,
    mtime_tolerance: float = 1.0,
) -> DiffResult:
    """当前状态 vs 基线，给出三态差异。白名单在这里生效。

    ``progress`` 语义同 :func:`build_baseline`：命中进度直接复用 digest，
    但**差异判定仍然每次重算** —— 基线可能在中途被 accept 更新过。

    ``ignore_mtime=False`` 时额外统计"内容未变但 mtime 变了"的路径（``touched``）。
    默认 ``True``：绝大多数场景 mtime 是噪声，且基线里的 mtime 是采集那一刻的值，
    跨机恢复必然不一致，默认开着会全量误报。
    """
    roots = list(roots) if roots is not None else list(baseline.entries)
    current: dict[str, BaselineEntry] = {}
    paths = collect_paths(reader, roots, on_missing="skip")

    set_total = getattr(progress, "set_total", None)
    if callable(set_total):
        set_total(len(paths))

    putter = getattr(progress, "put", None)
    with_inode = callable(putter) and _put_accepts_inode(putter)

    for path in paths:
        cached = _progress_row(progress, path)
        if cached is not None:
            digest, size, mtime, inode = cached
            if _unchanged_since(reader, path, size, mtime, inode):
                current[path] = BaselineEntry(
                    path=path, digest=digest, size=size, mtime=mtime, inode=inode
                )
                continue
            # 文件在中断期间变过：旧 digest 不能再用，落到下面重算
        try:
            entry = hash_file(reader, path, algorithm=baseline.algorithm)
        except (ReaderError, OSError):
            continue
        current[path] = entry
        _progress_put(progress, path, entry, with_inode=with_inode)

    # 基线键可能是真机写法（反斜杠），当前键可能是清单写法（正斜杠）—— 两边都归一后再比。
    baseline_index: dict[str, BaselineEntry] = {}
    for raw, entry in baseline.entries.items():
        baseline_index.setdefault(diff_key(raw), entry)

    result = DiffResult()
    for path, entry in current.items():
        if is_whitelisted(path, whitelist):
            continue
        old = baseline.entries.get(path) or baseline_index.get(diff_key(path))
        if old is None:
            result.added.append((path, entry.digest))
        elif old.digest != entry.digest:
            result.modified.append((path, old.digest, entry.digest))
        elif (
            not ignore_mtime
            and old.mtime > 0
            and entry.mtime > 0
            and abs(entry.mtime - old.mtime) > mtime_tolerance
        ):
            result.touched.append((path, old.mtime, entry.mtime))

    current_keys = {diff_key(item) for item in current}
    for path, entry in baseline.entries.items():
        if path in current or diff_key(path) in current_keys:
            continue
        if is_whitelisted(path, whitelist):
            continue
        result.deleted.append((path, entry.digest))

    result.added.sort()
    result.deleted.sort()
    result.modified.sort()
    result.touched.sort()
    return result


# --------------------------------------------------------------- 基线确认（accept）


@dataclass
class AcceptReport:
    """一次"确认变更并重置基线"的审计记录。

    为什么需要这个动作（A 在 11-08 提的硬要求）：包管理器升级后 ``/usr/bin`` 下
    几十个文件哈希全变，全量告警；如果工具不提供"确认这些变更是合法的，并把基线
    重置到当前状态"的闭环，运维唯一的选择就是**把规则关掉** —— 那这个系统就白做了。
    """

    accepted_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    operator: str = ""
    reason: str = ""
    added: list[tuple[str, str]] = field(default_factory=list)
    deleted: list[tuple[str, str]] = field(default_factory=list)
    modified: list[tuple[str, str, str]] = field(default_factory=list)
    missing_roots: list[str] = field(default_factory=list)
    audit_path: str = ""

    @property
    def total(self) -> int:
        return len(self.added) + len(self.deleted) + len(self.modified)

    def describe(self) -> str:
        return (
            f"accepted added={len(self.added)} deleted={len(self.deleted)} "
            f"modified={len(self.modified)} missing_roots={len(self.missing_roots)}"
        )

    def to_dict(self) -> dict:
        return {
            "accepted_at": self.accepted_at.isoformat(),
            "operator": self.operator,
            "reason": self.reason,
            "added": [{"path": p, "digest": d} for p, d in self.added],
            "deleted": [{"path": p, "old_digest": d} for p, d in self.deleted],
            "modified": [{"path": p, "old_digest": o, "new_digest": n} for p, o, n in self.modified],
            "missing_roots": list(self.missing_roots),
        }


def accept_changes(
    baseline: Baseline,
    reader: FileReader,
    roots: Iterable[str] | None = None,
    *,
    whitelist: Sequence[str] = (),
    reason: str = "",
    operator: str = "",
    audit_path: str | None = None,
    dry_run: bool = False,
) -> tuple[Baseline, AcceptReport]:
    """确认当前状态为新的可信基线，并把这次确认写进审计日志。

    返回 ``(新基线, 审计报告)``。``dry_run=True`` 只算差异、不写任何文件 ——
    CLI 的"预览"用它，避免运维手一抖把真正的入侵也一起"确认"掉了。

    审计日志写成 JSONL（追加），一行一次确认：谁、什么时候、为什么、接受了哪些变更。
    等保检查时这张表就是"变更经过授权"的证据。
    """
    roots_list = list(roots) if roots is not None else list(baseline.entries)
    new_missing: list[str] = []
    fresh = build_baseline(
        reader, roots_list, algorithm=baseline.algorithm, whitelist=whitelist
    )
    new_missing = list(fresh.missing_roots)

    # 基线里不在本次 roots 范围的文件要保留，不能被"确认"顺手删掉
    for path, entry in baseline.entries.items():
        fresh.entries.setdefault(path, entry)

    report = AcceptReport(
        operator=operator,
        reason=reason,
        missing_roots=new_missing,
        audit_path=audit_path or "",
    )
    for path, entry in fresh.entries.items():
        old = baseline.entries.get(path)
        if old is None:
            report.added.append((path, entry.digest))
        elif old.digest != entry.digest:
            report.modified.append((path, old.digest, entry.digest))
    for path, entry in baseline.entries.items():
        if path not in fresh.entries:
            report.deleted.append((path, entry.digest))

    report.added.sort()
    report.deleted.sort()
    report.modified.sort()

    if dry_run:
        return baseline, report

    if audit_path:
        import json as _json

        with open(audit_path, "a", encoding="utf-8") as fh:
            fh.write(_json.dumps(report.to_dict(), ensure_ascii=False) + "\n")
    return fresh, report
