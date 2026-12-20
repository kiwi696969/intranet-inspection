"""滚动日志检测（FR-2.6）。

日志轮转有两种形态，这里各管一半：

**A. 静态归档（读到之前就已经轮转了）**
``logrotate`` 默认把历史压成 ``access.log.1`` / ``access.log.2.gz`` …；
按日期轮转的方案是 ``access.log-20261108.gz``。判断"哪些文件属于同一条日志"
不能靠猜，按"归档名以当前文件名为前缀"来归组，兼容序号式与日期式两种命名。

**B. 运行期轮转（正在读的时候被轮转了）**
两种后果必须区分开：
- ``rotated``：路径还在，但 inode 变了 —— 旧句柄仍可读完（Linux），新内容从 0 行开始；
- ``truncated``：inode 没变，文件却变短了 —— ``copytruncate`` 模式，旧句柄读到 EOF 即止，
  继续读会读到被截断后的重复内容，必须重新从头读。

检测时机由调用方决定（``FileReader.iter_lines`` 每读完一个 chunk 检查一次）。
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Iterator

_COMP_SUFFIX = r"(?:\.(?:gz|bz2|xz))?"

#: 轮转归档的两种命名：``<活动文件名>.<序号>[.压缩]`` 与 ``<活动文件名>[-._]<日期>[.压缩]``
_ROTATED_RE = re.compile(
    rf"^(?P<base>.+?)(?:\.(?P<seq>\d{{1,4}})|[-._](?P<date>\d{{8}}(?:[-_.]?\d{{4,6}})?)){_COMP_SUFFIX}$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RotationInfo:
    """一条日志的轮转视图。``chain`` 按"旧 → 新"排列，可直接顺序补读。"""

    active: str
    archived: tuple[str, ...] = ()
    has_active: bool = True
    """活动文件当前是否存在。路径可能已被清理，只在归组时判定一次。"""

    @property
    def is_rotated(self) -> bool:
        return bool(self.archived)

    @property
    def chain(self) -> tuple[str, ...]:
        if self.has_active and self.active:
            return (*self.archived, self.active)
        return self.archived

    def describe(self) -> str:
        if not self.is_rotated:
            return f"{self.active}（无历史归档）"
        return f"{self.active}（历史归档 {len(self.archived)} 个）"


def _rotation_key(name: str, base_name: str) -> tuple[int, int] | None:
    """返回排序键 (分组, 新旧)，无法解析为轮转归档时返回 None。

    分组：0 = 日期式，1 = 序号式。组内序号越小越旧（日期升序），
    序号式的序号越大越旧（``.3`` 比 ``.1`` 更早）。
    """
    match = _ROTATED_RE.match(name)
    if not match or not name.startswith(base_name):
        return None
    if match.group("date"):
        return (0, int(re.sub(r"\D", "", match.group("date"))))
    return (1, -int(match.group("seq")))


def group_rotations(path: str, *, parent_listing: list[str] | None = None) -> RotationInfo:
    """把 ``path`` 与它目录下的轮转归档归成一条链（旧 → 新）。

    ``parent_listing`` 仅用于测试注入，生产路径走 ``os.listdir``。
    """
    directory = os.path.dirname(os.path.abspath(path)) or "."
    base_name = os.path.basename(path)
    try:
        names = parent_listing if parent_listing is not None else os.listdir(directory)
    except OSError:
        return RotationInfo(active=path)

    keyed: list[tuple[tuple[int, int], str]] = []
    for name in names:
        if name == base_name:
            continue
        key = _rotation_key(name, base_name)
        if key is not None:
            keyed.append((key, os.path.join(directory, name)))
    keyed.sort(key=lambda item: item[0])
    active_path = os.path.join(directory, base_name)
    return RotationInfo(
        active=active_path,
        archived=tuple(p for _, p in keyed),
        has_active=os.path.exists(active_path),
    )


def iter_rotation_chain(path: str) -> Iterator[str]:
    """按时间顺序产出同一日志的所有文件（归档 → 当前）。"""
    yield from group_rotations(path).chain


@dataclass
class RotationWatcher:
    """读文件过程中监视轮转。

    >>> watcher = RotationWatcher("/var/log/nginx/access.log")
    >>> watcher.check()
    None
    """

    path: str
    _inode: int | None = field(default=None, repr=False)
    _size: int | None = field(default=None, repr=False)
    last_event: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self.snapshot()

    def snapshot(self) -> None:
        try:
            st = os.stat(self.path)
        except OSError:
            self._inode = self._size = None
            return
        self._inode = st.st_ino
        self._size = st.st_size

    def check(self) -> str | None:
        """返回 ``"rotated"`` / ``"truncated"`` / ``"missing"``，无变化返回 None。"""
        try:
            st = os.stat(self.path)
        except OSError:
            self.last_event = "missing"
            return self.last_event

        event: str | None = None
        if self._inode is not None and st.st_ino != self._inode:
            event = "rotated"
        elif self._size is not None and st.st_size < self._size:
            event = "truncated"

        if event:
            # 更新基线，避免同一次变化被反复上报
            self._inode, self._size = st.st_ino, st.st_size
        else:
            self._size = st.st_size
        self.last_event = event
        return event
