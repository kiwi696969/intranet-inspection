"""共享测试夹具。

FakeReader 让所有模块无需触碰真实文件即可测试 —— 这是铁律 1
（checker 只依赖 ctx.reader）带来的直接好处，也是 B 做快照回放
和 A 做增量巡检时的回归测试基础。
"""

from __future__ import annotations

import fnmatch

import pytest

from intranet_inspection.context import Context, FileStat


class FakeReader:
    """内存文件系统，实现 Reader 协议。"""

    def __init__(self, files: dict[str, str]):
        self.files = dict(files)
        self._counter = 0

    def exists(self, path: str) -> bool:
        return path in self.files

    def stat(self, path: str) -> FileStat:
        if path not in self.files:
            raise FileNotFoundError(path)
        self._counter += 1
        text = self.files[path]
        return FileStat(
            path=path,
            size=len(text.encode("utf-8")),
            mtime=float(self._counter),
            inode=self._counter,
        )

    def read_text(self, path: str, encoding: str | None = None) -> str:
        return self.files[path]

    def read_bytes(self, path: str) -> bytes:
        """契约 v1.1 新增。FakeReader 只有文本，按 UTF-8 还原为字节。

        真实 FileReader 的 read_bytes 保持原始字节、不做换行归一化；
        这里没有编码层可模拟，所以直接用 UTF-8，够哈希类测试用。
        """
        return self.files[path].encode("utf-8")

    def iter_lines(self, path: str):
        for lineno, line in enumerate(self.files[path].splitlines(), start=1):
            yield lineno, line

    def glob(self, pattern: str) -> list[str]:
        return sorted(p for p in self.files if fnmatch.fnmatch(p, pattern))


@pytest.fixture
def make_reader():
    return lambda files: FakeReader(files)


@pytest.fixture
def ctx(make_reader):
    return Context(reader=make_reader({}), dry_run=True)
