"""压缩归档直读测试（FR-2.8）。

两种现场情况都要覆盖：
1. 后缀和内容一致（access.log.3.gz）
2. 后缀骗人（运维手工改名/去后缀），只能靠魔数判断
"""

from __future__ import annotations

import bz2
import gzip
import lzma

import pytest

from intranet_inspection.reader import FileReader


def test_gzip_with_standard_suffix(tmp_path):
    path = tmp_path / "access.log.3.gz"
    with gzip.open(path, "wb") as fh:
        fh.write("gz 行一\ngz 行二\n".encode("utf-8"))

    rows = list(FileReader().iter_lines(str(path)))
    assert rows == [(1, "gz 行一"), (2, "gz 行二")]


def test_gzip_without_suffix_detected_by_magic(tmp_path):
    path = tmp_path / "rotated.log"
    with gzip.open(path, "wb") as fh:
        fh.write(b"compressed payload\n")

    assert [line for _, line in FileReader().iter_lines(str(path))] == ["compressed payload"]


def test_plain_text_named_gz_is_read_as_plain(tmp_path):
    """后缀 .gz 但内容没压过，按文本读，别直接抛 BadGzipFile。"""
    path = tmp_path / "fake.log.gz"
    path.write_bytes(b"not compressed at all\n")

    assert [line for _, line in FileReader().iter_lines(str(path))] == ["not compressed at all"]


def test_gzip_with_gbk_content(tmp_path):
    path = tmp_path / "gbk.log.1.gz"
    with gzip.open(path, "wb") as fh:
        fh.write("归档里的中文\n".encode("gbk"))

    assert [line for _, line in FileReader().iter_lines(str(path))] == ["归档里的中文"]


@pytest.mark.parametrize(
    ("suffix", "opener"),
    [(".gz", gzip.open), (".bz2", bz2.open), (".xz", lzma.open)],
)
def test_compression_formats(tmp_path, suffix, opener):
    path = tmp_path / f"log{suffix}"
    with opener(path, "wb") as fh:
        fh.write(b"line-a\nline-b\n")
    assert [line for _, line in FileReader().iter_lines(str(path))] == ["line-a", "line-b"]


def test_read_text_from_gz(tmp_path):
    path = tmp_path / "text.log.gz"
    with gzip.open(path, "wb") as fh:
        fh.write("整段文本\n".encode("utf-8"))
    assert FileReader().read_text(str(path)) == "整段文本\n"


def test_truncated_gzip_reports_error_without_silent_success(tmp_path):
    """半截压缩包（拷贝中断）：抛 ReaderError 或 OSError，绝不能假装读成功。"""
    path = tmp_path / "broken.log.gz"
    with gzip.open(path, "wb") as fh:
        fh.write(("x" * 10000 + "\n").encode("utf-8"))
    raw = path.read_bytes()
    path.write_bytes(raw[: len(raw) // 2])

    with pytest.raises(Exception):
        list(FileReader().iter_lines(str(path)))
