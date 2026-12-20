"""字节级读取（哈希校验前置能力，见 docs/proposals/contract-read-bytes.md）。"""

from __future__ import annotations

import gzip
import hashlib

from intranet_inspection.reader import FileReader


def test_read_bytes_plain_matches_file_bytes(tmp_path):
    path = tmp_path / "a.log"
    payload = "2026-11-08 事件\n".encode("utf-8")
    path.write_bytes(payload)
    assert FileReader().read_bytes(str(path)) == payload


def test_read_bytes_keeps_crlf_and_bom(tmp_path):
    """不做换行归一化、不剥 BOM —— 否则哈希与真实文件对不上。"""
    path = tmp_path / "crlf.log"
    payload = b"\xef\xbb\xbf" + b"line1\r\nline2\r\n"
    path.write_bytes(payload)
    assert FileReader().read_bytes(str(path)) == payload


def test_read_bytes_preserves_gbk_bytes(tmp_path):
    """GBK 文件读成 str 再 encode 会变成 UTF-8 字节，哈希就错了 —— 这里必须原样。"""
    payload = "数据库连接失败\n".encode("gbk")
    path = tmp_path / "gbk.log"
    path.write_bytes(payload)

    reader = FileReader()
    assert reader.read_bytes(str(path)) == payload
    assert reader.read_text(str(path)).encode("utf-8") != payload  # 反例，说明为什么不能用 read_text


def test_read_bytes_decompresses_gz(tmp_path):
    """归档返回解压后的内容：压缩包哈希会因重新压缩而变，做不了基线。"""
    payload = b"archived line\n" * 10
    path = tmp_path / "a.log.1.gz"
    with gzip.open(path, "wb") as fh:
        fh.write(payload)

    assert FileReader().read_bytes(str(path)) == payload


def test_read_bytes_streams_large_file(tmp_path):
    payload = b"x" * (1024 * 1024)
    path = tmp_path / "big.bin"
    path.write_bytes(payload)
    data = FileReader(chunk_size=4096).read_bytes(str(path))
    assert data == payload
    assert len(data) == 1024 * 1024


def test_hash_from_read_bytes_is_stable(tmp_path):
    """两个内容相同的文件（不同路径）必须算出同一哈希 —— 基线比对的前提。"""
    a = tmp_path / "a.log"
    b = tmp_path / "sub" / "b.log"
    b.parent.mkdir()
    content = "相同内容\n".encode("gbk")
    a.write_bytes(content)
    b.write_bytes(content)

    reader = FileReader()
    ha = hashlib.sha256(reader.read_bytes(str(a))).hexdigest()
    hb = hashlib.sha256(reader.read_bytes(str(b))).hexdigest()
    assert ha == hb


def test_read_bytes_missing_file_raises(tmp_path):
    import pytest

    from intranet_inspection.reader import ReaderError

    with pytest.raises(ReaderError):
        FileReader().read_bytes(str(tmp_path / "ghost.log"))
