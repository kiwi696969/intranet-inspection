"""编码容错链测试（FR-2.7）。

内网真实场景：同一台机器上 nginx 是 UTF-8，国产化中间件导出的日志是 GBK，
某个老应用的日志里偶尔混进半个汉字。这三种都得读得出来、读不崩。
"""

from __future__ import annotations

import pytest

from intranet_inspection.reader import FileReader, decode_bytes, detect_encoding
from intranet_inspection.reader.encoding import DEFAULT_ENCODING_CHAIN


def test_pure_utf8_detected():
    sample = "2026-11-08 sshd 登录失败\n".encode("utf-8")
    assert detect_encoding(sample) == "utf-8"


def test_gbk_log_is_readable():
    text = "2026-11-08 登录失败：用户 root 密码错误\n"
    assert detect_encoding(text.encode("gbk")) == "gb18030"
    decoded, report = decode_bytes(text.encode("gbk"))
    assert decoded == text
    assert report.strict is True


def test_utf8_bom_stripped(tmp_path):
    path = tmp_path / "bom.log"
    path.write_bytes(b"\xef\xbb\xbf" + "第一行\n第二行\n".encode("utf-8"))
    reader = FileReader()
    lines = [line for _, line in reader.iter_lines(str(path))]
    assert lines == ["第一行", "第二行"]
    assert reader.last_stats.encoding == "utf-8-sig"


def test_broken_line_falls_back_without_crash(tmp_path):
    """第 2 行混进非法 UTF-8 字节：整轮不能抛异常，且要统计到降级次数。"""
    path = tmp_path / "mixed.log"
    path.write_bytes("正常行一\n".encode("utf-8") + b"\xff\xfe\x00 broken \n" + "正常行三\n".encode("utf-8"))

    reader = FileReader()
    lines = [line for _, line in reader.iter_lines(str(path))]

    assert len(lines) == 3
    assert lines[0] == "正常行一"
    assert lines[2] == "正常行三"
    assert reader.last_stats.decode_fallbacks == 1
    assert reader.last_stats.degraded is True


def test_gbk_directory_with_reader_root(tmp_path):
    logdir = tmp_path / "app"
    logdir.mkdir()
    (logdir / "a.log").write_bytes("中文日志一\n".encode("gbk"))

    reader = FileReader(root=tmp_path)
    lines = [line for _, line in reader.iter_lines("app/a.log")]
    assert lines == ["中文日志一"]


def test_forced_encoding_wins(tmp_path):
    """快照回放时按记录的编码强制解码，不复用探测结果。"""
    path = tmp_path / "forced.log"
    path.write_bytes("2026-11-08 事件\n".encode("gbk"))
    reader = FileReader()
    lines = [line for _, line in reader.iter_lines(str(path), encoding="gb18030")]
    assert lines == ["2026-11-08 事件"]
    assert reader.last_stats.encoding == "gb18030"


def test_latin1_last_resort():
    decoded, report = decode_bytes(b"\xff\xfe\xfd\xfc\xfb", chain=DEFAULT_ENCODING_CHAIN)
    assert report.encoding in {"latin-1", "gb18030"}
    assert isinstance(decoded, str)


@pytest.mark.parametrize("encoding", ["utf-8", "gb18030"])
def test_read_text_uses_chain(tmp_path, encoding):
    path = tmp_path / f"read_{encoding}.log"
    text = "行一\n行二\n"
    path.write_bytes(text.encode(encoding))
    assert FileReader().read_text(str(path)) == text
