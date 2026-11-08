"""流式读取与日志源展开测试（FR-2.1 / FR-2.9）。"""

from __future__ import annotations

import pytest

from intranet_inspection.context import FileStat, Reader
from intranet_inspection.reader import FileReader, ReaderError


def _write(path, text: str, encoding: str = "utf-8"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode(encoding))
    return path


def test_reader_satisfies_protocol():
    """契约 §三：FileReader 必须能被 isinstance 判定为 Reader。"""
    assert isinstance(FileReader(), Reader)


def test_iter_lines_basic_and_line_numbers(tmp_path):
    path = _write(tmp_path / "a.log", "第一行\n第二行\n第三行\n")
    rows = list(FileReader().iter_lines(str(path)))
    assert rows == [(1, "第一行"), (2, "第二行"), (3, "第三行")]


def test_iter_lines_without_trailing_newline(tmp_path):
    path = _write(tmp_path / "b.log", "只有一行没有换行")
    assert list(FileReader().iter_lines(str(path))) == [(1, "只有一行没有换行")]


def test_crlf_is_stripped(tmp_path):
    path = tmp_path / "crlf.log"
    path.write_bytes(b"line1\r\nline2\r\n")
    assert [line for _, line in FileReader().iter_lines(str(path))] == ["line1", "line2"]


def test_blank_lines_preserved(tmp_path):
    path = tmp_path / "blank.log"
    path.write_bytes(b"a\n\nb\n")
    assert [line for _, line in FileReader().iter_lines(str(path))] == ["a", "", "b"]


def test_start_line_for_resume(tmp_path):
    """断点续读：从上次的行号接着往下，不能让证据里的行号错位。"""
    path = _write(tmp_path / "c.log", "l1\nl2\nl3\n")
    rows = list(FileReader().iter_lines(str(path), start_line=100))
    assert [n for n, _ in rows] == [100, 101, 102]


def test_long_line_is_truncated_not_loaded(tmp_path):
    """超长行（例如单行几 MB 的 JSON）必须截断，不能让内存顶上去。"""
    path = tmp_path / "long.log"
    long_line = "x" * 500
    path.write_bytes(f"{long_line}\nok\n".encode("utf-8"))

    reader = FileReader(max_line_bytes=100)
    rows = list(reader.iter_lines(str(path)))

    assert rows[0][0] == 1
    assert len(rows[0][1]) == 100
    assert rows[1] == (2, "ok")
    assert reader.last_stats.truncated_lines == 1


def test_streaming_does_not_read_whole_file(tmp_path, monkeypatch):
    """用很小的 chunk 读 5000 行：行数与内容都要对，验证切分逻辑不依赖整块。"""
    path = tmp_path / "big.log"
    lines = [f"2026-11-08 event {i}" for i in range(5000)]
    path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))

    reader = FileReader(chunk_size=37)
    got = [line for _, line in reader.iter_lines(str(path))]
    assert got == lines
    assert reader.last_stats.lines == 5000


def test_expand_sources_single_dir_glob(tmp_path):
    _write(tmp_path / "logs" / "a.log", "a\n")
    _write(tmp_path / "logs" / "b.log", "b\n")
    _write(tmp_path / "logs" / "sub" / "c.log", "c\n")
    _write(tmp_path / "other.txt", "x\n")

    reader = FileReader(root=tmp_path)
    single = reader.expand_sources(["logs/a.log"])
    assert single == ["logs/a.log"]

    whole_dir = reader.expand_sources(["logs"])
    assert whole_dir == ["logs/a.log", "logs/b.log", "logs/sub/c.log"]

    pattern = reader.expand_sources(["logs/*.log"])
    assert pattern == ["logs/a.log", "logs/b.log"]

    recursive = reader.expand_sources(["logs/**/*.log"])
    assert "logs/sub/c.log" in recursive


def test_expand_sources_missing_is_skipped(tmp_path):
    """假设里的"权限不足/文件缺失记录而不中断"，在读取层就落实掉。"""
    warnings: list[str] = []
    logger = type("L", (), {"warning": lambda self, msg: warnings.append(msg)})()

    reader = FileReader(root=tmp_path, logger=logger)
    assert reader.expand_sources(["/nope/not-exist.log"]) == []
    assert warnings and "not-exist.log" in warnings[0]


def test_iter_sources_yields_path_and_line(tmp_path):
    _write(tmp_path / "logs" / "a.log", "x1\nx2\n")
    rows = list(FileReader(root=tmp_path).iter_sources(["logs"]))
    assert rows == [
        ("logs/a.log", 1, "x1"),
        ("logs/a.log", 2, "x2"),
    ]


def test_stat_and_cache_key(tmp_path):
    path = _write(tmp_path / "s.log", "abc")
    stat = FileReader().stat(str(path))
    assert isinstance(stat, FileStat)
    assert stat.size == 3
    assert stat.cache_key.startswith(str(path))


def test_missing_file_raises_reader_error(tmp_path):
    with pytest.raises(ReaderError):
        list(FileReader().iter_lines(str(tmp_path / "ghost.log")))


def test_glob_relative_to_root(tmp_path):
    _write(tmp_path / "var" / "log" / "nginx" / "access.log", "1\n")
    reader = FileReader(root=tmp_path)
    assert reader.glob("var/log/nginx/*.log") == ["var/log/nginx/access.log"]


def test_read_only_never_creates_files(tmp_path):
    """铁律 3：读取层不得产生任何写操作。"""
    path = _write(tmp_path / "ro.log", "a\nb\n")
    before = sorted(p.name for p in tmp_path.iterdir())
    list(FileReader().iter_lines(str(path)))
    FileReader().read_text(str(path))
    after = sorted(p.name for p in tmp_path.iterdir())
    assert before == after
