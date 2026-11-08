"""用项目共享样本跑读取层（tests/fixtures/logs/，见该目录 README）。

这一组测试的价值：**别人造的样本、我这边读出来行数和预期一致**，
说明读取层与样本生成方的假设没有分歧（行号、编码、行尾处理）。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from intranet_inspection.reader import FileReader

FIXTURES = Path(__file__).parent / "fixtures" / "logs"


@pytest.mark.parametrize(
    ("filename", "expected_lines"),
    [
        ("auth_ubuntu24.log", 27),
        ("auth_centos7_secure.log", 15),
        ("nginx_access.log", 14),
        ("app_multiline.log", 12),
        ("gbk_encoded.log", 4),
        ("broken_utf8.log", 3),
    ],
)
def test_line_counts_match_fixture_readme(filename, expected_lines):
    rows = list(FileReader().iter_lines(str(FIXTURES / filename)))
    assert len(rows) == expected_lines
    assert [n for n, _ in rows] == list(range(1, expected_lines + 1))


def test_ubuntu_iso8601_line_preserved_verbatim():
    """raw 要能原样保留：证据链靠它证明结论，不能被读取层改写。"""
    rows = list(FileReader().iter_lines(str(FIXTURES / "auth_ubuntu24.log")))
    lineno, line = rows[0]
    assert lineno == 1
    assert line.startswith("2026-11-08T13:19:01.100221+08:00 lab-ubuntu CRON[1021]:")
    assert line == line.rstrip("\r\n")


def test_centos_traditional_timestamp_line_preserved():
    rows = list(FileReader().iter_lines(str(FIXTURES / "auth_centos7_secure.log")))
    assert rows[0][1].startswith("Nov  8 13:21:02 lab-centos7 sshd[2048]: Failed password")


def test_gbk_fixture_decodes_to_chinese():
    reader = FileReader()
    rows = list(reader.iter_lines(str(FIXTURES / "gbk_encoded.log")))
    assert reader.last_stats.encoding == "gb18030"
    assert "数据库连接失败" in rows[0][1]
    assert reader.last_stats.decode_fallbacks == 0


def test_broken_utf8_fixture_keeps_good_lines():
    """坏行降级、好行不受牵连 —— 这是"一份日志写坏几个字节不至于整轮失明"。"""
    reader = FileReader()
    rows = list(reader.iter_lines(str(FIXTURES / "broken_utf8.log")))

    assert len(rows) == 3
    assert "Accepted publickey" in rows[0][1]
    assert "Connection closed" in rows[2][1]
    assert reader.last_stats.decode_fallbacks == 1


def test_nginx_fixture_quotes_survive():
    """访问日志行内含引号与空格，读取层不得做任何切割或转义。"""
    rows = list(FileReader().iter_lines(str(FIXTURES / "nginx_access.log")))
    assert any('"GET ' in line for _, line in rows)
    assert all(line.count('"') % 2 == 0 for _, line in rows)


def test_multiline_fixture_returns_raw_lines_not_merged():
    """合并是 M3 的事，读取层只负责如实给出行号 —— 否则证据链会指错行。"""
    rows = list(FileReader().iter_lines(str(FIXTURES / "app_multiline.log")))
    assert len(rows) == 12
    assert any(line.lstrip().startswith("at ") for _, line in rows)


def test_fixture_files_are_never_modified():
    before = {p.name: p.stat().st_mtime_ns for p in FIXTURES.iterdir() if p.is_file()}
    reader = FileReader()
    for name in before:
        list(reader.iter_lines(str(FIXTURES / name)))
    after = {p.name: p.stat().st_mtime_ns for p in FIXTURES.iterdir() if p.is_file()}
    assert before == after
