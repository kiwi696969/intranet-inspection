"""恶意 / 异常输入的边界（M7 的"边界与异常用例"）。

这些不是洁癖用例。巡检工具面对的是**别人的机器**：日志目录里混进二进制、
某个服务往日志里写 2 MB 的 JSON、Windows 那边导出的是 UTF-16、
读取过程中日志被轮转截断 —— 每一样都真实存在。

判断标准只有一条：**要么正常给出结论，要么明确说出"这行/这份我没法读"**。
不允许的是"没读成，但报告上看起来像没问题"—— 那是这套工具最贵的一种错。

本文件里 3 条用例属于"修过之后才成立"的（UTF-16、CR 换行告警、超长行计数），
其余几条是钉子，防止以后改读取循环时把边界弄丢。
"""

from __future__ import annotations

import os

import pytest

from intranet_inspection.reader import FileReader

# 1 MB 是 Reader 的默认单行上限（`_DEFAULT_MAX_LINE_BYTES`）
DEFAULT_MAX_LINE = 1024 * 1024


def _write(path, payload: bytes):
    path.write_bytes(payload)
    return path


# --------------------------------------------------------------- 超长行


def test_超长行被截断而且不影响后续行(tmp_path):
    """2 MB 的单行：截到上限、记一笔 truncated，下一行照常读。"""
    path = _write(tmp_path / "long.log", b"A" * (2 * 1024 * 1024) + b"\nnormal-line\n")
    reader = FileReader()

    lines = list(reader.iter_lines(str(path)))

    assert [lineno for lineno, _ in lines] == [1, 2]
    assert len(lines[0][1]) == DEFAULT_MAX_LINE, "超长行没有被截到上限"
    assert lines[1][1] == "normal-line"
    assert reader.last_stats.truncated_lines == 1

    # 截断必须留痕，否则报告里会显示"读到 2 行"，而真实文件里那一行有 2 MB
    assert reader.last_stats.lines == 2


def test_超长行不会把整份文件读进内存(tmp_path):
    """10 行 × 1 MB：峰值内存必须远小于文件体积，否则"截断"只是假象。"""
    import tracemalloc

    path = tmp_path / "wide.log"
    with path.open("wb") as fh:
        for _ in range(10):
            fh.write(b"B" * (1024 * 1024))
            fh.write(b"\n")

    tracemalloc.start()
    count = sum(1 for _ in FileReader().iter_lines(str(path)))
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert count == 10
    assert peak < 8 * 1024 * 1024, f"峰值 {peak / 1024 / 1024:.1f} MB，处理超长行时把整块都驻留了"


# --------------------------------------------------------------- 二进制 / 控制字符


def test_二进制文件不抛异常(tmp_path):
    """日志目录里混进一个二进制文件：读得出"行"，但内容不该让 Reader 崩掉。

    `decode_bytes` 有兜底编码（errors="replace"），所以这里断言的是"不炸"，
    不是"内容正确" —— 二进制本来就没有"正确"的读法。
    """
    path = _write(tmp_path / "blob.bin", bytes(range(256)) * 16)
    lines = list(FileReader().iter_lines(str(path)))

    assert lines, "二进制文件也应当按 \\n 切出若干段，而不是静默返回空"
    assert all(isinstance(text, str) for _, text in lines)
    assert all(lineno >= 1 for lineno, _ in lines)


def test_NUL字节不会被吞掉(tmp_path):
    """NUL 是合法字符（有些 Java 日志真会写进去），Reader 不该悄悄删掉它。

    吞掉 NUL 会让"证据链里的原文"和"磁盘上的原文"对不上 —— 复现时对不上账。
    """
    path = _write(tmp_path / "nul.log", b"a\x00b\nc\n")
    lines = list(FileReader().iter_lines(str(path)))

    assert lines[0][1] == "a\x00b"


# --------------------------------------------------------------- 编码：UTF-16


def test_UTF16日志能正确解码(tmp_path):
    """UTF-16（带 BOM）必须按宽字符解码。

    修前实测：整份日志被读成 `'\\ufeff2026-...'` 加一个 `'\\x00'` 行 ——
    因为按 b"\\n" 切字节切在了 UTF-16 的字符中间，每段都解不出来，
    退到兜底编码后成了乱码；下游解析全部失败，报告"0 条"。
    """
    text = "2026-11-08T13:00:00+08:00 host sshd[1]: Failed password for root\n第二行 中文\n"
    path = _write(tmp_path / "utf16.log", text.encode("utf-16"))

    lines = list(FileReader().iter_lines(str(path)))

    assert [text for _, text in lines] == [
        "2026-11-08T13:00:00+08:00 host sshd[1]: Failed password for root",
        "第二行 中文",
    ]
    assert reader_encoding(path) in {"utf-16", "utf-16-le", "utf-16-be"}


def reader_encoding(path) -> str:
    """单独取一次探测结果（用例里要用，但不值得为它造个 fixture）。"""
    reader = FileReader()
    list(reader.iter_lines(str(path)))
    return reader.last_stats.encoding


def test_UTF16的BOM不出现在行内容里(tmp_path):
    """BOM 是"文件头标记"，不是正文 —— 留着会让第一条正则匹配不上。

    注意别在 Python 字符串里再手写一个 ``\\ufeff``：``"x".encode("utf-16")``
    **本身就会加 BOM**，手写一个等于文件里有两个，解出来还会剩一个 —— 那是用例的错，
    不是实现没去 BOM。
    """
    payload = "hello\n".encode("utf-16")
    assert payload[:2] in (b"\xff\xfe", b"\xfe\xff"), "前置条件：utf-16 编码自带 BOM"
    path = _write(tmp_path / "bom.log", payload)
    lines = list(FileReader().iter_lines(str(path)))

    assert lines[0][1] == "hello"


def test_UTF8_BOM也会被去掉(tmp_path):
    """UTF-8 带 BOM（Windows 记事本另存）同样不该把 \\ufeff 带进正文。"""
    path = _write(tmp_path / "bom8.log", "\ufeffhello\n".encode("utf-8"))
    assert list(FileReader().iter_lines(str(path)))[0][1] == "hello"


# --------------------------------------------------------------- 换行：只有 CR


def test_只有CR换行时必须发警告(tmp_path):
    """旧 Mac 风格（只有 \\r）不被支持，但**必须出声**。

    不出声的后果很具体：整份日志变成 1 行 → 解析失败 → 报告"0 条高危"，
    而人看到的是"读到了 1 行"，会以为文件是空的。
    """

    class _Capture:
        def __init__(self):
            self.messages: list[str] = []

        def warning(self, message: str) -> None:
            self.messages.append(message)

    capture = _Capture()
    path = _write(tmp_path / "cr.log", b"line1\rline2\rline3\r")
    lines = list(FileReader(logger=capture).iter_lines(str(path)))

    assert len(lines) == 1, "当前实现只按 \\n 切行，这条钉住行为"
    assert any("\\r" in item and "换行" in item for item in capture.messages), (
        f"没有对 CR 换行发出警告，实际警告：{capture.messages}"
    )


# --------------------------------------------------------------- 读取中被截断


def test_读取过程中文件被截断不抛异常(tmp_path):
    """模拟轮转：读到一半文件被 truncate，Reader 应当正常结束而不是抛错。

    真实场景：logrotate 在巡检跑到一半时把文件清空。抛异常会让整轮任务失败，
    而"文件变短"本身不该算巡检失败。
    """
    path = tmp_path / "rotate.log"
    path.write_bytes(b"".join(b"line-%d\n" % i for i in range(5000)))

    reader = FileReader(chunk_size=1024)
    seen = 0
    try:
        for index, (_lineno, _text) in enumerate(reader.iter_lines(str(path))):
            seen += 1
            if index == 10:
                os.truncate(path, 0)  # 中途清空
    except Exception as exc:  # noqa: BLE001 - 正是要断言"不抛"
        pytest.fail(f"文件被截断时抛了 {type(exc).__name__}: {exc}")

    assert seen >= 11


# --------------------------------------------------------------- 空 / 极小输入


@pytest.mark.parametrize(
    "payload, expected",
    [
        (b"", 0),
        (b"\n", 1),
        (b"no-newline-at-eof", 1),
        (b"\n\n\n", 3),
    ],
)
def test_空文件与末尾无换行(tmp_path, payload, expected):
    """空文件、只有一个换行、末尾没换行 —— 行数不能差一。

    行数差一看着无害，但它会让"断点续读的 start_line"整体错位一格。
    """
    path = _write(tmp_path / "tiny.log", payload)
    assert len(list(FileReader().iter_lines(str(path)))) == expected
