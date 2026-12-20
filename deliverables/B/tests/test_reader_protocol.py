"""`Reader` 协议一致性：新写的 Reader 不许再"漏一条方法"（契约 v1.5）。

## 为什么单独立一份

`preprocess/pipeline.py` 直接调 `reader.track_source(source)`，而这个方法长期**不在协议里** ——
能跑只是因为 `FileReader` / `SnapshotReader` 恰好都实现了。A 在 M4 接引擎时撞上
`FakeReader` 缺它而炸在预处理深处，报错看起来像"这个 Reader 坏了"，不像"协议缺一条"。
他 11-08 写了提案（`docs/proposals/contract-track-source.md`），我 11-15 确认并落地。

这份文件把"确认"变成可执行的三条：

1. 协议里真的声明了这两个方法（不是文档说了、代码没加）；
2. **所有**实现都满足协议（含测试替身 —— 它是下一个 Reader 的模板）；
3. `Preprocessor` 的注解是协议而不是具体类（否则类型检查器会继续放行"只实现了部分协议"的 Reader）。
"""

from __future__ import annotations

import inspect

import pytest

from intranet_inspection.context import Reader
from intranet_inspection.preprocess import Preprocessor
from intranet_inspection.reader import FileReader
from intranet_inspection.reader.snapshot import SnapshotReader
from tests.conftest import FakeReader

#: 协议里必须有的方法。前六个是"读数据"，后两个是"日志源"（v1.5 增补）。
READER_METHODS = (
    "exists",
    "stat",
    "read_text",
    "read_bytes",
    "iter_lines",
    "glob",
    "resolve_source",
    "track_source",
)


def test_protocol_declares_log_source_methods():
    """`track_source` / `resolve_source` 必须**在协议里**，不是靠巧合。"""
    for name in ("resolve_source", "track_source"):
        assert hasattr(Reader, name), f"Reader 协议里没有 {name}，预处理的硬依赖又回到鸭子类型了"
        assert callable(getattr(Reader, name))


@pytest.mark.parametrize(
    "build",
    [
        pytest.param(lambda tmp: FileReader(root=tmp), id="FileReader"),
        pytest.param(lambda tmp: FakeReader({}), id="FakeReader"),
    ],
)
def test_reader_implementations_satisfy_protocol(build, tmp_path):
    """每个实现都要能满足协议 —— 测试替身也算，它是下一个 Reader 的模板。"""
    reader = build(tmp_path)
    assert isinstance(reader, Reader)
    for name in READER_METHODS:
        assert callable(getattr(reader, name, None)), f"{type(reader).__name__} 缺 {name}"


def test_snapshot_reader_satisfies_protocol(tmp_path):
    """回放 Reader 同样要满足 —— 它最容易在"离线也要覆盖统计"上漏。"""
    from intranet_inspection.reader.snapshot import create_snapshot

    site = tmp_path / "site"
    site.mkdir()
    (site / "a.log").write_text("x\n", encoding="utf-8")
    dest = tmp_path / "snap"
    create_snapshot(FileReader(root=site), ["a.log"], dest)

    reader = SnapshotReader(dest)
    assert isinstance(reader, Reader)
    for name in READER_METHODS:
        assert callable(getattr(reader, name, None)), f"SnapshotReader 缺 {name}"


def test_preprocessor_annotates_protocol_not_concrete_class():
    """`iter_events(reader=...)` 的注解必须是协议。

    注解写成 `FileReader` 时，一个"只实现了部分协议"的新 Reader 能通过类型检查，
    然后在运行期炸在 `track_source` —— 正是这个提案要消掉的那种错误。
    """
    signature = inspect.signature(Preprocessor.iter_events)
    annotation = signature.parameters["reader"].annotation

    # `from __future__ import annotations` 下注解是字符串，两种形态都要认
    text = annotation if isinstance(annotation, str) else getattr(annotation, "__name__", str(annotation))
    assert "Reader" in text and "FileReader" not in text, f"注解仍是 {text}，应当是 Reader 协议"
