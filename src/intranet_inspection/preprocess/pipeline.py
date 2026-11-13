"""预处理流水线：Reader → 解析 → 多行合并 → Event（FR-2.2/2.3/2.4/2.5）。

一条数据的完整旅程：

```
LogSource(name="auth", candidates=[...], format="syslog")
   ↓  reader.resolve_source()  候选探测（§5.3）
   ↓  reader.iter_lines()      流式按行 + 编码容错 + 轮转检测
   ↓  parsers.parse_syslog()   时间归一化 + 字段抽取
   ↓  MultiLineMerger          堆栈合并（可选窗口合并）
   ↓  Event(ts, source, host, fields, raw, locator)
```

``locator`` 一律取**记录的起始行**（``/var/log/auth.log:12``）：堆栈合并成一条事件后，
拿第 12 行去复现才能看到 "Authentication failed"，指向第 15 行只会看到 `at …`。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterator

from ..models import Event
from ..reader import LogSource, SourceCoverage, resolve_candidates
from ..reader.file_reader import FileReader
from ..reader.sources import STATUS_OK
from .multiline import MultiLineMerger, Record
from .parsers import Parsed, W3CParser, get_parser, is_w3c, wants_multiline
from .timestamps import UTC


@dataclass
class PreprocessStats:
    """一轮预处理的体检报告。写进报告比"看起来没事"有用得多。"""

    lines: int = 0
    events: int = 0
    merged_records: int = 0
    parse_failures: int = 0
    inherited_ts: int = 0
    skipped_blank: int = 0
    failures: list[str] = field(default_factory=list)

    def describe(self) -> str:
        bits = [
            f"lines={self.lines}",
            f"events={self.events}",
            f"merged={self.merged_records}",
            f"parse_failures={self.parse_failures}",
        ]
        if self.inherited_ts:
            bits.append(f"inherited_ts={self.inherited_ts}")
        if self.skipped_blank:
            bits.append(f"blank={self.skipped_blank}")
        return " ".join(bits)


class Preprocessor:
    """把一条逻辑日志源转成 Event 流。

    有状态的部分只有三样：W3C 的列顺序、多行合并缓冲、上一条事件的时间（用于继承）。
    """

    def __init__(
        self,
        *,
        now: datetime | None = None,
        merge_multiline: bool = True,
        window_seconds: float | None = None,
        max_merge_lines: int = 200,
        host_default: str = "localhost",
    ) -> None:
        self.now = now
        self.merge_multiline = merge_multiline
        self.window_seconds = window_seconds
        self.max_merge_lines = max_merge_lines
        self.host_default = host_default
        self.stats = PreprocessStats()
        #: 最近一次 iter_events 的覆盖记录（Reader 无 track_source 时也能观测）
        self.coverage: SourceCoverage | None = None
        self._last_ts: datetime | None = None
        self._source_host: str | None = None

    def iter_events(self, reader: FileReader, source: LogSource) -> Iterator[Event]:
        self.stats = PreprocessStats()
        self._last_ts = None
        self._source_host = source.host

        # 契约 §三 的 Reader 协议只有 exists / stat / read_text / iter_lines / glob。
        # `track_source` 是我的**扩展**，v1.3 提案没进契约（A 2026-11-12 定：不进契约，
        # 按 AttributeError 降级）。所以这里必须能降级，否则任何第三方 Reader
        # （或最小实现的测试替身）都会在解析前就崩 —— 那是契约外的隐式依赖。
        coverage = None
        tracker = getattr(reader, "track_source", None)
        if callable(tracker):
            coverage = tracker(source)
            path = getattr(coverage, "path", None)
        else:
            path = resolve_candidates(source.candidates, reader.exists)
            if path is not None:
                # 自己记一份覆盖，保证行数仍然可统计（report 层从 reader.coverage 取，
                # 没有扩展的 Reader 拿不到，这里至少让 Preprocessor.coverage 可观）
                coverage = SourceCoverage(name=source.name, path=path, status=STATUS_OK)
        self.coverage = coverage

        if path is None:
            return  # 缺日志不产事件，覆盖情况已在 reader.coverage 里
        fmt = source.fmt or "syslog"
        parser = get_parser(fmt) if not is_w3c(fmt) else None
        w3c = W3CParser(default_unit=source.name) if is_w3c(fmt) else None
        merger = MultiLineMerger(
            max_lines=self.max_merge_lines,
            window_seconds=self.window_seconds,
        ) if (self.merge_multiline and wants_multiline(fmt)) else None
        pending: dict[int, Parsed] = {}

        def parse(text: str) -> Parsed | None:
            return w3c.feed(text, now=self.now) if w3c is not None else parser(text, now=self.now)  # type: ignore[misc]

        for lineno, text in reader.iter_lines(path):
            # 两个计数器不是一回事，别混：
            #   coverage.lines —— **物理行数**（报告「数据源覆盖」里那一列，衡量"读了多少"）
            #   self.stats.lines —— 预处理看到的行数（含空行/注释/解析失败）
            #   len(events) —— 事件数（多行合并后会**少于**物理行数）
            # 三者都有人用：C 的报告按 coverage.lines 显示读到的行数，checker 按事件数判定。
            if coverage is not None:
                coverage.lines += 1
            self.stats.lines += 1
            if not text.strip():
                self.stats.skipped_blank += 1
                continue

            parsed = parse(text)
            if parsed is None and is_w3c(fmt) and text.startswith("#"):
                continue  # W3C 头部行，不是数据
            if parsed is not None:
                pending[lineno] = parsed

            if merger is None:
                if parsed is None:
                    self._fail(f"{path}:{lineno} 无法解析（format={fmt}）")
                    continue
                event = self._build_event(parsed, text, path, lineno, source.name)
                if event is not None:
                    yield event
                continue

            for record in merger.feed(lineno, text, parsed.ts if parsed else None):
                event = self._emit(record, pending, path, source.name)
                if event is not None:
                    yield event

        if merger is not None:
            for record in merger.flush():
                event = self._emit(record, pending, path, source.name)
                if event is not None:
                    yield event

    # ------------------------------------------------------------------ 内部

    def _emit(self, record: Record, pending: dict[int, Parsed], path: str, source_name: str) -> Event | None:
        parsed = pending.pop(record.start_lineno, None)
        if parsed is None:
            self._fail(f"{path}:{record.start_lineno} 无法解析（起始行）")
            return None
        if record.merged:
            self.stats.merged_records += 1
            # 正文 = 首行摘出的 message + 续行原文（含缩进，堆栈结构要留着）
            continuation = record.text[len(record.first_line):].lstrip("\n")
            merged_text = f"{parsed.fields.get('message', '')}\n{continuation}"
            return self._build_event(
                parsed,
                merged_text,
                path,
                record.start_lineno,
                source_name,
                merged=True,
                raw=record.first_line,
            )
        return self._build_event(
            parsed, record.first_line, path, record.start_lineno, source_name, raw=record.first_line
        )

    def _build_event(
        self,
        parsed: Parsed,
        text: str,
        path: str,
        lineno: int,
        source_name: str,
        *,
        merged: bool = False,
        raw: str | None = None,
    ) -> Event | None:
        ts = parsed.ts
        if ts is None:
            if self._last_ts is None:
                self._fail(f"{path}:{lineno} 缺少时间戳且无上一条可继承")
                return None
            ts = self._last_ts
            self.stats.inherited_ts += 1
        else:
            self._last_ts = ts

        fields = dict(parsed.fields)
        if merged:
            # 合并后正文含完整堆栈，raw 仍只留起始行（证据链要能一眼看懂发生了什么）
            fields["message"] = text

        event = Event(
            ts=ts.astimezone(UTC),
            source=source_name,
            # 优先级：日志行内的 host（syslog/JSON 自带）> 配置里 log_sources[].host
            # （多主机归集用）> 默认 localhost。Web / auditd 日志行内没有 host，
            # 不配第二级就会全部落到 localhost，多机结果混在一起。
            host=parsed.host or self._source_host or self.host_default,
            fields=fields,
            raw=raw if raw is not None else text.splitlines()[0],
            locator=f"{path}:{lineno}",
        )
        self.stats.events += 1
        return event

    def _fail(self, reason: str) -> None:
        self.stats.parse_failures += 1
        if len(self.stats.failures) < 20:
            self.stats.failures.append(reason)


def collect_events(reader: FileReader, source: LogSource, **kwargs) -> tuple[list[Event], PreprocessStats]:
    """便捷封装：一次性拿全量事件与统计（测试与报告用；大文件请用 ``iter_events``）。"""
    pre = Preprocessor(**kwargs)
    events = list(pre.iter_events(reader, source))
    return events, pre.stats
