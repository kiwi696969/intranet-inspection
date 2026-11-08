"""多行事件合并（FR-2.3）。

Java 堆栈、Python traceback 如果把每一行都当成独立事件，"认证失败"这一条会被
拆成 8 条噪声，而且**证据链只能指向堆栈中间某一行**，人拿着 locator 去复现时看到的是
`at com.example...`，根本不知道发生了什么。

合并规则按 `tests/fixtures/README.md` 的约定：

- **以时间戳开头的行** = 新事件起点
- **不以时间戳开头的行** = 上一条的续行（`\tat …`、`Caused by:`、`... 27 more`、
  甚至不缩进的 `java.lang.RuntimeException: …` 都是续行）

另外提供一个**可选**的窗口合并（默认关闭）：同一线程 + 时间间隔 ≤ N 秒的两条带时间戳的行，
视为同一次请求的两段日志（样本第 10–11 行就是这种：先 WARN 上传、再 ERROR 拦截）。
默认关闭的原因：合并会改变事件条数，直接影响计数类规则（如"5 分钟内失败 10 次"），
必须由调用方显式开启，不能悄悄替它决定。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

#: 行首时间戳：ISO8601（`2026-11-08T…`）或 RFC3164（`Nov  8 13:21:02`）。
_START_RE = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)

#: 线程名：`[http-nio-8080-exec-5]`。窗口合并靠它判断"是不是同一次请求"。
_IDENTITY_RE = re.compile(r"\[(?P<ident>[^\]]+)\]")


@dataclass
class Record:
    """一条（可能由多行拼成的）逻辑记录。"""

    start_lineno: int
    end_lineno: int
    text: str
    first_line: str
    ts: datetime | None = None
    identity: str = ""

    @property
    def line_count(self) -> int:
        return self.end_lineno - self.start_lineno + 1

    @property
    def merged(self) -> bool:
        return self.line_count > 1


@dataclass
class MultiLineMerger:
    """流式合并器：``feed()`` 吐已完成的记录，``flush()`` 吐最后一条。"""

    max_lines: int = 200
    window_seconds: float | None = None
    start_re: re.Pattern[str] = field(default=_START_RE, repr=False)
    identity_re: re.Pattern[str] = field(default=_IDENTITY_RE, repr=False)

    _current: Record | None = field(default=None, init=False, repr=False)
    _lines: list[str] = field(default_factory=list, init=False, repr=False)

    # ------------------------------------------------------------------ 输入

    def feed(self, lineno: int, text: str, ts: datetime | None = None) -> list[Record]:
        """喂一行，返回因此"凑齐"的记录（0 或 1 条）。"""
        is_start = bool(self.start_re.match(text))
        if is_start and self._current is not None and self._should_merge(ts, text):
            self._append(lineno, text)
            return []
        if is_start:
            done = self._close()
            self._begin(lineno, text, ts)
            return [done] if done else []

        if self._current is None:
            # 文件从堆栈中间开始（日志被截断/轮转）—— 当成一条独立记录，不丢
            self._begin(lineno, text, ts)
            return []
        self._append(lineno, text)
        return []

    def flush(self) -> list[Record]:
        done = self._close()
        return [done] if done else []

    # ---------------------------------------------------------------- 内部

    def _should_merge(self, ts: datetime | None, text: str) -> bool:
        if self.window_seconds is None or self._current is None:
            return False
        if ts is None or self._current.ts is None:
            return False
        gap = abs((ts - self._current.ts).total_seconds())
        if gap > self.window_seconds:
            return False
        new_ident = self._identity(text)
        # 只有能确认"同一次请求"时才合并：线程名相同且非空
        return bool(new_ident) and new_ident == self._current.identity

    def _identity(self, text: str) -> str:
        match = self.identity_re.search(text)
        return match.group("ident") if match else ""

    def _begin(self, lineno: int, text: str, ts: datetime | None) -> None:
        self._current = Record(
            start_lineno=lineno,
            end_lineno=lineno,
            text=text,
            first_line=text,
            ts=ts,
            identity=self._identity(text),
        )
        self._lines = [text]

    def _append(self, lineno: int, text: str) -> None:
        assert self._current is not None
        if self._current.line_count >= self.max_lines:
            # 防线：某条"日志"疯狂续行时不要把内存吃光
            if not self._lines or "超出 max_lines" not in self._lines[-1]:
                self._lines.append("…（超出 max_lines，后续行已丢弃）")
                self._current.text = "\n".join(self._lines)
            self._current.end_lineno = lineno
            return
        self._lines.append(text)
        self._current.end_lineno = lineno
        self._current.text = "\n".join(self._lines)

    def _close(self) -> Record | None:
        record = self._current
        self._current = None
        self._lines = []
        return record


def merge_lines(lines, *, window_seconds: float | None = None, max_lines: int = 200) -> list[Record]:
    """一次性合并（测试与小文件用）。``lines`` 为 ``(行号, 文本)`` 序列。

    开启 ``window_seconds`` 时必须解析时间戳，否则窗口合并无从判断 ——
    这里顺手把行首时间戳解出来传给合并器。
    """
    from .timestamps import parse_timestamp

    merger = MultiLineMerger(window_seconds=window_seconds, max_lines=max_lines)
    records: list[Record] = []
    for lineno, text in lines:
        ts = None
        if window_seconds is not None:
            # 只把行首那段"时间戳"交给解析器：整行交给它必然匹配失败（锚定了行尾）
            prefix = merger.start_re.match(text)
            if prefix:
                ts = parse_timestamp(prefix.group(0))
        records.extend(merger.feed(lineno, text, ts))
    records.extend(merger.flush())
    return records
