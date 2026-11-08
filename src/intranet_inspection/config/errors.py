"""配置层错误 —— 每一条报错都必须能让人当场改对。

FR-4.2 的原文是「配置加载时做 schema 校验，错误提示需含文件名、行号、期望类型」。
这条要求的重点不是"能报错"，而是"报错能定位"：现场排障时使用者手里只有一份
YAML，如果只告诉他 "format 值非法"，他要在一百多行里自己找是哪一个
``log_sources`` 写错了。

所以本模块的 :class:`ConfigIssue` 强制携带四要素：

- ``file`` + ``line`` —— 打开编辑器就能跳过去
- ``field_path`` —— 哪一项（``targets.log_sources[0].format``）
- ``expected`` —— 期望什么（类型 / 取值集合 / 范围）
- ``hint`` —— 为什么这条规则存在，改错了会怎样

``hint`` 不是装饰。配置错误里最贵的一类不是"报错"，而是"没报错但静默失效"，
例如 ``format`` 写成 ``syslog2`` 后解析出 0 条事件，报告显示"本次 0 条高危"，
被读成"系统很安全"。碰到这类问题，提示里必须写清后果。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

ORIGIN_FILE = "配置文件"
ORIGIN_ENV = "环境变量"
ORIGIN_CLI = "命令行"
ORIGIN_RULE = "规则文件"


@dataclass(frozen=True)
class ConfigIssue:
    """一条可定位的配置问题。整个配置层只产出这一种错误形态。"""

    message: str
    file: str | None = None
    line: int | None = None
    field_path: str | None = None
    expected: str | None = None
    hint: str | None = None
    origin: str = ORIGIN_FILE

    # ---------------------------------------------------------------- 渲染
    def location(self) -> str:
        """``config/example.yaml:26  targets.log_sources[0].format``"""
        head = ""
        if self.file:
            head = f"{self.file}:{self.line}" if self.line else self.file
        tail = self.field_path or ""
        if head and tail:
            return f"{head}  {tail}"
        if head or tail:
            return head or tail
        return self.origin

    def render(self, index: int | None = None) -> str:
        prefix = f"  {index}) " if index is not None else "  "
        lines = [f"{prefix}{self.location()}"]
        pad = " " * len(prefix)
        lines.append(f"{pad}  {self.message}")
        if self.expected:
            lines.append(f"{pad}  期望：{self.expected}")
        if self.hint:
            lines.append(f"{pad}  提示：{self.hint}")
        return "\n".join(lines)


class ConfigError(Exception):
    """配置错误集合。一次把同类问题全报出来，别让人改一轮跑一轮。"""

    def __init__(
        self,
        issues: Iterable[ConfigIssue] | ConfigIssue,
        *,
        title: str = "配置校验失败",
    ) -> None:
        if isinstance(issues, ConfigIssue):
            issues = [issues]
        self.issues: list[ConfigIssue] = list(issues)
        self.title = title
        super().__init__(self.to_text())

    # ---------------------------------------------------------------- 便捷构造
    @classmethod
    def single(cls, message: str, *, title: str | None = None, **kwargs: Any) -> "ConfigError":
        return cls(ConfigIssue(message, **kwargs), title=title or "配置校验失败")

    @property
    def first(self) -> ConfigIssue:
        return self.issues[0]

    def to_text(self) -> str:
        count = len(self.issues)
        if count == 0:
            return self.title
        head = self.title if count == 1 else f"{self.title}（{count} 处）"
        body = "\n".join(
            issue.render(None if count == 1 else index)
            for index, issue in enumerate(self.issues, start=1)
        )
        return f"{head}\n{body}"

    def __str__(self) -> str:  # pragma: no cover - 直接复用 to_text
        return self.to_text()


def warning_text(message: str, *, file: str | None = None, line: int | None = None) -> str:
    """拼一条带位置的告警文本。

    这类问题不阻断启动（规则被覆盖、override 键写错都还能跑），
    但必须出现在输出里 —— 静默失效比报错更难查。
    """
    if not file:
        return message
    where = f"{file}:{line}" if line else file
    return f"{message}（{where}）"
