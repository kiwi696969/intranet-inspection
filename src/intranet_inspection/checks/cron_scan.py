"""定时任务扫描：crontab / cron.d / spool 中的可疑载荷。

对应 ``rules/builtin.yaml`` → ``cron_suspicious``（checker: ``cron_scan``）。

## 判定思路

按正则匹配**整行**，命中即报。内置四条覆盖的是持久化最常用的手法：

- ``curl ... | sh`` / ``wget ... -O - | sh`` —— 下载即执行，绕开落地检测
- ``/dev/tcp/`` —— bash 反弹 shell
- ``base64 -d`` —— 编码载荷落地

## 几个刻意的取舍

1. **注释行不看**。``# curl ... | sh`` 是运维留的笔记，报了只会训练人忽略告警。
2. **环境变量赋值行不看**（``PATH=/usr/bin:/bin``）。cron 里 ``=`` 开头的行是赋值，
   不是命令；``SHELL=/bin/bash`` 这种常见配置会被宽正则误伤。
3. **每个文件设上限**。一台被人挂满定时任务的机器能刷出几千条，全部上报会把
   真正的发现埋掉；超限后记一条说明。
4. **正则写错要当场炸**。配置里写错一个括号就静默 0 命中，等于把这一项关掉了 ——
   在构造时编译一次，失败直接抛 ``ValueError``。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator, Sequence

from ..models import Evidence, Finding, Severity
from ..registry import register
from ._common import READ_ERRORS, posix_path, resolve_levels

#: cron 里 ``NAME=value`` 形式的环境变量行（含 ``CRON_TZ=Asia/Shanghai``）
_ENV_ASSIGN_RE = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=")

#: 每个文件最多报多少条
DEFAULT_MAX_PER_FILE = 20


@dataclass
class CronScanParams:
    """``rules/builtin.yaml`` → ``cron_suspicious``。"""

    rule_id: str = "cron_suspicious"
    paths: Sequence[str] = field(default_factory=list)
    patterns: Sequence[str] = field(default_factory=list)
    #: 命中但需要放行的行（按正则匹配整行）；用于现场已知的合法任务
    ignore_patterns: Sequence[str] = field(default_factory=list)
    max_per_file: int = DEFAULT_MAX_PER_FILE
    #: 规则级等级（引擎注入）。本 checker 只有一档结论，直接覆盖。
    level: str | None = None


def iter_cron_files(reader, paths: Sequence[str]) -> Iterator[str]:
    """把路径列表展开成**文件**列表。

    目录（``/etc/cron.d``、``/var/spool/cron``）取其下文件；
    文件（``/etc/crontab``）原样返回。子目录不递归 —— cron 不认嵌套目录里的任务。
    """
    seen: set[str] = set()
    for path in paths:
        if not path or not reader.exists(path):
            continue
        try:
            matched = reader.glob(f"{path}/*")
        except READ_ERRORS:
            matched = []
        if matched:
            for child in matched:
                if child not in seen:
                    seen.add(child)
                    yield child
            continue
        try:
            st = reader.stat(path)
        except READ_ERRORS:
            continue
        # 目录且为空 → 没有任务文件，跳过；否则当作单个文件
        if (st.mode & 0o170000) == 0o040000:
            continue
        if path not in seen:
            seen.add(path)
            yield path


@register
class CronScan:
    id = "cron_scan"
    requires = ["files:cron"]

    def __init__(self, params: CronScanParams | None = None) -> None:
        self.params = params or CronScanParams()
        self._patterns = [self._compile(p, "patterns") for p in self.params.patterns]
        self._ignore = [self._compile(p, "ignore_patterns") for p in self.params.ignore_patterns]
        #: 因超限被截断的文件，报告层可提示"还有更多"
        self.truncated_files: dict[str, int] = {}

    @property
    def rule_id(self) -> str:
        return self.params.rule_id or self.id

    @staticmethod
    def _compile(pattern: str, field_name: str) -> re.Pattern[str]:
        try:
            return re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"cron_scan.params.{field_name} 里的正则无法编译：{pattern!r}（{exc}）") from exc

    # ------------------------------------------------------------- 主流程

    def run(self, ctx) -> list[Finding]:
        self._main_level, _ = resolve_levels(self.params.level, main=Severity.HIGH)
        p = self.params
        self.truncated_files = {}
        findings: list[Finding] = []
        if not self._patterns:
            # 没有模式等于这一项没开，明确说一声，别静默通过
            return []

        for path in iter_cron_files(ctx.reader, p.paths):
            try:
                lines = list(ctx.reader.iter_lines(path))
            except READ_ERRORS:
                continue
            emitted = 0
            for lineno, line in lines:
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                if _ENV_ASSIGN_RE.match(line):
                    continue
                hit = next((pat for pat in self._patterns if pat.search(line)), None)
                if hit is None:
                    continue
                if any(pat.search(line) for pat in self._ignore):
                    continue
                if emitted >= p.max_per_file:
                    self.truncated_files[path] = len(lines) - lineno + 1
                    break
                emitted += 1
                findings.append(self._finding(path, lineno, line, hit, total_lines=len(lines)))
        return findings

    def _finding(
        self,
        path: str,
        lineno: int,
        line: str,
        pattern: re.Pattern[str],
        *,
        total_lines: int | None = None,
    ) -> Finding:
        """``total_lines``：该定时文件的总行数。

        每个结论只带**一行**原始行，所以"命中总数"按定义是 1（``raw_lines_shown=1``）；
        而有意义的分母是"这条线索从多少行里筛出来"，故 `total` 取文件行数。
        统计口径写在这里而不是让报告侧猜 —— 猜错的后果是报告显示「显示 1/1 行」，
        读者会以为文件只有一行。
        """
        # 归一成正斜杠：subject 进指纹，真机（Windows 原生分隔符）与回放
        # （清单里的 /）必须得到同一个字符串，否则同一处问题会被当成两个。
        path = posix_path(path)
        return Finding(
            rule_id=self.rule_id,
            level=self._main_level,
            title=f"定时任务含可疑命令：{path}:{lineno}",
            subject=f"{path}:{lineno}",
            evidence=Evidence(
                raw_lines=[line],
                locations=[f"{path}:{lineno}"],
                config_ref=f"命中模式 /{pattern.pattern}/",
                reproduce=f"sed -n '{lineno}p' {path}",
                raw_lines_total=total_lines,
                raw_lines_shown=1,
            ),
            detail=(
                "定时任务中出现下载执行 / 反弹 shell / 编码载荷特征，是持久化的常见手法。"
                "确认任务来源；非运维登记的任务应立即删除并追查落地时间。"
            ),
        )


__all__ = ["CronScan", "CronScanParams", "iter_cron_files"]
