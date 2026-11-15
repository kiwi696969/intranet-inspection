"""配置审计：sshd 危险配置项。

对应 ``rules/builtin.yaml`` → ``sshd_weak_config``（checker: ``config_audit``）。

## 按 OpenSSH 的真实语义解析

``sshd_config`` 不是"后写的覆盖先写的"，而是 **first obtained value wins**
（第一次取到的值生效，后续同名行被忽略）。这条搞反的话会出现经典误判：

```
PasswordAuthentication no      # 第 10 行，实际生效
PasswordAuthentication yes     # 第 90 行，被忽略
```

按"后者覆盖"的直觉去解析，会把这个安全配置报成危险配置 —— 属于方向性错误，
而且现场几乎必然遇到（发行版默认配置 + 运维追加行就是这种形态）。

## ``Match`` 块

``Match`` 之后的指令只在满足条件时生效，不能按全局配置判。这里**跳过 Match 块内的行**
并计数，由 ``detail`` 说明"未评估 Match 块"，避免拿条件配置当全局结论。

## deny 的两种写法

- ``PermitRootLogin: ["yes"]`` —— 值命中列表即告警
- ``PasswordAuthentication: []`` —— 空列表表示"该键必须存在且为 no"；
  键**不存在**时也告警（OpenSSH 的默认值是 yes，不写等于开着）
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Mapping, Sequence

from ..models import Evidence, Finding, Severity
from ..registry import register
from ._common import READ_ERRORS, resolve_levels

def _fwd(path: str) -> str:
    """证据链里的路径统一正斜杠（配置可能是 Windows 写法）。"""
    return path.replace("\\", "/")


#: `Key value` / `Key=value` / `Key = value` 三种写法都见过
_DIRECTIVE_RE = re.compile(r"^\s*(?P<key>[A-Za-z][A-Za-z0-9]*)\s*(?:=\s*|\s+)(?P<value>.*?)\s*$")


@dataclass(frozen=True)
class Directive:
    key: str
    value: str
    lineno: int
    raw: str
    in_match: bool


@dataclass
class ConfigAuditParams:
    """``rules/builtin.yaml`` → ``sshd_weak_config``。"""

    rule_id: str = "sshd_weak_config"
    #: 规则级等级（引擎注入）。只覆盖主等级（命中禁止值），
    #: 「不够严格 / 未显式配置」这两类由主等级降一档推导。
    level: str | None = None
    file: str = "/etc/ssh/sshd_config"
    deny: Mapping[str, Sequence[str]] = field(
        default_factory=lambda: {
            "PermitRootLogin": ["yes"],
            "PermitEmptyPasswords": ["yes"],
            "PasswordAuthentication": [],
        }
    )


def parse_sshd_config(text: str) -> list[Directive]:
    """按 OpenSSH 语义解析，返回**全部**指令（含 Match 块内的，用 ``in_match`` 标记）。"""
    out: list[Directive] = []
    in_match = False
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _DIRECTIVE_RE.match(line)
        if not match:
            continue
        key = match.group("key")
        value = match.group("value")
        # 去掉行尾注释（`yes # 注释`）；值里可能含 # 的极少数场景不处理，按原样保留
        if "#" in value:
            value = value.split("#", 1)[0].strip()
        if key.lower() == "match":
            in_match = True
            out.append(Directive(key=key, value=value, lineno=lineno, raw=raw, in_match=True))
            continue
        out.append(Directive(key=key, value=value, lineno=lineno, raw=raw, in_match=in_match))
    return out


def effective_values(directives: Sequence[Directive]) -> dict[str, Directive]:
    """取**生效值**：只统计 Match 块之外，且同一个键**第一次**出现的那个。"""
    effective: dict[str, Directive] = {}
    for d in directives:
        if d.in_match:
            continue
        effective.setdefault(d.key.lower(), d)
    return effective


@register
class ConfigAudit:
    id = "config_audit"
    requires = ["files:config"]

    def __init__(self, params: ConfigAuditParams | None = None) -> None:
        self.params = params or ConfigAuditParams()
        self.match_blocks_skipped = 0
        self.include_directives = 0
        self.total_lines: int | None = None
        #: 展示用路径（正斜杠）；读取仍用 params.file 原值
        self.file = _fwd(self.params.file)

    @property
    def rule_id(self) -> str:
        return self.params.rule_id or self.id

    def run(self, ctx) -> list[Finding]:
        p = self.params
        self._main_level, self._secondary_level = resolve_levels(
            p.level, main=Severity.HIGH, secondary=Severity.MEDIUM
        )
        self.match_blocks_skipped = 0
        self.include_directives = 0
        self.total_lines = None

        if not ctx.reader.exists(p.file):
            return [self._note(f"{p.file} 不存在，配置审计未执行（未安装 sshd？）", subject=p.file)]
        try:
            text = ctx.reader.read_text(p.file)
        except READ_ERRORS:
            return [self._note(f"{p.file} 不可读，配置审计未执行", subject=p.file)]

        # 非指令行（空行、纯注释）没有信息量：把它们算进分母，分母会随注释增删而变，
        # 「显示 1/5 行」和「显示 1/212 行」在读者眼里都只是"数字很大"，反而干扰判断。
        self.total_lines = sum(
            1
            for line in text.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
        directives = parse_sshd_config(text)
        self.match_blocks_skipped = sum(1 for d in directives if d.in_match and d.key.lower() != "match")
        self.include_directives = sum(1 for d in directives if d.key.lower() == "include")
        effective = effective_values(directives)

        findings: list[Finding] = []
        for key, forbidden in p.deny.items():
            current = effective.get(key.lower())
            if forbidden:
                if current is not None and current.value.lower() in {v.lower() for v in forbidden}:
                    findings.append(self._forbidden(current, forbidden))
            else:
                if current is None:
                    findings.append(self._missing_key(key))
                elif current.value.lower() != "no":
                    findings.append(self._should_be_no(current))

        return findings

    # -------------------------------------------------------------- 告警构造
    #
    # `raw_lines_total` 口径：**该配置文件的指令行数**（空行与纯注释行不计；
    # `raw_lines_shown` 恒为 1 —— 每条结论只带命中它的那一行）。分母取"从多少条指令里
    # 筛出来"而不是"命中条数"：命中条数恒等于 1，写出来是「显示 1/1 行」，
    # 读者会以为这个文件只有一行。与日志类的「命中 37 / 保留 5」同构。

    def _forbidden(self, d: Directive, forbidden: Sequence[str]) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            level=self._main_level,
            title=f"sshd 危险配置：{d.key} {d.value}",
            subject=d.key,
            evidence=Evidence(
                raw_lines=[d.raw],
                locations=[f"{self.file}:{d.lineno}"],
                config_ref=f"{d.key}={d.value}（禁止值：{', '.join(forbidden)}）",
                reproduce=f"grep -n -i '^{d.key}' {self.file}",
                raw_lines_total=self.total_lines,
                raw_lines_shown=1,
            ),
            detail=(
                f"{d.key} 取值为 {d.value}，命中禁止清单。"
                + self._scope_note()
            ),
        )

    def _should_be_no(self, d: Directive) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            level=self._secondary_level,
            title=f"sshd 配置不够严格：{d.key} {d.value}",
            subject=d.key,
            evidence=Evidence(
                raw_lines=[d.raw],
                locations=[f"{self.file}:{d.lineno}"],
                config_ref=f"{d.key}={d.value}，要求为 no",
                reproduce=f"grep -n -i '^{d.key}' {self.file}",
                raw_lines_total=self.total_lines,
                raw_lines_shown=1,
            ),
            detail=f"{d.key} 未关闭（当前 {d.value}），策略要求该项为 no。" + self._scope_note(),
        )

    def _missing_key(self, key: str) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            level=self._secondary_level,
            title=f"sshd 未显式配置：{key}",
            subject=key,
            evidence=Evidence(
                locations=[self.file],
                config_ref=f"{key} 未出现在配置中（OpenSSH 默认值不等于关闭）",
                reproduce=f"grep -n -i '^{key}' {self.file} || echo '未配置'",
            ),
            detail=(
                f"{key} 在配置中完全没有出现。OpenSSH 的默认值不等于安全值，"
                "依赖默认等于把结论交给发行版打包策略。请显式写 no。"
                + self._scope_note()
            ),
        )

    def _scope_note(self) -> str:
        notes: list[str] = []
        if self.match_blocks_skipped:
            notes.append(f"另有 {self.match_blocks_skipped} 行位于 Match 块内，属条件生效，未纳入判定")
        if self.include_directives:
            notes.append(f"存在 {self.include_directives} 条 Include，被引用的文件未展开")
        return ("（" + "；".join(notes) + "）") if notes else ""

    def _note(self, message: str, *, subject: str) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            level=Severity.INFO,
            title="配置审计未执行",
            subject=subject,
            evidence=Evidence(
                locations=[subject],
                config_ref="config_audit",
                reproduce=f"ls -l {subject}",
            ),
            detail=message + "；本项结论不完整，报告口径需注明。",
        )


__all__ = ["ConfigAudit", "ConfigAuditParams", "parse_sshd_config", "effective_values", "Directive"]
