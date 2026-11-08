"""文件完整性检查项（FR-3.2 / FR-6.4）。

对应 `rules/builtin.yaml` 里的 ``file_integrity``：把当前状态与基线比对，
每处差异产出一条带 ``hash_diff`` 证据的 Finding。

为什么每条差异单独一条 Finding 而不是汇总成一条：``fingerprint`` 的规则是
``sha256(rule_id + subject + 证据摘要)``，subject 是文件路径 —— 汇总成一条的话，
一个文件修好了、另一个又坏了，指纹不变，C 的去重会把新问题吞掉。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from ..models import Evidence, Finding, Severity
from ..registry import register
from .baseline import Baseline, DiffResult, build_baseline, diff_baseline


@dataclass
class FileIntegrityParams:
    """对应 ``rules[].params``。字段名与 YAML 保持一致，便于 A 的配置层直接注入。"""

    roots: Sequence[str] = field(default_factory=list)
    whitelist: Sequence[str] = field(default_factory=list)
    report_added: bool = True
    report_deleted: bool = True
    report_modified: bool = True
    algorithm: str = "sha256"


@register
class FileIntegrity:
    id = "file_integrity"
    requires = ["files:baseline"]

    def __init__(self, params: FileIntegrityParams | None = None) -> None:
        self.params = params or FileIntegrityParams()

    # ------------------------------------------------------------------ 入口

    def run(self, ctx) -> list[Finding]:
        baseline = self._baseline_from_context(ctx)
        if baseline is None:
            return []
        diff = diff_baseline(baseline, ctx.reader, self.params.roots or None, whitelist=self.params.whitelist)
        return self.findings_for(diff)

    def _baseline_from_context(self, ctx) -> Baseline | None:
        """基线来源优先级：``extras["baseline"]`` → ``extras["baseline_path"]`` → 现场采集（仅当允许）。"""
        extras: dict[str, Any] = getattr(ctx, "extras", {}) or {}
        baseline = extras.get("baseline")
        if isinstance(baseline, Baseline):
            return baseline
        path = extras.get("baseline_path")
        if path:
            return Baseline.load(path)
        if not self.params.roots:
            return None
        return build_baseline(ctx.reader, self.params.roots, algorithm=self.params.algorithm)

    # -------------------------------------------------------------- 差异转告警

    def findings_for(self, diff: DiffResult) -> list[Finding]:
        findings: list[Finding] = []

        if self.params.report_modified:
            for path, old, new in diff.modified:
                findings.append(
                    Finding(
                        rule_id=self.id,
                        level=Severity.HIGH,
                        title=f"关键文件内容被修改：{path}",
                        subject=path,
                        evidence=Evidence(
                            locations=[path],
                            hash_diff=f"{old} -> {new}",
                            reproduce=f"sha256sum {path}",
                        ),
                        detail="文件内容与基线哈希不一致，需确认是否为合法变更",
                    )
                )

        if self.params.report_deleted:
            for path, old in diff.deleted:
                findings.append(
                    Finding(
                        rule_id=self.id,
                        level=Severity.HIGH,
                        title=f"基线中的文件已消失：{path}",
                        subject=path,
                        evidence=Evidence(
                            locations=[path],
                            hash_diff=f"{old} -> <missing>",
                            reproduce=f"ls -l {path}",
                        ),
                        detail="文件被删除或不可读；权限不足也会表现为这一条，需人工确认",
                    )
                )

        if self.params.report_added:
            for path, digest in diff.added:
                findings.append(
                    Finding(
                        rule_id=self.id,
                        level=Severity.MEDIUM,
                        title=f"基线外新增文件：{path}",
                        subject=path,
                        evidence=Evidence(
                            locations=[path],
                            hash_diff=f"<absent> -> {digest}",
                            reproduce=f"stat {path} && sha256sum {path}",
                        ),
                        detail="新增文件不在既有基线中；若为业务变更应加入白名单",
                    )
                )

        return findings
