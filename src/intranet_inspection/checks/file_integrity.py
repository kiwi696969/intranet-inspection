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
        # 断点续检（FR-9.3）：引擎把 HashCheckpoint 放进 extras，没有就按原样全量算
        progress = (getattr(ctx, "extras", {}) or {}).get("hash_progress")
        baseline = self._baseline_from_context(ctx, progress)
        if baseline is None:
            return []
        diff = diff_baseline(
            baseline,
            ctx.reader,
            self._roots(ctx) or None,
            whitelist=self._whitelist(ctx),
            progress=progress,
        )
        return self.findings_for(diff)

    def _roots(self, ctx) -> list[str]:
        """巡检目标清单。``params.roots`` 优先，否则取 ``targets.baseline_paths``。

        这个兜底是必须的：``rules/builtin.yaml`` 里刻意没写 ``params.roots``
        （"清单属于站点配置，不属于检测逻辑"），目标统一放在 ``targets.baseline_paths``。
        早前引擎没把它注入 extras，结果是**内置完整性规则永远 0 条结论**，
        报告上却和"文件都没变"长得一样 —— 属于最危险的那类沉默。
        """
        if self.params.roots:
            return [str(item) for item in self.params.roots]
        extras: dict[str, Any] = getattr(ctx, "extras", {}) or {}
        return [str(item) for item in (extras.get("baseline_paths") or [])]

    def _whitelist(self, ctx) -> list[str]:
        """白名单合并：站点级（targets.whitelist）+ 规则级（params.whitelist）。

        取并集而不是覆盖：站点白名单是"这台机器上不关心的路径"，
        规则白名单是"这条规则额外豁免的"，两者都要生效；覆盖会让站点配置
        在某条规则上被悄悄失效。
        """
        merged = [str(item) for item in self.params.whitelist]
        extras: dict[str, Any] = getattr(ctx, "extras", {}) or {}
        for item in extras.get("whitelist") or []:
            if str(item) not in merged:
                merged.append(str(item))
        return merged

    def _baseline_from_context(self, ctx, progress: Any = None) -> Baseline | None:
        """基线来源优先级：``extras["baseline"]`` → ``extras["baseline_path"]`` → 现场采集（仅当允许）。"""
        extras: dict[str, Any] = getattr(ctx, "extras", {}) or {}
        baseline = extras.get("baseline")
        if isinstance(baseline, Baseline):
            return baseline
        path = extras.get("baseline_path")
        if path:
            return Baseline.load(path)
        roots = self._roots(ctx)
        if not roots:
            return None
        return build_baseline(
            ctx.reader,
            roots,
            algorithm=self.params.algorithm,
            progress=progress,
        )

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
