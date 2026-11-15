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
from ._common import posix_path, resolve_levels
from .baseline import Baseline, DiffResult, build_baseline, diff_baseline


@dataclass
class FileIntegrityParams:
    """对应 ``rules[].params``。字段名与 YAML 保持一致，便于 A 的配置层直接注入。"""

    #: 规则身份。``rules/builtin.yaml`` 里这条规则的 ``params.rule_id`` 是 ``file_integrity``，
    #: 而 ``rules[].checker`` 写的是 ``hash_check``（见类上的 aliases）。
    #: Finding 对外只认规则 id，所以这里默认就填规则名，不回落 checker 名。
    rule_id: str = "file_integrity"
    roots: Sequence[str] = field(default_factory=list)
    whitelist: Sequence[str] = field(default_factory=list)
    report_added: bool = True
    report_deleted: bool = True
    report_modified: bool = True
    algorithm: str = "sha256"
    #: ``False`` = 也看 mtime（内容未变但被动过）。命中的记为 **INFO**，不是告警：
    #: mtime 变化可能只是 touch / 包管理器重装 / 备份还原，按篡改报会淹没真问题。
    ignore_mtime: bool = False
    #: 规则级等级（引擎注入）。只覆盖主等级（被修改 / 被删除），
    #: 「基线外新增」由主等级降一档推导 —— 新增常常是正常升级，不该和被篡改同级。
    level: str | None = None


@register
class FileIntegrity:
    id = "file_integrity"
    #: ``rules/builtin.yaml`` 的 ``file_integrity`` 规则写的是 ``checker: hash_check``。
    #: 别名让引擎按规则取类能取到，而 Finding 里的 rule_id 仍是 ``file_integrity``。
    aliases = ("hash_check",)
    requires = ["files:baseline"]

    def __init__(self, params: FileIntegrityParams | None = None) -> None:
        self.params = params or FileIntegrityParams()
        self._sync_levels()

    @property
    def rule_id(self) -> str:
        return self.params.rule_id or self.id

    def _sync_levels(self) -> None:
        """把规则级 ``level`` 解析成主 / 次两档。

        构造和 ``run()`` 都调一次：``findings_for()`` 是公开方法（报告层、自检工具会直接喂
        一个 ``DiffResult`` 进来），它不该依赖"必须先跑过 run()"这种隐含前置条件 ——
        否则漏掉一步就是 ``AttributeError``，而不是一条能读懂的结论。
        """
        self._main_level, self._secondary_level = resolve_levels(
            self.params.level, main=Severity.HIGH, secondary=Severity.MEDIUM
        )

    # ------------------------------------------------------------------ 入口

    def run(self, ctx) -> list[Finding]:
        self._sync_levels()
        # 断点续检（FR-9.3）：引擎把 HashCheckpoint 放进 extras，没有就按原样全量算
        progress = (getattr(ctx, "extras", {}) or {}).get("hash_progress")
        progress = self._trusted_progress(ctx.reader, progress)
        baseline = self._baseline_from_context(ctx, progress)
        if baseline is None:
            return []
        diff = diff_baseline(
            baseline,
            ctx.reader,
            self._roots(ctx) or None,
            whitelist=self._whitelist(ctx),
            progress=progress,
            ignore_mtime=self.params.ignore_mtime,
        )
        return self.findings_for(diff)

    def _trusted_progress(self, reader: Any, progress: Any) -> Any:
        """回放态**不复用**断点进度，返回 ``None`` 让调用方实算。

        断点的复用条件是"``(路径)`` 的 ``size`` 与 ``mtime`` 与上次一致 → digest 仍然有效"。
        这个推断在活文件上成立，在回放上不成立：

        - 断点按 ``(roots, algorithm, host)`` 存，同机回放与真机那轮**共用一个会话**，
          于是断点里躺着的是真机文件的 digest，而不是快照里的字节；
        - 清单里的 ``size`` / ``mtime`` 不在 sha256 覆盖范围内（``verify()`` 只校验字节），
          归档还原、``cp -p``、手工改清单，都能让"没变"这个前提成立而内容已经不同。

        代价只是回放慢一点（每个文件重算一次哈希），换来的是"回放算出来的哈希一定来自快照"。
        证据链工具在这件事上没有省时间的余地。

        用 ``getattr`` 而不是直接读属性：``is_replay`` 是 2026-11-14 才加的标记，
        外部实现的 Reader（含测试替身）没有它，缺省按"活文件"处理，行为与加标记之前一致。
        """
        if getattr(reader, "is_replay", False):
            return None
        return progress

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
                path = posix_path(path)  # subject 进指纹，真机与回放必须同形
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        level=self._main_level,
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
                path = posix_path(path)  # subject 进指纹，真机与回放必须同形
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        level=self._main_level,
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
                path = posix_path(path)  # subject 进指纹，真机与回放必须同形
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        level=self._secondary_level,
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

        # 内容未变、mtime 变了。只做提示不做告警 —— 见 FileIntegrityParams.ignore_mtime
        for path, old_mtime, new_mtime in diff.touched:
            path = posix_path(path)  # subject 进指纹，真机与回放必须同形
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    level=Severity.INFO,
                    title=f"文件内容未变但 mtime 变化：{path}",
                    subject=path,
                    evidence=Evidence(
                        locations=[path],
                        reproduce=f"stat -c '%y %n' {path}",
                        config_ref=f"mtime {old_mtime:.0f} -> {new_mtime:.0f}",
                    ),
                    detail=(
                        "哈希与基线一致，仅修改时间不同。常见于 touch、包管理器重装、"
                        "备份还原；若时间对不上任何变更记录，值得看一眼。"
                    ),
                )
            )

        return self._dedupe(findings)

    def _dedupe(self, findings: list[Finding]) -> list[Finding]:
        """同一 (规则, 主体, 等级) 只留一条。

        为什么要在产出侧再兜一次：``fingerprint`` 是 ``rule_id + host + subject + 证据摘要``，
        指纹相同意味着 **C 的去重会当成同一条**。一旦产出侧出现重复，第一轮报告会重复计数
        （"13 个问题"变成"26 个"），而第二轮又因为冷场被一起抑制 —— 数字对不上但没人看得出来。
        这里保留首次出现的顺序，不排序：报告按发现顺序读起来更接近排查过程。

        键里带 ``title`` 是故意的：只按 (规则, 主体, 等级) 去重会把"同一文件、同一等级、
        但确实是两件事"的结论悄悄吞掉；带上标题后，只有内容完全一样的重复产出会被折叠。
        """
        seen: set[tuple[str, str, str, Severity]] = set()
        unique: list[Finding] = []
        for item in findings:
            key = (item.rule_id, item.subject, item.title, item.level)
            if key in seen:
                continue
            seen.add(key)
            unique.append(item)
        return unique
