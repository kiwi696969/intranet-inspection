"""合规矩阵：11 个控制点 × 覆盖规则 × 本次命中。

**这张表不是"打分"，是"范围声明"。** 覆盖 5/11 不等于系统只满足 5 条，
也不等于另外 6 条不合格 —— 它说明的是：本工具这一期只对 5 个控制点产出**可取证**的结论，
其余 6 条要么需要防病毒软件状态、要么需要 TPM 可信根、要么属于运维流程，
只读的单机巡检工具拿不到证据。所以矩阵里那 6 行写「本期未覆盖」，不写「不符合」。

分母是 **11**：GB/T 22239-2019 第三级 8.1.4（安全计算环境）共 11 个控制点，其中 8.1.4.8 是
**数据保密性**、8.1.4.11 是个人信息保护。本项目 11-08 那版漏了数据保密性，并把后三条各错位一格
（写成 .8=备份恢复 / .9=剩余信息 / .10=个人信息），2026-11-21 已按标准原文更正。
当时的「覆盖 4/10」因此变成「覆盖 5/11」—— 不是覆盖变多，是分母修对了。

判定口径（与 ``docs/告警分级标准`` §6 一致，本模块只做计数，不做裁决）：

================  ====================================================
最终级别           合规矩阵里的含义
================  ====================================================
high              该控制点"不符合"（有客观证据表明控制措施失效）
medium            该控制点"部分符合"（偏离最佳实践，需人工确认）
low / info        不计入合规判定，只在明细里留痕
================  ====================================================
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Sequence

from ..models import Finding, Severity
from .loader import Clause, ComplianceMap, clause_sort_key

#: 本期未覆盖的 6 个控制点，原因写在代码里而不是 YAML 里。
#:
#: 为什么不放进 ``rules/compliance.yaml``：那份文件归"C 独占"，但 schema（``compliance.v1``）
#: 只定义了 ``clauses`` / ``mapping`` 两个键。多写一个顶层键，A 的配置校验一旦严格起来
#: 就会报"未知字段"，为了 6 行说明去改 schema 不值当。YAML 文末的注释与本表逐条对应，
#: ``tests/test_compliance_matrix.py`` 有一条用例钉住两者不许走散。
UNCOVERED_REASONS: dict[str, str] = {
    "8.1.4.5": "需接入防病毒软件状态查询（靶场无此组件），只读巡检拿不到证据",
    "8.1.4.6": "依赖 TPM / 可信根度量，单机工具无法取证",
    # 8.1.4.7 数据完整性已不在本表：2026-11-21 起由 `file_integrity` 的基线哈希比对覆盖。
    # 它曾在这里待了 13 天，起因是 11-08 把标准里的「重要数据」窄化成了「业务数据」。
    "8.1.4.8": "需判断重要数据是否以密码技术加密存储/传输，只读巡检看不到磁盘卷与链路的加密状态",
    "8.1.4.9": "属部署与运维流程（本地/异地备份、热冗余），非巡检工具可判",
    "8.1.4.10": "需内存与磁盘残留取证，超出只读巡检范围",
    "8.1.4.11": "需业务数据分类分级信息，本工具不接触业务库",
}

#: 每个未覆盖控制点"要覆盖它还需要什么"。
#:
#: 只写原因不够用：答辩和验收时唯一会被追问的就是"那怎么才能覆盖"。
#: 原因回答"为什么现在做不到"，这一列回答"下一步要做什么" —— 两者都在报告里，
#: 覆盖范围就从"没做"变成"有计划地没做"。
UNCOVERED_NEEDS: dict[str, str] = {
    "8.1.4.5": "读取 `systemctl status clamav` / `freshclam --version` 或杀软 API；或改为人工核查表签字",
    "8.1.4.6": "接入 `tpm2_pcrread` 输出与可信启动日志，需目标机开启 TPM 且巡检账号有权限",
    "8.1.4.8": "读取 LUKS / BitLocker 卷状态与目标服务的 TLS 配置（是否启用、协议与套件是否合规）",
    "8.1.4.9": "核查备份任务与异地副本，属 CMDB / 运维平台的记录，工具只能校验备份目录是否存在",
    "8.1.4.10": "内存残留需 `volatility` 类工具；磁盘残留可用 `shred -u` 复核，均属渗透/取证范畴",
    "8.1.4.11": "需数据分类分级清单与脱敏规则，属数据治理台账，非主机侧可取证",
}


@dataclass
class MatrixRow:
    """矩阵的一行（一个控制点）。"""

    clause: Clause
    rules: list[str] = field(default_factory=list)
    hits: int = 0
    high_hits: int = 0
    medium_hits: int = 0

    @property
    def covered(self) -> bool:
        return bool(self.rules)

    @property
    def verdict(self) -> str:
        """本次判定：不符合 / 部分符合 / 未发现问题 / 本期未覆盖。"""
        if not self.covered:
            return "本期未覆盖"
        if self.high_hits:
            return "不符合"
        if self.medium_hits:
            return "部分符合"
        return "未发现问题"

    @property
    def reason(self) -> str:
        return UNCOVERED_REASONS.get(self.clause.id, "")

    @property
    def need(self) -> str:
        """要覆盖它还需要什么。未覆盖项才有值。"""
        return UNCOVERED_NEEDS.get(self.clause.id, "")


@dataclass
class ComplianceMatrix:
    rows: list[MatrixRow] = field(default_factory=list)
    standard: str = ""
    level: str = ""

    @property
    def total(self) -> int:
        return len(self.rows)

    @property
    def covered_count(self) -> int:
        return sum(1 for row in self.rows if row.covered)

    @property
    def uncovered(self) -> list[MatrixRow]:
        return [row for row in self.rows if not row.covered]

    @property
    def noncompliant(self) -> list[MatrixRow]:
        return [row for row in self.rows if row.verdict == "不符合"]

    def row(self, clause_id: str) -> MatrixRow | None:
        for row in self.rows:
            if row.clause.id == clause_id:
                return row
        return None

    def summary_line(self) -> str:
        return f"覆盖 {self.covered_count}/{self.total} 个控制点"

    def to_dict(self) -> dict:
        return {
            "standard": self.standard,
            "level": self.level,
            "covered": self.covered_count,
            "total": self.total,
            "rows": [
                {
                    "clause": row.clause.id,
                    "title": row.clause.title,
                    "covered": row.covered,
                    "rules": row.rules,
                    "hits": row.hits,
                    "verdict": row.verdict,
                    "reason": row.reason,
                    "need": row.need,
                }
                for row in self.rows
            ],
        }

    def format_text(self, width: int = 10) -> str:
        """终端里那张表（``tools/check_compliance.py`` 直接复用，避免两份口径）。"""
        lines = [f"== 条款覆盖矩阵 · 等保 2.0 {self.level} · 安全计算环境 8.1.4 =="]
        for row in self.rows:
            mark = "已覆盖" if row.covered else "未覆盖"
            rules = "、".join(row.rules) or "—"
            hits = f"本次命中 {row.hits}" if row.hits else ""
            lines.append(
                f"  {row.clause.id:<{width}} {row.clause.title:<8} {mark:<6}  {rules}"
                + (f"  [{hits}]" if hits else "")
            )
        lines.append("")
        lines.append(self.summary_line())
        return "\n".join(lines)

    def covered_rules(self) -> set[str]:
        result: set[str] = set()
        for row in self.rows:
            result.update(row.rules)
        return result


def build_matrix(
    cmap: ComplianceMap,
    findings: Iterable[Finding] = (),
    *,
    enabled_rule_ids: Sequence[str] | None = None,
) -> ComplianceMatrix:
    """算矩阵。

    ``enabled_rule_ids`` 给了就只算这些规则（现场关了某条规则，覆盖数要跟着变，
    否则报告会声称一条根本没跑的规则在保护系统）。
    """
    allowed = set(enabled_rule_ids) if enabled_rule_ids is not None else None
    findings = list(findings)

    rows: list[MatrixRow] = []
    for clause_id, clause in sorted(cmap.clauses.items(), key=lambda kv: clause_sort_key(kv[0])):
        rules = [
            rid
            for rid in cmap.rules_for_clause(clause_id)
            if allowed is None or rid in allowed
        ]
        row = MatrixRow(clause=clause, rules=sorted(rules))
        for finding in findings:
            if finding.rule_id not in rules:
                continue
            row.hits += 1
            if finding.level is Severity.HIGH:
                row.high_hits += 1
            elif finding.level is Severity.MEDIUM:
                row.medium_hits += 1
        rows.append(row)

    return ComplianceMatrix(rows=rows, standard=cmap.standard, level=cmap.level)
