"""``inspect compliance check`` —— 等保映射自检 + 覆盖矩阵。

A 2026-11-12 的定论：这段逻辑**进 CI 要跑**，就不该留在 ``tools/`` 里当一次性脚本，
否则它会永远停在"某人本地能用"的状态。所以挪成子命令，逻辑全在本模块，
``tools/check_compliance.py`` 只留一层薄壳给习惯直接跑脚本的人。

校验六类错（每一类都对应过一次真实事故）：

1. ``mapping`` 里的 ``rule_id`` 在 ``builtin.yaml`` 中不存在（拼错 → 条款永远挂不上）
2. 已启用的规则没挂任何条款（该挂未挂 → 覆盖数虚低）
3. ``mapping`` 引用了 ``clauses`` 里没有的条款号（报告会引用一条不存在的标准）
4. 条款元数据缺号 / 多号（8.1.4.1~8.1.4.10 必须齐全，不许出现 8.1.4.11 —— 三级没有
   「数据保密性」这个控制点）
5. ``params.rule_id`` 与规则 ``id`` 不一致（引擎已注入 rule_id/level，YAML 本不该手写；
   写了又不一致说明配置被人手工改过，值得停下来看一眼）
6. 条款既无规则覆盖、也没在 ``UNCOVERED_REASONS`` 里登记原因（报告会写"本期未覆盖"
   但说不出为什么，验收时会被追问）

矩阵排版复用 :mod:`intranet_inspection.compliance.matrix` —— 与报告里那张表**同一份代码**。
两边各写一份的话，CI 说"覆盖 5/11"而报告说"覆盖 6/11"，没人能解释差在哪。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import typer
import yaml
from rich.console import Console

from .compliance import UNCOVERED_NEEDS, UNCOVERED_REASONS, build_matrix, load_compliance

CLAUSE_PREFIX = "8.1.4"
CLAUSE_COUNT = 11

compliance_app = typer.Typer(
    name="compliance",
    help="等保映射自检与覆盖矩阵（三级安全计算环境 8.1.4.1~8.1.4.11）",
    no_args_is_help=True,
)
console = Console()


@dataclass
class CheckResult:
    """自检结果。**不留模块级全局** —— CLI 同一进程里可能被调多次（测试、批量），
    全局 list 会把上一轮的错误带进下一轮的结论。"""

    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    enabled_ids: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    matrix_text: str = ""
    summary_line: str = ""
    reserved_line: str = ""
    uncovered: list[tuple[str, str, str, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def _load(path: Path, errors: list[str]) -> dict:
    if not path.exists():
        errors.append(f"文件不存在: {path}")
        return {}
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        errors.append(f"YAML 解析失败 {path}: {exc}")
        return {}


def run_check(
    builtin_path: Path,
    compliance_path: Path,
    *,
    prefix: str = CLAUSE_PREFIX,
    count: int = CLAUSE_COUNT,
) -> CheckResult:
    """纯函数入口：给定两份 YAML，返回校验结果与矩阵文本。不打印、不退出。"""
    result = CheckResult()
    err, warn = result.errors.append, result.warnings.append

    builtin = _load(builtin_path, result.errors)
    comp = _load(compliance_path, result.errors)

    if builtin.get("schema") != "rule.v1":
        err(f"builtin schema 应为 rule.v1，实际 {builtin.get('schema')!r}")
    if comp.get("schema") != "compliance.v1":
        err(f"compliance schema 应为 compliance.v1，实际 {comp.get('schema')!r}")

    rules = builtin.get("rules") or []
    rule_ids = [r["id"] for r in rules if "id" in r]
    enabled_ids = [r["id"] for r in rules if r.get("enabled", True)]
    disabled_ids = [i for i in rule_ids if i not in enabled_ids]
    mapping: dict = comp.get("mapping") or {}
    clauses: dict = comp.get("clauses") or {}
    result.rule_ids, result.enabled_ids = rule_ids, enabled_ids

    dup = {i for i in rule_ids if rule_ids.count(i) > 1}
    if dup:
        err(f"builtin 中 rule id 重复: {sorted(dup)}")

    # 只有启用的规则**必须**有映射：未启用的规则不产生 Finding，强制要求会逼着人
    # 给还没上线的规则编条款 —— 那是在伪造覆盖。
    for rid in enabled_ids:
        if rid not in mapping:
            err(f"已启用的规则 {rid} 没有等保映射（报告会标「未映射」，合规矩阵会漏掉它）")
    for rid in disabled_ids:
        if rid not in mapping:
            warn(f"规则 {rid} 未启用且无映射 —— 启用前必须补上")
    for rid in mapping:
        if rid not in rule_ids:
            err(f"映射 {rid} 在 builtin.yaml 中不存在（拼写错误或规则已删除）")

    # params.rule_id / level 由引擎注入（engine/params.py），YAML 不该写。
    # 保留一条真检查：写了的必须与 id 一致 —— 写错比不写更危险。
    for rule in rules:
        rid = rule.get("id")
        got = (rule.get("params") or {}).get("rule_id")
        if got is not None and got != rid:
            err(
                f"规则 {rid} 的 params.rule_id={got!r} 与 id 不一致"
                "（引擎会以规则 id 为准，但这份配置已自相矛盾，请清掉手写的 rule_id）"
            )

    # 条款号连续：三级安全计算环境是 11 个控制点（8.1.4.1~8.1.4.11），少一个是漏抄、多一个是编的
    expect = [f"{prefix}.{i}" for i in range(1, count + 1)]
    for cid in expect:
        if cid not in clauses:
            err(f"条款元数据缺 {cid}")
    for cid in clauses:
        if cid not in expect:
            warn(f"条款 {cid} 不在 {prefix}.1~.{count} 范围内，确认是否误加（三级 8.1.4 共 11 个控制点）")

    for rid, entry in mapping.items():
        referenced = entry.get("clauses") or []
        if not referenced:
            err(f"规则 {rid} 的 clauses 为空")
        for cid in referenced:
            if cid not in clauses:
                err(f"规则 {rid} 引用了未定义条款 {cid}")
            elif not clauses[cid].get("title"):
                warn(f"条款 {cid} 缺 title")

    covered = {cid for entry in mapping.values() for cid in (entry.get("clauses") or [])}
    for cid in clauses:
        if cid not in covered and cid not in UNCOVERED_REASONS:
            warn(f"条款 {cid} 既无规则覆盖、也没登记未覆盖原因（UNCOVERED_REASONS）")
        elif cid not in covered and cid not in UNCOVERED_NEEDS:
            # 只有原因没有下一步 = 承认缺项但说不出怎么补，验收时会被追问
            warn(f"条款 {cid} 登记了未覆盖原因，但没写「要覆盖需要什么」（UNCOVERED_NEEDS）")

    # 结构性错误先报出来；矩阵只在结构通过时才有意义
    if result.errors:
        return result

    cmap = load_compliance(compliance_path)
    matrix = build_matrix(cmap, enabled_rule_ids=enabled_ids)
    result.matrix_text = matrix.format_text()
    result.summary_line = (
        f"规则 {len(rule_ids)} 条（启用 {len(enabled_ids)} / 未启用 "
        f"{len(rule_ids) - len(enabled_ids)}）/ 映射 {len(cmap.mapping)} 条 / 条款 {len(cmap.clauses)} 个"
    )

    reserved = [row for row in matrix.rows if not row.covered and cmap.rules_for_clause(row.clause.id)]
    if reserved:
        result.reserved_line = (
            f"注意：{len(reserved)} 个控制点仅被「未启用」的规则覆盖，启用前应视为未覆盖："
            f"{'；'.join(f'{r.clause.id} {r.clause.title}' for r in reserved)}"
        )
    result.uncovered = [
        (r.clause.id, r.clause.title, r.reason or "未登记原因", r.need or "未登记下一步")
        for r in matrix.uncovered
    ]

    # 与配置层的严格校验交叉核对（两套实现互相当对方的测试）
    for item in cmap.validate(rule_ids):
        if item.startswith("[错误]"):
            err(item.replace("[错误] ", ""))
        else:
            warn(item.replace("[提示] ", ""))
    return result


@compliance_app.command("check")
def check(
    builtin: Path = typer.Option(
        Path("rules/builtin.yaml"), "--builtin", "-b", help="检测规则文件（A 维护）"
    ),
    compliance: Path = typer.Option(
        Path("rules/compliance.yaml"), "--compliance", "-c", help="等保映射文件（C 维护）"
    ),
    prefix: str = typer.Option(CLAUSE_PREFIX, help="控制点编号前缀"),
    count: int = typer.Option(CLAUSE_COUNT, help="控制点数量（三级为 11）"),
    quiet_warnings: bool = typer.Option(False, "--quiet-warnings", "-q", help="只报错误"),
) -> None:
    """双向核对映射与规则，并打印合规覆盖矩阵。

    退出码：0 = 通过（可含 warning）；1 = 存在 error（CI 会红）。
    """
    result = run_check(builtin, compliance, prefix=prefix, count=count)

    if result.matrix_text:
        # markup=False：矩阵文本里有 `[` `]`，rich 会当成样式标签吃掉
        console.print(result.matrix_text, markup=False, highlight=False, soft_wrap=True)
        console.print(result.summary_line, markup=False, highlight=False, soft_wrap=True)
        if result.reserved_line:
            console.print()
            console.print(result.reserved_line, style="yellow", markup=False, highlight=False, soft_wrap=True)
        if result.uncovered:
            console.print()
            console.print(
                f"本期未覆盖 {len(result.uncovered)} 个控制点（报告中逐条给出原因与下一步）：",
                markup=False,
                highlight=False,
                soft_wrap=True,
            )
            for cid, title, reason, need in result.uncovered:
                console.print(f"  {cid} {title}", markup=False, highlight=False, soft_wrap=True)
                console.print(f"    原因：{reason}", markup=False, highlight=False, soft_wrap=True)
                console.print(f"    下一步：{need}", markup=False, highlight=False, soft_wrap=True)

    if result.warnings and not quiet_warnings:
        console.print()
        console.print("[WARN]", style="yellow", markup=False)
        for item in result.warnings:
            console.print(f"  - {item}", style="yellow", markup=False, highlight=False, soft_wrap=True)
    if result.errors:
        console.print()
        console.print("[ERROR]", style="red", markup=False)
        for item in result.errors:
            console.print(f"  - {item}", style="red", markup=False, highlight=False, soft_wrap=True)
        console.print()
        console.print(f"自检未通过：{len(result.errors)} 个错误", style="red", markup=False)
        raise typer.Exit(code=1)

    console.print()
    console.print("自检通过。", style="green", markup=False)


__all__ = ["CheckResult", "compliance_app", "run_check"]
