"""``rules/compliance.yaml`` 的加载、校验与注入（``schema: compliance.v1``）。

三条硬约定：

1. **映射只认 ``rule_id``，不认检测逻辑**。条款归属写在 YAML 里，checker 一行都不用改；
   反过来也成立 —— 正则、阈值这类东西一律不许写进本文件，那是 ``rules/builtin.yaml`` 的事。
2. **注入是"赋值"不是"合并"**。一条 Finding 的 ``compliance`` 要么为空（未映射，
   报告里进"安全增强项"），要么就是映射表里那份，不允许 checker 自己塞一半。
3. **校验双向**。映射里写了 ``builtin.yaml`` 不存在的规则 → 报错（拼错会静默失效）；
   ``builtin.yaml`` 里有规则没挂条款 → 提示（该挂未挂）。两者都不许静默。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import yaml

DEFAULT_COMPLIANCE_PATH = Path("rules/compliance.yaml")
DEFAULT_BUILTIN_PATH = Path("rules/builtin.yaml")


class ComplianceError(ValueError):
    """映射文件结构不合法。带可读中文原因，不吞异常。"""


def clause_sort_key(clause_id: str) -> tuple[tuple[int, int], ...]:
    """条款号的**数值**排序键。

    直接按字符串排会得到 ``8.1.4.1, 8.1.4.10, 8.1.4.2 ...`` —— 报告里控制点顺序乱了，
    看的人会以为漏了 8.1.4.2。按段拆成整数再比，才是标准的章节顺序。
    """
    parts: list[tuple[int, int]] = []
    for piece in str(clause_id).split("."):
        parts.append((0, int(piece)) if piece.isdigit() else (1, 0))
    return tuple(parts)


@dataclass(frozen=True)
class Clause:
    """一个等保控制点。``id`` 形如 ``8.1.4.1``（三级 / 安全计算环境 / 第 1 个控制点）。"""

    id: str
    title: str
    summary: str = ""

    @property
    def short(self) -> str:
        return f"{self.id} {self.title}"


@dataclass(frozen=True)
class MappingEntry:
    """一条规则的条款归属。``note`` 是给人看的依据，报告里会带上。"""

    rule_id: str
    clauses: tuple[str, ...]
    note: str = ""


@dataclass
class ComplianceMap:
    """加载后的映射表。"""

    standard: str
    level: str
    clauses: dict[str, Clause] = field(default_factory=dict)
    mapping: dict[str, MappingEntry] = field(default_factory=dict)

    # ------------------------------------------------------------------ 查询

    def clauses_for(self, rule_id: str) -> list[str]:
        """返回该规则的条款号列表；未映射返回空列表（不是异常）。

        未映射不等于出错：有的规则本身就是"安全增强项"，硬挂条款反而失真。
        报告层看到空列表会把这条单独列到"未映射（增强项）"，不进合规矩阵。
        """
        entry = self.mapping.get(rule_id)
        return list(entry.clauses) if entry else []

    def entry(self, rule_id: str) -> MappingEntry | None:
        return self.mapping.get(rule_id)

    def clause(self, clause_id: str) -> Clause | None:
        return self.clauses.get(clause_id)

    @property
    def rule_ids(self) -> list[str]:
        return sorted(self.mapping)

    def rules_for_clause(self, clause_id: str) -> list[str]:
        return sorted(rid for rid, e in self.mapping.items() if clause_id in e.clauses)

    def uncovered_clauses(self) -> list[Clause]:
        """没有任何规则覆盖的控制点。报告里标"本期未覆盖"，不是"合格"。"""
        ordered = sorted(self.clauses.items(), key=lambda kv: clause_sort_key(kv[0]))
        return [c for cid, c in ordered if not self.rules_for_clause(cid)]

    # ------------------------------------------------------------------ 注入

    def attach(self, findings: Iterable[Any]) -> int:
        """把条款号写进每一条 Finding（契约 §二：compliance 由配置注入）。

        返回被赋值条数。已经手动填过的会被**覆盖** —— 单一事实来源是这份 YAML，
        checker 里写死的条款号一律以配置为准，否则改了映射却不生效。
        """
        count = 0
        for finding in findings:
            rule_id = getattr(finding, "rule_id", None)
            if not rule_id:
                continue
            finding.compliance = self.clauses_for(rule_id)
            count += 1
        return count

    # ------------------------------------------------------------------ 校验

    def validate(self, known_rule_ids: Sequence[str] | None = None) -> list[str]:
        """结构 + 双向一致性检查。返回问题列表（空列表 = 通过）。

        - 映射引用了不存在的条款号 → 错误（条款号拼错，报告会引用一条不存在的标准）
        - 映射里的 rule_id 在 ``builtin.yaml`` 找不到 → 错误（拼错，规则永远不会挂上）
        - ``builtin.yaml`` 里有规则没挂条款 → 提示（该挂未挂，覆盖数会虚低）
        """
        problems: list[str] = []
        for rule_id, entry in sorted(self.mapping.items()):
            if not entry.clauses:
                problems.append(f"[错误] {rule_id} 的 clauses 为空：要么挂条款，要么从 mapping 里删掉")
            for clause_id in entry.clauses:
                if clause_id not in self.clauses:
                    problems.append(
                        f"[错误] {rule_id} 引用了未定义的条款 {clause_id}（clauses 里没有这一条）"
                    )
        if known_rule_ids is not None:
            known = set(known_rule_ids)
            for rule_id in sorted(self.mapping):
                if rule_id not in known:
                    problems.append(
                        f"[错误] 映射里的 {rule_id} 在 builtin.yaml 中不存在（拼错或规则已删除）"
                    )
            for rule_id in sorted(known - set(self.mapping)):
                problems.append(f"[提示] 规则 {rule_id} 没有挂任何条款（该挂未挂？）")
        return problems


def _require(data: Mapping[str, Any], key: str, where: str) -> Any:
    if key not in data:
        raise ComplianceError(f"{where} 缺少字段 {key!r}")
    return data[key]


def load_compliance(path: str | Path = DEFAULT_COMPLIANCE_PATH) -> ComplianceMap:
    """读 ``compliance.yaml``。结构不对直接抛 :class:`ComplianceError`，不降级。"""
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except FileNotFoundError as exc:
        raise ComplianceError(f"映射文件不存在：{path}") from exc
    except yaml.YAMLError as exc:  # pragma: no cover - 语法错误由 YAML 库报
        raise ComplianceError(f"映射文件无法解析：{path}（{exc}）") from exc

    if not isinstance(raw, dict):
        raise ComplianceError(f"映射文件顶层必须是对象：{path}")
    schema = raw.get("schema")
    if schema and schema != "compliance.v1":
        raise ComplianceError(f"不支持的 schema：{schema!r}（期望 compliance.v1）")

    raw_clauses = _require(raw, "clauses", "compliance.yaml")
    if not isinstance(raw_clauses, dict):
        raise ComplianceError(
            f"clauses 必须是「编号 → 标题/摘要」的对象，收到 {type(raw_clauses).__name__}"
        )
    clauses: dict[str, Clause] = {}
    for clause_id, body in raw_clauses.items():
        if not isinstance(body, dict):
            raise ComplianceError(f"条款 {clause_id} 的内容必须是对象（title/summary）")
        clauses[str(clause_id)] = Clause(
            id=str(clause_id),
            title=str(body.get("title") or ""),
            summary=str(body.get("summary") or ""),
        )

    raw_mapping = _require(raw, "mapping", "compliance.yaml")
    if not isinstance(raw_mapping, dict):
        raise ComplianceError(
            f"mapping 必须是「rule_id → clauses/note」的对象，收到 {type(raw_mapping).__name__}"
        )
    mapping: dict[str, MappingEntry] = {}
    for rule_id, body in raw_mapping.items():
        if not isinstance(body, dict):
            raise ComplianceError(f"映射 {rule_id} 的内容必须是对象（clauses/note）")
        clause_list = body.get("clauses") or []
        if not isinstance(clause_list, list):
            raise ComplianceError(f"映射 {rule_id}.clauses 必须是列表，收到 {type(clause_list).__name__}")
        mapping[str(rule_id)] = MappingEntry(
            rule_id=str(rule_id),
            clauses=tuple(str(c) for c in clause_list),
            note=str(body.get("note") or ""),
        )

    return ComplianceMap(
        standard=str(raw.get("standard") or "GB/T 22239-2019"),
        level=str(raw.get("level") or ""),
        clauses=clauses,
        mapping=mapping,
    )


def load_rule_ids(path: str | Path = DEFAULT_BUILTIN_PATH) -> list[str]:
    """从 ``builtin.yaml`` 取规则 id 列表，供 :meth:`ComplianceMap.validate` 做反向核对。"""
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except FileNotFoundError as exc:
        raise ComplianceError(f"规则文件不存在：{path}") from exc
    rules = raw.get("rules") or []
    ids: list[str] = []
    for rule in rules:
        if isinstance(rule, dict) and rule.get("id"):
            ids.append(str(rule["id"]))
    return ids
