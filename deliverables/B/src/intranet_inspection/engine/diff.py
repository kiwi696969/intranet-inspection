"""两次快照的差异对比（FR-8.3，P2）。

## 这个功能真正的难点不是"对比"，是"什么不能算作对比结果"

把两份快照按指纹对齐、输出"新增 N / 消失 M"，代码只有十几行。难的是下面三种情况 ——
它们都会让输出**看起来像结论，其实是噪声**：

| 情况 | 天真实现的输出 | 为什么错 |
|---|---|---|
| 两轮之间 `fingerprint_algo` 变了 | 旧的全消失 + 新的全新增 | 看起来像"系统被改了一轮"，其实只是换了算法 |
| 上一轮该规则 `timeout` / `blocked` | "问题消失了（已修复）" | 没跑 ≠ 没问题，这正是整套工具最怕的混淆 |
| 上一轮该日志源 `missing` | 同上 | 规则跑完了，但它读的是空日志 |

所以这里做**五态**分拣，而不是三态：新增 / 消失（确认修复）/ 等级变化 / **未判定** / 不变。
硬规矩：**"未判定"永远不会被计入"消失"** —— 与报告层"抑制 11 + 未判定 2"是同一个口径。

## 输入形状

直接吃 `engine/snapshot.py` 产出的 payload（`{snapshot_schema, fingerprint_algo, run, tasks,
findings, suppressed, coverage, warnings}`）。设计上"只存事实不存派生值"，所以这里不做任何
"再算一遍历史"的事：条数、等级分布全部从明细重算。

## 为什么 `findings` 与 `suppressed` 要合并看

一条问题从"要发"变成"冷静期内"，是**状态变化不是问题消失**。只读 `findings` 会把它算成
"消失（已修复）" —— 那是漏报级的错误。合并后按指纹对齐，`suppressed` 只作为记录里的一个标记。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

#: 任务状态里算"这一轮真的执行了"的那些（与 `engine/task.py` 同口径）
OK_TASK_STATUS = frozenset({"ok", "reused"})
#: 数据源状态里算"读到了"的那些（与 `reader/sources.py` 同口径）
OK_SOURCE_STATUS = frozenset({"ok"})

STATUS_ADDED = "added"
STATUS_RESOLVED = "resolved"
STATUS_CHANGED = "changed"
STATUS_UNDETERMINED = "undetermined"
STATUS_UNCHANGED = "unchanged"

STATUS_LABELS = {
    STATUS_ADDED: "新增",
    STATUS_RESOLVED: "消失（确认修复）",
    STATUS_CHANGED: "等级变化",
    STATUS_UNDETERMINED: "未判定",
    STATUS_UNCHANGED: "不变",
}


@dataclass(frozen=True)
class DiffItem:
    """一条差异。``reason`` 只对"未判定"与"等级变化"有值。"""

    fingerprint: str
    rule_id: str
    subject: str
    host: str
    status: str
    level_before: str = ""
    level_after: str = ""
    reason: str = ""
    suppressed_before: bool = False
    suppressed_after: bool = False

    @property
    def label(self) -> str:
        return STATUS_LABELS.get(self.status, self.status)


@dataclass
class SnapshotDiff:
    """两次快照的对比结果。``comparable=False`` 时明细一定为空。"""

    old_run_id: str = ""
    new_run_id: str = ""
    old_at: str = ""
    new_at: str = ""
    comparable: bool = True
    reason: str = ""
    items: list[DiffItem] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    #: 「不变」的条数。单独记：默认不把明细塞进 ``items``，但**数字必须准** ——
    #: 表里写"不变 0"而实际有 14 条，读者会以为两轮之间一切都被推翻了。
    unchanged_total: int = 0

    def by_status(self, status: str) -> list[DiffItem]:
        return [item for item in self.items if item.status == status]

    @property
    def added(self) -> list[DiffItem]:
        return self.by_status(STATUS_ADDED)

    @property
    def resolved(self) -> list[DiffItem]:
        return self.by_status(STATUS_RESOLVED)

    @property
    def changed(self) -> list[DiffItem]:
        return self.by_status(STATUS_CHANGED)

    @property
    def undetermined(self) -> list[DiffItem]:
        return self.by_status(STATUS_UNDETERMINED)

    @property
    def unchanged(self) -> list[DiffItem]:
        return self.by_status(STATUS_UNCHANGED)

    @property
    def counts(self) -> dict[str, int]:
        return {
            "added": len(self.added),
            "resolved": len(self.resolved),
            "changed": len(self.changed),
            "undetermined": len(self.undetermined),
            "unchanged": self.unchanged_total,
        }


# ------------------------------------------------------------------ 内部索引


def _fingerprint(record: Mapping[str, Any]) -> str:
    value = record.get("fingerprint")
    if value:
        return str(value)
    # 老快照/手写快照可能没有算好的指纹：按契约同一公式补算，保证对齐口径一致
    import hashlib

    payload = "{rule_id}|{host}|{subject}|{token}".format(
        rule_id=record.get("rule_id", ""),
        host=record.get("host", ""),
        subject=record.get("subject", ""),
        token=str(record.get("stable_token") or ""),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _records(payload: Mapping[str, Any], key: str) -> Iterable[Mapping[str, Any]]:
    value = payload.get(key) or ()
    return [item for item in value if isinstance(item, Mapping)]


def _index(payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """指纹 → 记录。`findings` 与 `suppressed` 合并（后者打标记）。"""
    index: dict[str, dict[str, Any]] = {}
    for record in _records(payload, "findings"):
        entry = dict(record)
        entry["_suppressed"] = False
        index[_fingerprint(entry)] = entry
    for record in _records(payload, "suppressed"):
        entry = dict(record)
        entry["_suppressed"] = True
        index.setdefault(_fingerprint(entry), entry)
    return index


def _task_index(payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(task.get("rule_id") or ""): dict(task)
        for task in _records(payload, "tasks")
    }


def _coverage_index(payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(item.get("name") or ""): dict(item)
        for item in _records(payload, "coverage")
    }


def _why_not_judged(
    record: Mapping[str, Any],
    tasks: Mapping[str, dict[str, Any]],
    coverage: Mapping[str, dict[str, Any]],
) -> str:
    """这一轮的记录为什么"判不了"。返回空串表示可以判。

    顺序有讲究：**先看任务，再看数据源**。任务根本没跑（超时/被拦）比"跑了但读不到日志"
    更根本 —— 报告里给运维的处置动作完全不同（前者查超时配置，后者查日志路径）。
    """
    rule_id = str(record.get("rule_id") or "")
    task = tasks.get(rule_id)
    if task is None:
        return f"本轮没有规则 {rule_id} 的执行记录"
    status = str(task.get("status") or "")
    if status not in OK_TASK_STATUS:
        return f"规则 {rule_id} 本轮状态为 {status}，本轮没有真正执行"

    source = str(task.get("source") or "")
    if source:
        cover = coverage.get(source)
        if cover is not None and str(cover.get("status") or "") not in OK_SOURCE_STATUS:
            return (
                f"规则 {rule_id} 依赖的日志源 {source} 本轮状态为 "
                f"{cover.get('status')}，结论不完整"
            )
    return ""


# ------------------------------------------------------------------ 主入口


def diff_payloads(
    old: Mapping[str, Any],
    new: Mapping[str, Any],
    *,
    include_unchanged: bool = False,
) -> SnapshotDiff:
    """对比两份快照 payload。

    ``include_unchanged`` 默认关：报告里"不变"只需要一个数字，把几千条明细列出来会淹没
    真正的差异；但接口保留，便于"这两轮到底有没有区别"这种绝对判断。
    """
    diff = SnapshotDiff(
        old_run_id=str((old.get("run") or {}).get("run_id") or ""),
        new_run_id=str((new.get("run") or {}).get("run_id") or ""),
        old_at=str((old.get("run") or {}).get("started_at") or ""),
        new_at=str((new.get("run") or {}).get("started_at") or ""),
    )

    # 闸 1：结构/算法不一致 → 整份不可比，**不产出任何明细**
    old_schema = old.get("snapshot_schema")
    new_schema = new.get("snapshot_schema")
    if old_schema != new_schema:
        diff.comparable = False
        diff.reason = f"快照结构版本不同（{old_schema} vs {new_schema}），不能逐条对齐"
        return diff

    old_algo = old.get("fingerprint_algo")
    new_algo = new.get("fingerprint_algo")
    if old_algo != new_algo:
        # 这是最容易误导的一种：不拦的话会输出"旧全消失 + 新全新增"
        diff.comparable = False
        diff.reason = (
            f"指纹算法版本不同（{old_algo} vs {new_algo}）：两轮指纹不可比。"
            "这不算回归 —— 换算法后同一问题会得到新指纹，按旧算法对齐会显示成"
            "「全部消失 + 全部新增」"
        )
        return diff

    old_index, new_index = _index(old), _index(new)
    old_tasks, new_tasks = _task_index(old), _task_index(new)
    old_cover, new_cover = _coverage_index(old), _coverage_index(new)

    for fingerprint in sorted(set(new_index) - set(old_index)):
        record = new_index[fingerprint]
        reason = _why_not_judged(record, new_tasks, new_cover)
        diff.items.append(
            DiffItem(
                fingerprint=fingerprint,
                rule_id=str(record.get("rule_id") or ""),
                subject=str(record.get("subject") or ""),
                host=str(record.get("host") or ""),
                status=STATUS_UNDETERMINED if reason else STATUS_ADDED,
                level_after=str(record.get("level") or ""),
                reason=reason,
                suppressed_after=bool(record.get("_suppressed")),
            )
        )

    for fingerprint in sorted(set(old_index) - set(new_index)):
        record = old_index[fingerprint]
        # 上一轮有、这一轮没有：**必须看这一轮该规则跑没跑**，否则"没跑"会变成"修好了"
        new_record = dict(record)
        reason = _why_not_judged(new_record, new_tasks, new_cover)
        diff.items.append(
            DiffItem(
                fingerprint=fingerprint,
                rule_id=str(record.get("rule_id") or ""),
                subject=str(record.get("subject") or ""),
                host=str(record.get("host") or ""),
                status=STATUS_UNDETERMINED if reason else STATUS_RESOLVED,
                level_before=str(record.get("level") or ""),
                reason=reason,
                suppressed_before=bool(record.get("_suppressed")),
            )
        )

    for fingerprint in sorted(set(old_index) & set(new_index)):
        before, after = old_index[fingerprint], new_index[fingerprint]
        level_before = str(before.get("level") or "")
        level_after = str(after.get("level") or "")
        if level_before != level_after:
            diff.items.append(
                DiffItem(
                    fingerprint=fingerprint,
                    rule_id=str(after.get("rule_id") or ""),
                    subject=str(after.get("subject") or ""),
                    host=str(after.get("host") or ""),
                    status=STATUS_CHANGED,
                    level_before=level_before,
                    level_after=level_after,
                    reason=f"等级 {level_before} → {level_after}",
                    suppressed_before=bool(before.get("_suppressed")),
                    suppressed_after=bool(after.get("_suppressed")),
                )
            )
        else:
            diff.unchanged_total += 1
            if include_unchanged:
                diff.items.append(
                    DiffItem(
                        fingerprint=fingerprint,
                        rule_id=str(after.get("rule_id") or ""),
                        subject=str(after.get("subject") or ""),
                        host=str(after.get("host") or ""),
                        status=STATUS_UNCHANGED,
                        level_before=level_before,
                        level_after=level_after,
                        suppressed_before=bool(before.get("_suppressed")),
                        suppressed_after=bool(after.get("_suppressed")),
                    )
                )

    # 数据源整体变化单独提示：它解释"为什么这一轮少了一批结论"，读者不该自己去猜
    for name, after in sorted(new_cover.items()):
        before = old_cover.get(name)
        if before is None:
            continue
        before_status = str(before.get("status") or "")
        after_status = str(after.get("status") or "")
        if before_status != after_status:
            effect = (
                "相关规则的结论本轮不计为「消失」"
                if after_status not in OK_SOURCE_STATUS
                else "数据源恢复"
            )
            diff.warnings.append(
                f"日志源 {name} 状态 {before_status} → {after_status}（{effect}）"
            )

    return diff


# ------------------------------------------------------------------ 渲染


def format_markdown(diff: SnapshotDiff, *, include_unchanged: bool = False) -> str:
    """人读的 Markdown。表格只列**有内容**的分节，空分节写一行"无"。"""
    lines: list[str] = ["# 两轮快照差异", ""]
    lines.append(f"- 旧：`{diff.old_run_id or '?'}`（{diff.old_at or '未知时间'}）")
    lines.append(f"- 新：`{diff.new_run_id or '?'}`（{diff.new_at or '未知时间'}）")

    if not diff.comparable:
        lines += ["", f"> **不可比**：{diff.reason}", ""]
        return "\n".join(lines)

    counts = diff.counts
    lines += [
        "",
        "| 分类 | 条数 |",
        "|---|---|",
        f"| 新增 | {counts['added']} |",
        f"| 消失（确认修复） | {counts['resolved']} |",
        f"| 等级变化 | {counts['changed']} |",
        f"| **未判定** | **{counts['undetermined']}** |",
        "| 不变 | {count}{hint} |".format(
            count=counts["unchanged"], hint="" if include_unchanged else "（用 --all 列出）"
        ),
        "",
    ]

    def table(title: str, items: list[DiffItem], extra: str = "") -> None:
        lines.append(f"## {title}")
        lines.append("")
        if not items:
            lines.extend(["无。", ""])   # 注意用 extend：`lines += ...` 会把它变成局部变量
            return
        header = "| 规则 | 主体 | 主机 |" + (f" {extra} |" if extra else " 说明 |")
        lines.append(header)
        lines.append("|---|---|---|" + ("---|" if extra else "---|"))
        for item in items:
            if extra == "等级":
                cell = f"{item.level_before} → {item.level_after}"
                lines.append(f"| {item.rule_id} | {item.subject} | {item.host} | {cell} |")
            else:
                lines.append(f"| {item.rule_id} | {item.subject} | {item.host} | {item.reason} |")
        lines.append("")

    table(f"新增（{counts['added']}）", diff.added)
    table(f"消失 · 确认修复（{counts['resolved']}）", diff.resolved)
    table(f"等级变化（{counts['changed']}）", diff.changed, extra="等级")
    table(f"未判定（{counts['undetermined']}）", diff.undetermined)

    if diff.undetermined:
        lines += [
            "> 「未判定」不计入「消失」：这一轮要么规则没跑成，要么日志源没读到。",
            "> 把它们当「已修复」是这套工具最贵的一种错。",
            "",
        ]
    if diff.warnings:
        lines += ["## 数据源变化", ""]
        lines += [f"- {item}" for item in diff.warnings]
        lines.append("")
    return "\n".join(lines)


def to_dict(diff: SnapshotDiff) -> dict[str, Any]:
    """机器读的 JSON。字段名与 Markdown 分节一一对应，不另造词汇。"""
    return {
        "comparable": diff.comparable,
        "reason": diff.reason,
        "old": {"run_id": diff.old_run_id, "started_at": diff.old_at},
        "new": {"run_id": diff.new_run_id, "started_at": diff.new_at},
        "counts": diff.counts,
        "items": [
            {
                "fingerprint": item.fingerprint,
                "rule_id": item.rule_id,
                "subject": item.subject,
                "host": item.host,
                "status": item.status,
                "level_before": item.level_before,
                "level_after": item.level_after,
                "reason": item.reason,
                "suppressed_before": item.suppressed_before,
                "suppressed_after": item.suppressed_after,
            }
            for item in diff.items
        ],
        "warnings": list(diff.warnings),
    }
