#!/usr/bin/env python3
"""compliance.yaml 与 builtin.yaml 一致性自检。

用途：在 CI 与本地提交前校验「等保映射」与「检测规则」是否对得上。
契约要求（docs/contract.md §5.1）：rule_id 必须与 rules/builtin.yaml 的 rules[].id 完全一致。

用法：
    python3 tools/check_compliance.py \
        --builtin rules/builtin.yaml \
        --compliance rules/compliance.yaml

退出码：0 = 通过（可含 warning）；1 = 存在 error。
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

import yaml

CLAUSE_PREFIX = "8.1.4"
CLAUSE_COUNT = 10

errors: list[str] = []
warnings: list[str] = []


def err(msg: str) -> None:
    errors.append(msg)


def warn(msg: str) -> None:
    warnings.append(msg)


def load(path: Path) -> dict:
    if not path.exists():
        err(f"文件不存在: {path}")
        return {}
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        err(f"YAML 解析失败 {path}: {e}")
        return {}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--builtin", default="rules/builtin.yaml")
    ap.add_argument("--compliance", default="rules/compliance.yaml")
    ap.add_argument("--prefix", default=CLAUSE_PREFIX)
    ap.add_argument("--count", type=int, default=CLAUSE_COUNT)
    args = ap.parse_args()

    builtin = load(Path(args.builtin))
    comp = load(Path(args.compliance))
    if errors:
        report()
        return 1

    # ---- schema ----
    if builtin.get("schema") != "rule.v1":
        err(f"builtin schema 应为 rule.v1，实际 {builtin.get('schema')!r}")
    if comp.get("schema") != "compliance.v1":
        err(f"compliance schema 应为 compliance.v1，实际 {comp.get('schema')!r}")

    rule_ids = [r["id"] for r in builtin.get("rules", []) if "id" in r]
    mapping: dict = comp.get("mapping") or {}
    clauses: dict = comp.get("clauses") or {}

    # ---- 规则 id 唯一性 ----
    dup = {i for i in rule_ids if rule_ids.count(i) > 1}
    if dup:
        err(f"builtin 中 rule id 重复: {sorted(dup)}")

    # ---- rule_id 双向对齐 ----
    # 只有 enabled 的规则必须有映射：disabled 的规则不产生 Finding，
    # 不参与合规矩阵，强制要求映射会逼着人给未实现的规则编条款。
    enabled_ids = [r["id"] for r in builtin.get("rules", []) if r.get("enabled", True)]
    disabled_ids = [i for i in rule_ids if i not in enabled_ids]
    map_ids = list(mapping.keys())
    for rid in enabled_ids:
        if rid not in mapping:
            err(f"已启用的规则 {rid} 没有等保映射（报告会标「未映射」）")
    for rid in disabled_ids:
        if rid not in mapping:
            warn(f"规则 {rid} 未启用且无映射 —— 启用前必须补上")
    for rid in map_ids:
        if rid not in rule_ids:
            err(f"映射 {rid} 在 builtin.yaml 中不存在（拼写错误或规则已删除）")

    # ---- params.rule_id 与 id 一致 ----
    # 规则 id 与 checker id 是两回事：多条规则可以复用同一个 checker（log_pattern 就管
    # ssh_root_login 和 sudo_failure 两条），此时 Finding.rule_id 由 params.rule_id 注入。
    # 漏写不会报错 —— 只会让两条规则在报告里都变成 "log_pattern"，等保矩阵按 rule_id
    # 关联时全部落空，去重指纹也会互相覆盖。这类错误只在集成后肉眼可见，必须提前拦。
    checker_count = Counter(r.get("checker") for r in builtin.get("rules", []))
    for rule in builtin.get("rules", []):
        rid = rule.get("id")
        params = rule.get("params") or {}
        got = params.get("rule_id")
        if got is not None and got != rid:
            err(f"规则 {rid} 的 params.rule_id={got!r} 与 id 不一致（Finding 会挂到错误的规则上）")
        elif got is None:
            if checker_count.get(rule.get("checker"), 0) > 1:
                err(
                    f"规则 {rid} 复用 checker={rule.get('checker')!r} 却未写 params.rule_id，"
                    "产出的 Finding 会全部标成 checker 名"
                )
            else:
                warn(f"规则 {rid} 未写 params.rule_id（checker 唯一，不影响判定，建议补齐）")

    # ---- 条款编号连续 ----
    expect = [f"{args.prefix}.{i}" for i in range(1, args.count + 1)]
    for cid in expect:
        if cid not in clauses:
            err(f"条款元数据缺 {cid}")
    for cid in clauses:
        if cid not in expect:
            warn(f"条款 {cid} 不在 {args.prefix}.1~.{args.count} 范围内，确认是否误加")

    # ---- 悬空引用 ----
    for rid, m in mapping.items():
        cl = m.get("clauses") or []
        if not cl:
            err(f"规则 {rid} 的 clauses 为空")
        for cid in cl:
            if cid not in clauses:
                err(f"规则 {rid} 引用了未定义条款 {cid}")
            elif clauses[cid].get("title") is None:
                warn(f"条款 {cid} 缺 title")

    # ---- 覆盖矩阵 ----
    # 区分「已启用」与「预留未启用」：未启用的规则不产生 Finding、不参与合规矩阵，
    # 若与启用规则混在一起计数，报告会把「7 条规则覆盖入侵防范」写出去，
    # 而实际只有 4 条在跑 —— 这是答辩时最容易被追问的地方。
    print(f"\n条款覆盖矩阵（{comp.get('standard')} / {comp.get('level')}）")
    print("-" * 72)
    uncovered: list[str] = []
    reserved_only: list[str] = []
    enabled_set = set(enabled_ids)
    for cid in expect:
        rules = [r for r, m in mapping.items() if cid in (m.get("clauses") or [])]
        title = (clauses.get(cid) or {}).get("title", "?")
        on = [r for r in rules if r in enabled_set]
        off = [r for r in rules if r not in enabled_set]
        if not rules:
            uncovered.append(f"{cid} {title}")
            print(f"{cid}  {title}  ——  0 条  （本期未覆盖）")
            continue
        parts = [f"已启用 {len(on)} 条"]
        if off:
            parts.append(f"预留 {len(off)} 条（{', '.join(off)}）")
        detail = ", ".join(on) if on else "无"
        if not on:
            reserved_only.append(f"{cid} {title}")
        print(f"{cid}  {title}  ——  {' | '.join(parts)}")
        print(f"      已启用: {detail}")

    print("\n规则挂载明细")
    print("-" * 72)
    for rid in rule_ids:
        cl = (mapping.get(rid) or {}).get("clauses") or []
        flag = "" if rid in enabled_set else "  [未启用]"
        print(f"{rid:<28}{len(cl)}  {cl}{flag}")

    total = sum(len((m.get("clauses") or [])) for m in mapping.values())
    print(f"\n规则 {len(rule_ids)} 条（启用 {len(enabled_ids)} / 未启用 {len(disabled_ids)}）"
          f" / 映射 {len(map_ids)} 条 / 条款 {len(clauses)} 个 / 挂载点 {total} 个")
    if reserved_only:
        print(f"注意：{len(reserved_only)} 个控制点仅有预留规则覆盖，规则启用前应视为未覆盖："
              f"{'; '.join(reserved_only)}")
    if uncovered:
        print(f"本期未覆盖 {len(uncovered)} 个控制点：{'; '.join(uncovered)}")

    return report()


def report() -> int:
    if warnings:
        print("\n[WARN]")
        for w in warnings:
            print("  -", w)
    if errors:
        print("\n[ERROR]")
        for e in errors:
            print("  -", e)
        print(f"\n自检未通过：{len(errors)} 个错误")
        return 1
    print("\n自检通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
