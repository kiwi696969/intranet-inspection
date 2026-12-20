#!/usr/bin/env python3
"""靶场评分：按 ground_truth.yaml 与实际巡检结论算检出率 / 误报率（AC-2 / AC-3）。

口径（写在前面，避免"数字好看但定义说不清"）：

- 一条 ground truth 有条 ``expected_rule`` 才算"可检出"的植入缺陷（进检出率分母）。
  没有 ``expected_rule`` 的条目不进分母，单独列在 ``unmapped`` 里 —— 它们是
  "产品当前没有规则能判"的已知缺口，不能假装不存在。
- **命中**：实际告警里存在一条 ``rule_id == expected_rule``，且当条目给了 ``match`` 时，
  该告警的 subject/title/detail/证据位置里包含这个子串。
- **误报**：实际告警里没有任何 ground truth 条目命中它。
  误报率 = 误报告警数 / 告警总数（告警总数为 0 时记 0）。
- 结论从状态库 `run_snapshot` 读（与 `inspect report` 回放同源），不另算一遍。

用法：
    python scripts/eval_lab.py --db /path/inspect.db --truth /path/ground_truth.yaml
    python scripts/eval_lab.py --db ... --truth ... --run <run_id> --json
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

AC_MIN_DETECTION = 0.90
AC_MAX_FALSE_POSITIVE = 0.10


def _haystack(finding: Mapping[str, Any]) -> str:
    evidence = finding.get("evidence") or {}
    parts = [
        finding.get("subject"),
        finding.get("title"),
        finding.get("detail"),
        " ".join(str(x) for x in evidence.get("locations") or []),
        " ".join(str(x) for x in evidence.get("raw_lines") or []),
    ]
    return " ".join(str(p) for p in parts if p)


def evaluate(
    findings: Sequence[Mapping[str, Any]],
    truth: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """纯函数：给实际告警与 ground truth，返回统计结果（好测，不碰数据库）。"""
    missed: list[dict[str, Any]] = []
    unmapped: list[dict[str, Any]] = []
    mapped = 0
    matched_entries = 0
    matched_finding_ids: set[int] = set()

    for entry in truth:
        if not isinstance(entry, Mapping):
            raise ValueError("ground truth 每条必须是映射")
        rule = str(entry.get("expected_rule") or "").strip()
        needle = str(entry.get("match") or "").strip()
        gid = str(entry.get("id") or "?")
        if not rule:
            unmapped.append({"id": gid, "defect": entry.get("defect"), "reason": "no_rule"})
            continue
        mapped += 1
        hits = [
            index
            for index, finding in enumerate(findings)
            if str(finding.get("rule_id") or "") == rule
            and (not needle or needle in _haystack(finding))
        ]
        if not hits:
            missed.append({"id": gid, "expected_rule": rule, "match": needle})
        else:
            matched_entries += 1
            matched_finding_ids.update(hits)

    total_findings = len(findings)
    true_positives = len(matched_finding_ids)
    false_positives = [
        {
            "rule_id": f.get("rule_id"),
            "subject": f.get("subject"),
            "level": f.get("level"),
        }
        for index, f in enumerate(findings)
        if index not in matched_finding_ids
    ]
    detection_rate = (matched_entries / mapped) if mapped else 0.0
    fp_rate = (len(false_positives) / total_findings) if total_findings else 0.0
    return {
        "planted_mapped": mapped,
        "detected": matched_entries,
        "detection_rate": round(detection_rate, 4),
        "total_findings": total_findings,
        "true_positive_findings": true_positives,
        "false_positive_findings": len(false_positives),
        "false_positive_rate": round(fp_rate, 4),
        "missed": missed,
        "unmapped": unmapped,
        "false_positives": false_positives,
    }


def load_truth(path: str | Path) -> list[Mapping[str, Any]]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError("ground truth 顶层必须是列表（docs/lab.md §6.1）")
    return data


def load_latest_findings(db_path: str | Path, run_id: str | None = None) -> tuple[str, list[dict]]:
    """从状态库读某轮（默认最近一轮）的 findings；没有快照直接报错，不返回空列表。"""
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"状态库不存在：{path}")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        if run_id:
            row = conn.execute(
                "SELECT run_id, payload_json FROM run_snapshot WHERE run_id = ?", (run_id,)
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT run_id, payload_json FROM run_snapshot "
                "ORDER BY created_at DESC, run_id DESC LIMIT 1"
            ).fetchone()
    finally:
        conn.close()
    if row is None:
        raise LookupError(
            f"状态库里没有{'指定 ' + run_id if run_id else '任何'}轮快照：先跑一轮 inspect run"
        )
    payload = json.loads(row["payload_json"])
    return str(row["run_id"]), list(payload.get("findings") or [])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="靶场评分：检出率 / 误报率（AC-2 / AC-3）")
    parser.add_argument("--db", required=True, help="状态库路径（cache.db_path）")
    parser.add_argument("--truth", required=True, help="ground_truth.yaml 路径")
    parser.add_argument("--run", default=None, help="指定 run_id；默认最近一轮")
    parser.add_argument("--json", action="store_true", help="输出 JSON（脚本消费）")
    parser.add_argument("--min-detection", type=float, default=AC_MIN_DETECTION)
    parser.add_argument("--max-fp", type=float, default=AC_MAX_FALSE_POSITIVE)
    args = parser.parse_args(argv)

    try:
        truth = load_truth(args.truth)
        run_id, findings = load_latest_findings(args.db, args.run)
        report = evaluate(findings, truth)
    except (OSError, ValueError, LookupError, sqlite3.Error, yaml.YAMLError) as exc:
        print(f"评分失败：{exc}", file=sys.stderr)
        return 2

    passed = (
        report["detection_rate"] >= args.min_detection
        and report["false_positive_rate"] <= args.max_fp
    )
    report["run_id"] = run_id
    report["passed"] = passed
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"run_id                {run_id}")
        print(
            f"检出率                {report['detected']}/{report['planted_mapped']} = "
            f"{report['detection_rate']:.0%}（AC-2 要求 ≥{args.min_detection:.0%}）"
        )
        print(
            f"误报率                {report['false_positive_findings']}/{report['total_findings']} = "
            f"{report['false_positive_rate']:.0%}（AC-3 要求 ≤{args.max_fp:.0%}）"
        )
        if report["missed"]:
            print("未命中：")
            for row in report["missed"]:
                print(f"  - {row['id']} 期望 {row['expected_rule']}  match={row['match']!r}")
        if report["false_positives"]:
            print("误报告警：")
            for row in report["false_positives"]:
                print(f"  - {row['rule_id']} / {row['subject']}")
        if report["unmapped"]:
            print(f"无规则可判（不进分母，{len(report['unmapped'])} 条）：")
            for row in report["unmapped"]:
                print(f"  - {row['id']} {row.get('defect')}")
        print("判定                  " + ("PASS" if passed else "FAIL"))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
