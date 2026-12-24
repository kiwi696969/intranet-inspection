"""可重复的本机离线对照实验，不使用现场日志或受检文件。

默认运行内置合成样本（仅用于回归对照）；也可通过 ``evaluate(dataset)`` 或
``inspect evaluate --dataset <json>`` 载入外部标注样本（如获得授权的盲测集）。
两种入口都不读取宿主机的真实受检文件，也不写入受检路径。
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from math import sqrt
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from .checks.baseline import build_baseline, diff_baseline
from .checks.file_integrity import FileIntegrity
from .checks.log_rules import LogPattern, LogPatternParams
from .models import Event
from .reader import FileReader

# 内置 12 条检测规则（与 rules/builtin.yaml 的 id 一致，供覆盖率口径对照）。
BUILTIN_RULES = (
    "ssh_brute_force", "ssh_root_login", "sudo_failure",
    "web_scan_detect", "web_injection", "web_login_bruteforce",
    "suid_unexpected", "file_integrity", "world_writable_sensitive",
    "uid_zero_account", "sshd_weak_config", "cron_suspicious",
)
# 当前内置评测组直接验证的规则：仅 file_integrity 经文件组被实际执行。
COVERED_BUILTIN_RULES = frozenset({"file_integrity"})

# 期望值表示模拟工单是否要求跟进。标签独立于规则输出。
# 时间为产生服务延迟记录的秒数，空元组表示仅有正常心跳。
LOG_CASES = (
    ("正常心跳", (), False),
    ("孤立延迟", (0,), False),
    ("短时抖动已恢复", (0, 12), False),
    ("分散的延迟记录", (0, 120, 250), False),
    ("计划维护期间的延迟", (0, 5, 10), False),
    ("跨分钟正常波动", (0, 31, 61), False),
    ("工单确认持续延迟", (0, 10, 20), True),
    ("工单确认批处理积压", (0, 8, 17, 32), True),
    ("一分钟边界内持续延迟", (0, 30, 60), True),
    ("乱序到达的延迟事件", (45, 10, 25), True),
    ("两次严重延迟已影响服务", (0, 15), True),
    ("连续五次延迟", (3, 6, 9, 12, 15), True),
)
# None 表示样例文件不存在。比较内容，不统计仅有时间戳的变化。
FILE_CASES = (
    ("配置新增", None, b"mode=1", True),
    ("配置删除", b"mode=1", None, True),
    ("同长度内容变化", b"abc", b"abd", True),
    ("追加记录", b"a", b"a\nb", True),
    ("清空内容", b"a", b"", True),
    ("空文件写入", b"", b"abc", True),
    ("空文件保留", b"", b"", False),
    ("同内容重写", b"mode=1", b"mode=1", False),
    ("换行保持", b"a\nb", b"a\nb", False),
    ("二进制内容保持", b"\x00\xff", b"\x00\xff", False),
    ("多行配置保持", b"a=1\nb=2", b"a=1\nb=2", False),
    ("空格保持", b" a ", b" a ", False),
)

_Z = 1.959964  # 95% 正态分位点


def wilson(success: int, total: int, z: float = _Z) -> list[float] | None:
    """二项比例的 Wilson 95% 置信区间；分母为 0 时返回 None。"""
    if total <= 0:
        return None
    p = success / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return [round(max(0.0, centre - half), 6), round(min(1.0, centre + half), 6)]


def metrics(rows: list[dict]) -> dict:
    def ratio(n, d):
        return round(n / d, 6) if d else None

    counts = {key: sum(r["result"] == key for r in rows) for key in ("TP", "FP", "TN", "FN")}
    tp, fp, tn, fn = counts.values()
    return dict(counts, accuracy=ratio(tp + tn, len(rows)), precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn), fpr=ratio(fp, fp + tn), f1=ratio(2 * tp, 2 * tp + fp + fn))


def confidence(rows: list[dict]) -> dict:
    """给召回率、精确率、误报率附 95% Wilson 区间，避免把小样本比例当成精确值。"""
    tp = sum(r["result"] == "TP" for r in rows)
    fp = sum(r["result"] == "FP" for r in rows)
    tn = sum(r["result"] == "TN" for r in rows)
    fn = sum(r["result"] == "FN" for r in rows)
    return {"recall": wilson(tp, tp + fn), "precision": wilson(tp, tp + fp), "fpr": wilson(fp, fp + tn)}


def _record(rows: list[dict], label: str, expected: bool, actual: bool, case_id: str | None = None) -> None:
    result = ("TP" if expected else "FP") if actual else ("FN" if expected else "TN")
    row = dict(label=label, expected=expected, actual=actual, result=result)
    if case_id is not None:
        row["id"] = case_id
    rows.append(row)


def _log_rows(cases) -> list[dict]:
    rows: list[dict] = []
    checker = LogPattern(LogPatternParams(source="service", pattern="DELAY", threshold=3, window_minutes=1))
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for case in cases:
        label, seconds, expected = case[0], case[1], case[2]
        case_id = case[3] if len(case) > 3 else None
        events = [Event(start + timedelta(seconds=t), "service", raw="DELAY" if seconds else "OK",
                        locator=f"sample.log:{i}") for i, t in enumerate(seconds or (0,), 1)]
        ctx = SimpleNamespace(extras={"events_by_source": {"service": events}})
        _record(rows, label, expected, bool(checker.run(ctx)), case_id)
    return rows


def _file_rows(cases) -> list[dict]:
    rows: list[dict] = []
    with TemporaryDirectory(prefix="inspect-eval-") as tmp:
        reader = FileReader(root=tmp)
        for i, case in enumerate(cases):
            label, before, after, expected = case[0], case[1], case[2], case[3]
            case_id = case[4] if len(case) > 4 else None
            folder = Path(tmp) / str(i)
            folder.mkdir()
            file = folder / "sample.ini"
            if before is not None:
                file.write_bytes(before)
            roots = [folder.as_posix()]
            baseline = build_baseline(reader, roots)
            if after is None:
                file.unlink()
            else:
                file.write_bytes(after)
            diff = diff_baseline(baseline, reader, roots, ignore_mtime=True)
            _record(rows, label, expected, bool(FileIntegrity().findings_for(diff)), case_id)
    return rows


def _group_result(name: str, kind: str, rule: str, rows: list[dict]) -> dict:
    return dict(name=name, kind=kind, rule=rule, cases=rows, metrics=metrics(rows),
                ci95=confidence(rows), errors=[r for r in rows if r["expected"] != r["actual"]])


def _parse_external(raw: object) -> list[tuple[str, str, str, list[tuple]]]:
    """解析外部标注样本。格式见 frontend/README.md「外部标注样本」一节。"""
    if not isinstance(raw, dict):
        raise ValueError("标注样本顶层必须是 JSON 对象")
    groups = raw.get("groups")
    if not isinstance(groups, list) or not groups:
        raise ValueError("标注样本缺少非空的 groups 数组")
    parsed = []
    for gi, group in enumerate(groups, 1):
        if not isinstance(group, dict):
            raise ValueError(f"groups[{gi}] 必须是对象")
        kind = group.get("kind")
        name = str(group.get("name") or f"样本组 {gi}")
        cases = group.get("cases")
        if not isinstance(cases, list):
            raise ValueError(f"groups[{gi}].cases 必须是数组")
        if kind == "log_pattern":
            rule = "log_pattern"
            parsed_cases = []
            for ci, case in enumerate(cases, 1):
                if not isinstance(case, dict) or not isinstance(case.get("expected"), bool):
                    raise ValueError(f"{name} 第 {ci} 例缺少布尔 expected")
                seconds = case.get("seconds")
                if not isinstance(seconds, list) or any(not isinstance(x, (int, float)) or x < 0 for x in seconds):
                    raise ValueError(f"{name} 第 {ci} 例 seconds 必须是非负数数组")
                parsed_cases.append((str(case.get("label") or f"#{ci}"), tuple(seconds),
                                     case["expected"], str(case.get("id") or f"g{gi}-c{ci}")))
            parsed.append((name, kind, rule, parsed_cases))
        elif kind == "file_integrity":
            rule = "file_integrity"
            parsed_cases = []
            for ci, case in enumerate(cases, 1):
                if not isinstance(case, dict) or not isinstance(case.get("expected"), bool):
                    raise ValueError(f"{name} 第 {ci} 例缺少布尔 expected")
                before, after = case.get("before"), case.get("after")
                if before is not None and not isinstance(before, str):
                    raise ValueError(f"{name} 第 {ci} 例 before 必须是字符串或 null")
                if after is not None and not isinstance(after, str):
                    raise ValueError(f"{name} 第 {ci} 例 after 必须是字符串或 null")
                parsed_cases.append((str(case.get("label") or f"#{ci}"),
                                     None if before is None else before.encode("utf-8"),
                                     None if after is None else after.encode("utf-8"),
                                     case["expected"], str(case.get("id") or f"g{gi}-c{ci}")))
            parsed.append((name, kind, rule, parsed_cases))
        else:
            raise ValueError(f"{name} 的 kind 仅支持 log_pattern / file_integrity")
    return parsed


def evaluate(dataset: str | Path | None = None) -> dict:
    """运行离线对照实验。

    ``dataset`` 为空时跑内置合成样本（synthetic-v2）；给 JSON 路径时载入外部标注样本
    （external-v1），用于获得授权的真实盲测集，不修改任何被检文件。
    """
    if dataset is None:
        source, version, dataset_name = "synthetic", "synthetic-v2", "内置合成样本"
        defs = [("服务延迟日志", "log_pattern", "log_pattern（通用服务延迟匹配器，非内置 12 规则之一）", LOG_CASES),
                ("文件内容变更", "file_integrity", "file_integrity", FILE_CASES)]
    else:
        path = Path(dataset)
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
        defs = _parse_external(raw)
        source, version = "external", "external-v1"
        dataset_name = str(raw.get("name") or path.name)

    covered = sorted(COVERED_BUILTIN_RULES)
    groups = []
    all_rows: list[dict] = []
    for name, kind, rule, cases in defs:
        rows = _log_rows(cases) if kind == "log_pattern" else _file_rows(cases)
        all_rows.extend(rows)
        groups.append(_group_result(name, kind, rule, rows))
    return {
        "version": version,
        "source": source,
        "dataset": dataset_name,
        "coverage": {
            "builtin_total": len(BUILTIN_RULES),
            "builtin_covered": covered,
            "builtin_uncovered": [r for r in BUILTIN_RULES if r not in COVERED_BUILTIN_RULES],
            "note": "当前评测组只执行通用日志匹配器与文件完整性检查核；12 条内置规则中仅 file_integrity 被直接验证，其余 11 条未纳入盲测。",
        },
        "groups": groups,
        "metrics": metrics(all_rows),
        "ci95": confidence(all_rows),
        "errors": [dict(group=g["name"], **row) for g in groups for row in g["errors"]],
        "limitations": [
            "内置 24 例为合成回归样本，不是独立盲测集，不能外推到生产环境或全部规则。",
            "外部数据集由使用方提供授权与标注，本工具不替使用方生成标签；请将调参样本与最终盲测集分开保存。",
        ],
    }
