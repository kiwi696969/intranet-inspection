"""可重复的本机离线对照实验，不使用现场日志或受检文件。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from .checks.baseline import build_baseline, diff_baseline
from .checks.file_integrity import FileIntegrity
from .checks.log_rules import LogPattern, LogPatternParams
from .models import Event
from .reader import FileReader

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


def metrics(rows: list[dict]) -> dict:
    def ratio(n, d):
        return round(n / d, 6) if d else None

    counts = {key: sum(r["result"] == key for r in rows) for key in ("TP", "FP", "TN", "FN")}
    tp, fp, tn, fn = counts.values()
    return dict(counts, accuracy=ratio(tp + tn, len(rows)), precision=ratio(tp, tp + fp),
                recall=ratio(tp, tp + fn), fpr=ratio(fp, fp + tn), f1=ratio(2 * tp, 2 * tp + fp + fn))


def evaluate() -> dict:
    groups = []
    logs = []
    files = []

    def record(rows, label, expected, actual):
        result = ("TP" if expected else "FP") if actual else ("FN" if expected else "TN")
        rows.append(dict(label=label, expected=expected, actual=actual, result=result))

    checker = LogPattern(LogPatternParams(source="service", pattern="DELAY", threshold=3, window_minutes=1))
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    for label, seconds, expected in LOG_CASES:
        events = [Event(start + timedelta(seconds=t), "service", raw="DELAY" if seconds else "OK",
                        locator=f"sample.log:{i}") for i, t in enumerate(seconds or (0,), 1)]
        ctx = SimpleNamespace(extras={"events_by_source": {"service": events}})
        record(logs, label, expected, bool(checker.run(ctx)))

    with TemporaryDirectory(prefix="inspect-eval-") as tmp:
        reader = FileReader(root=tmp)
        for i, (label, before, after, expected) in enumerate(FILE_CASES):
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
            record(files, label, expected, bool(FileIntegrity().findings_for(diff)))

    for name, rows in (("服务延迟日志", logs), ("文件内容变更", files)):
        groups.append(dict(name=name, cases=rows, metrics=metrics(rows)))
    return {"version": "synthetic-v1", "groups": groups, "metrics": metrics(logs + files)}
