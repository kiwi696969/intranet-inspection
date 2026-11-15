"""「被抑制」与「未判定」必须分开算 —— 两个数在同一轮里不许打架（C 侧，2026-11-14）。

上一轮把 ``RunResult.suppressed`` 接进报告时，只做了"透传"，没做"分拣"。
在 B 的集成版上连跑两轮，第二轮报告同时印着这两句：

    告警总数    0（高 0 / 中 0 / 低 0 / 信息 0）
    另有 13 条在冷静期内被抑制          ← 第 4 节，13 行明细
    未判定项    2（不计入告警数，见 0.5 节）

13 里有 2 条是「权限位不可信，本轮未判定」（``suid_unexpected`` /
``world_writable_sensitive`` 在 Windows 上的 INFO 结论）。它们第一轮走 0.5 区、
不占告警额度；第二轮被引擎塞进 ``suppressed``，就被原样当成"被抑制的告警"又列了一遍 ——
同一件事在一份报告里出现两次，一处说"不计入"，另一处把它算进了 13。

**这类错误不会让任何用例变红**，除非专门有一条用例拿「两个数」互相校验。
所以这个文件钉的是口径，不是实现：

1. ``suppressed_count`` 排除未判定，与 ``active()`` 对称；
2. ``undetermined_alerts()`` 两个来源都看（第一轮在 alerts、第二轮在 suppressed）；
3. 报告第 4 节的条数与表格行数必须相等，且不含未判定条目；
4. 引擎冷却压住的条目次数给下界「≥2」，不印 1（印 1 会被读成"第一次出现"）。
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from intranet_inspection.alert import bundle_from_result
from intranet_inspection.alert.models import AlertBundle
from intranet_inspection.models import Evidence, Finding, Severity
from intranet_inspection.report import build_context, render_markdown
from intranet_inspection.report.generator import alert_view

NOW = datetime(2026, 11, 14, 12, 0, 0, tzinfo=timezone.utc)


# --------------------------------------------------------------------- 构造
def real_finding(rule_id: str, subject: str, level: Severity = Severity.HIGH) -> Finding:
    """真命中：有结论、要通知。"""
    return Finding(
        rule_id=rule_id,
        level=level,
        title=f"{subject} 存在问题",
        subject=subject,
        host="demo-host",
        evidence=Evidence(
            locations=[subject],
            config_ref="rules/builtin.yaml",
            reproduce=f"cat {subject}",
        ),
    )


def undetermined_finding(rule_id: str, subject: str) -> Finding:
    """跑到了但没判出来（权限位不可信）—— 属于 0.5 区，不占告警额度。"""
    return Finding(
        rule_id=rule_id,
        level=Severity.INFO,
        title="有 1 个路径无法判定权限位，已跳过",
        subject=subject,
        host="demo-host",
        evidence=Evidence(locations=["/usr/bin"], config_ref="reader.mode"),
        detail="这些路径本轮**没有**参与判定。",
    )


def task(rule_id: str, count: int, status: str = "ok") -> SimpleNamespace:
    return SimpleNamespace(
        rule_id=rule_id, status=status, findings=[None] * count, source="", message=""
    )


def fake_result(*, findings=(), suppressed=(), tasks=()):
    return SimpleNamespace(
        findings=list(findings),
        suppressed=list(suppressed),
        tasks=list(tasks),
        coverage=(),
        checkpoints=(),
        unimplemented_tasks=(),
        finished_at=NOW,
        dry_run=True,
    )


def second_round_bundle() -> AlertBundle:
    """第二轮的样子：真结论全被引擎冷却压住，其中混着 2 条未判定。"""
    return bundle_from_result(
        fake_result(
            findings=(),
            suppressed=(
                real_finding("cron_suspicious", "/etc/cron.d/backdoor"),
                real_finding("uid_zero_account", "backdoor"),
                real_finding("web_injection", "192.168.96.129", Severity.MEDIUM),
                undetermined_finding("suid_unexpected", "suid_scan:1 个扫描根"),
                undetermined_finding("world_writable_sensitive", "perm_scan:3 个目标路径"),
            ),
            tasks=(
                task("cron_suspicious", 1),
                task("uid_zero_account", 1),
                task("web_injection", 1),
                task("suid_unexpected", 1),
                task("world_writable_sensitive", 1),
            ),
        )
    )


# ----------------------------------------------------------- 计数口径（3 条）
def test_suppressed_count_excludes_undetermined() -> None:
    bundle = second_round_bundle()
    assert len(bundle.suppressed) == 5          # 引擎给的原始 5 条都留着
    assert bundle.suppressed_count == 3         # 计入「被抑制」的只有 3 条真结论
    assert len(bundle.suppressed_active()) == 3


def test_real_alert_count_unaffected() -> None:
    """第二轮告警数是 0（全被压住），但「问题仍在」的数是 3，不是 5。"""
    bundle = second_round_bundle()
    assert bundle.total == 0
    assert bundle.suppressed_count == 3


def test_to_dict_suppressed_excludes_undetermined() -> None:
    """JSON 归档也得是同一口径，否则报告说 3 条、导出说 5 条。"""
    payload = second_round_bundle().to_dict()
    assert len(payload["suppressed"]) == 3
    assert all("无法判定" not in row["title"] for row in payload["suppressed"])
    # 未判定条目不能凭空消失：它们要出现在 undetermined_alerts 里
    assert len(payload["undetermined_alerts"]) == 2


# ------------------------------------------------------- 未判定来源（2 条）
def test_undetermined_alerts_reads_both_sources() -> None:
    bundle = second_round_bundle()
    assert bundle.alerts == []                  # 第二轮 alerts 是空的
    assert len(bundle.undetermined_alerts()) == 2   # 但仍要看得到那 2 项


def test_conclusion_complete_false_in_second_round() -> None:
    """第二轮「结论完整」必须仍是「否」—— 未判定没因为换了个列表就变成完整。"""
    bundle = second_round_bundle()
    assert bundle.conclusion_complete is False
    assert bundle.undetermined_total == 2


# --------------------------------------------------------- 报告渲染（3 条）
def test_report_section4_count_matches_rows() -> None:
    bundle = second_round_bundle()
    md = render_markdown(build_context(bundle))

    assert "3 条在冷静期内被抑制" in md
    assert "5 条在冷静期内被抑制" not in md
    # 第 4 节的正文句与表头之间那一段，条数必须与表格行数一致
    section4 = md.split("## 4. 被抑制的告警", 1)[1].split("## 5.", 1)[0]
    assert section4.count("\n| cron_suspicious |") == 1
    assert section4.count("\n| suid_unexpected |") == 0
    assert section4.count("\n| world_writable_sensitive |") == 0


def test_report_undetermined_still_listed_once() -> None:
    """未判定条目从第 4 节拿掉之后，0.5 区必须还在 —— 不能两边都没有。"""
    bundle = second_round_bundle()
    md = render_markdown(build_context(bundle))
    section05 = md.split("## 0.5", 1)[1].split("## 1.", 1)[0]
    assert "suid_unexpected" in section05
    assert "world_writable_sensitive" in section05


def test_report_occurrences_label_for_engine_cooldown() -> None:
    """引擎冷却压住的条目次数给下界，不印 1。"""
    bundle = second_round_bundle()
    view = alert_view(bundle.suppressed_active()[0])
    assert view["occurrences_label"] == "≥2"

    md = render_markdown(build_context(bundle))
    assert "| ≥2 |" in md


def test_occurrences_label_keeps_real_number_for_c_side_cooldown() -> None:
    """C 侧冷静期的次数是准的，不能被一起改成「≥2」。"""
    finding = real_finding("ssh_brute_force", "192.168.96.1")
    first = bundle_from_result(fake_result(findings=(finding,)))
    view = alert_view(first.active()[0])
    assert view["occurrences_label"] == "1"
