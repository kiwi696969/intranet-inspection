"""引擎侧「冷静期抑制」的结论必须进报告（C 侧，2026-11-13 晚补）。

发现过程不是读代码猜的，是在 B 的集成版上**连跑两轮**跑出来的：

```
第1轮：tasks.findings 13 | result.findings 13 | result.suppressed  0 | bundle 11 条
第2轮：tasks.findings 13 | result.findings  0 | result.suppressed 13 | bundle  0 条
```

``RunResult.findings`` 是引擎**去重后**的 ``emitted``；被引擎冷静期压住的结论在
``RunResult.suppressed``。而 ``bundle_from_result()`` 只读 ``findings`` —— 于是守护模式
（默认 5 分钟一轮）从第二轮起，报告会写：

    告警总数 0（高 0 / 中 0 / 低 0 / 信息 0）
    命中规则数 0
    另有 0 条在冷静期内被抑制

**而 13 个问题一个没少。** 这份报告比不写更危险：它把「本轮不重复通知」印成了
「风险消失」。运行 `inspect report` 的运维只看到"0 条"。

这一组用例钉三件事：

1. ``result.suppressed`` 必须进 ``bundle.suppressed``（不进 ``alerts``，不计入告警数）；
2. 「命中规则数」必须含抑制条目 —— 否则第一张表说 0 条、第 4 节列 13 条；
3. 抑制条目**不能**再走一遍 C 侧状态机 —— 引擎已经写过 ``inspect.db``，重算会把
   ``occurrences`` 翻倍、把冷静期窗口自己续期。
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from intranet_inspection.alert import AlertPipeline, bundle_from_result
from intranet_inspection.models import Evidence, Finding, Severity
from intranet_inspection.report import build_context, render_markdown

NOW = datetime(2026, 11, 13, 20, 30, 0, tzinfo=timezone.utc)


def high_finding(rule_id: str, subject: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        level=Severity.HIGH,
        title=f"{subject} 存在问题",
        subject=subject,
        host="demo-host",
        evidence=Evidence(
            locations=[subject], config_ref="rules/builtin.yaml", reproduce=f"cat {subject}"
        ),
    )


def unknown_mode_finding() -> Finding:
    """Windows 上权限位不可信时 checker 产出的 INFO —— 它属于「未判定」，不是命中。"""
    return Finding(
        rule_id="suid_unexpected",
        level=Severity.INFO,
        title="有 1 个路径无法判定权限位，已跳过",
        subject="suid_scan:1 个扫描根",
        host="demo-host",
        evidence=Evidence(locations=["/usr/bin"], config_ref="reader.mode"),
        detail="这些路径本轮**没有**参与判定。",
    )


def task(rule_id: str, count: int, status: str = "ok"):
    """``TaskResult`` 的鸭子类型替身（bundle_from_result 按属性取，不吃 dict）。"""
    return SimpleNamespace(
        rule_id=rule_id, status=status, findings=[None] * count, source="", message=""
    )


def fake_result(findings=(), suppressed=(), tasks=(), coverage=(), checkpoints=()):
    """``RunResult`` 的鸭子类型替身 —— bundle_from_result 只按属性取值。"""
    return SimpleNamespace(
        findings=list(findings),
        suppressed=list(suppressed),
        tasks=list(tasks),
        coverage=list(coverage),
        checkpoints=list(checkpoints),
        unimplemented_tasks=(),
        finished_at=NOW,
        dry_run=True,
    )


# ---------------------------------------------------------------------------
# 一、抑制条目必须进 bundle
# ---------------------------------------------------------------------------


def test_engine_suppressed_findings_reach_bundle() -> None:
    """第二轮：findings 空、suppressed 13 → 报告必须列出这 13 条。"""
    kept = [high_finding("cron_suspicious", f"/etc/cron.d/x{i}") for i in range(3)]
    bundle = bundle_from_result(fake_result(suppressed=kept))

    assert len(bundle.suppressed) == 3
    assert [a.rule_id for a in bundle.suppressed] == ["cron_suspicious"] * 3
    assert all(a.is_suppressed for a in bundle.suppressed)
    assert all(a.suppressed_reason == "engine_cooldown" for a in bundle.suppressed)


def test_suppressed_do_not_enter_alert_counts() -> None:
    """抑制 ≠ 告警数：它们在 alerts 之外，total 仍按告警区算。"""
    bundle = bundle_from_result(
        fake_result(
            findings=[high_finding("ssh_brute_force", "auth.log")],
            suppressed=[high_finding("cron_suspicious", "/etc/cron.d/backdoor")],
        )
    )
    assert bundle.total == 1
    assert bundle.counts()["high"] == 1
    assert len(bundle.suppressed) == 1


# ---------------------------------------------------------------------------
# 二、「命中规则数」不能只看告警区
# ---------------------------------------------------------------------------


def test_rule_count_includes_suppressed_rules() -> None:
    """否则报告头「命中规则数 0」与第 4 节列着的 3 条抑制告警自相矛盾。"""
    bundle = bundle_from_result(
        fake_result(
            suppressed=[
                high_finding("cron_suspicious", "/etc/cron.d/a"),
                high_finding("ssh_root_login", "sshd_config"),
            ]
        )
    )
    assert bundle.total == 0
    assert bundle.rule_ids() == ["cron_suspicious", "ssh_root_login"]


def test_undetermined_rules_are_not_counted_as_hits() -> None:
    """未判定的 INFO 不能算「命中规则」—— 它既不是问题也不是通过。"""
    bundle = bundle_from_result(fake_result(suppressed=[unknown_mode_finding()]))
    assert bundle.rule_ids() == []


# ---------------------------------------------------------------------------
# 三、报告措辞：0 条新增 + N 条抑制，必须点明「问题还在」
# ---------------------------------------------------------------------------


def test_report_warns_when_only_suppressed() -> None:
    bundle = bundle_from_result(
        fake_result(suppressed=[high_finding("cron_suspicious", "/etc/cron.d/backdoor")])
    )
    md = render_markdown(build_context(bundle))

    assert "本轮没有新增告警" in md
    assert "问题仍在" in md
    assert "把这一轮读成「已处理」是错的" in md
    assert "被抑制" in md


def test_report_has_no_such_warning_when_nothing_suppressed() -> None:
    """告警 0 条且抑制 0 条时不能出现这句 —— 那是真的没发现问题。"""
    bundle = bundle_from_result(fake_result())
    md = render_markdown(build_context(bundle))
    assert "本轮没有新增告警" not in md


# ---------------------------------------------------------------------------
# 四、抑制条目不许再走一遍 C 侧状态机
# ---------------------------------------------------------------------------


def test_suppressed_bypass_pipeline_state_machine(tmp_path) -> None:
    """引擎已写过 inspect.db，C 侧再 apply_decision 会把 occurrences 翻倍。"""
    from intranet_inspection.alert import DedupePolicy, JsonStateStore

    finding = high_finding("cron_suspicious", "/etc/cron.d/backdoor")
    pipeline = AlertPipeline(
        dedupe_policy=DedupePolicy(),
        store=JsonStateStore(tmp_path / "alert_state.json"),
    )
    bundle = bundle_from_result(fake_result(suppressed=[finding]), pipeline=pipeline)

    assert len(bundle.suppressed) == 1
    assert bundle.suppressed[0].occurrences == 1
    # 状态库不该被这两条写脏：抑制条目不是"本轮观察到的新记录"
    assert pipeline.store.load() == {}


# ---------------------------------------------------------------------------
# 五、§1.2 覆盖表：全未判定的规则不能写「已执行，命中 N 条」
# ---------------------------------------------------------------------------


def test_coverage_marks_all_undetermined_rule_as_unable_to_judge() -> None:
    """实测现象：表写 `suid_unexpected 已执行 命中 1 条`，0.5 区却说「本轮没有结论」。

    这两句必须只有一句成立。结论全是「未判定」时，verdict 只能是「无法判定」。
    """
    bundle = bundle_from_result(
        fake_result(
            suppressed=[unknown_mode_finding()],
            tasks=[task("suid_unexpected", 1)],
        )
    )
    row = next(r for r in bundle.rule_coverage() if r["rule_id"] == "suid_unexpected")
    assert row["verdict"] == "无法判定"
    assert "未判定" in row["note"]
    assert "不是命中" in row["note"]


def test_coverage_keeps_real_hits_as_executed() -> None:
    """真命中仍然是「已执行」—— 别把整张表推到「无法判定」。"""
    bundle = bundle_from_result(
        fake_result(
            findings=[high_finding("cron_suspicious", "/etc/cron.d/backdoor")],
            tasks=[task("cron_suspicious", 1)],
        )
    )
    row = next(r for r in bundle.rule_coverage() if r["rule_id"] == "cron_suspicious")
    assert row["verdict"] == "已执行"
    assert "命中 1 条" in row["note"]
