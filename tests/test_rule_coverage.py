"""检查项覆盖（报告 §1.2）—— 把「0 条」的三种来源分开。

契约 §5.4 要求「读不到的日志」与「读到但没问题」一眼可分，那是**日志源**维度。
同一件事在**检查项**维度上同样成立，而且更隐蔽 —— 报告头写着「命中规则数 10」，
启用的却有 12 条，剩下 2 条是 0 条，而 0 条有三种来源：

* 跑了、没命中            → 查了，没问题
* 依赖的日志源没读到      → 没查成
* ``file_integrity`` 没基线 → 没查成

三者在告警区里长得一模一样。A 2026-11-13 反复强调这一条，故补这张表。
"""

from __future__ import annotations

from datetime import datetime, timezone

from intranet_inspection.alert import AlertPipeline
from intranet_inspection.reader import (
    STATUS_MISSING,
    STATUS_OK,
    STATUS_UNREADABLE,
    SourceCoverage,
)
from intranet_inspection.report import build_context, render_markdown

NOW = datetime(2026, 11, 13, 18, 30, 0, tzinfo=timezone.utc)


def run_with(runs, coverage=(), checkpoints=()):
    return AlertPipeline().run(
        [],
        coverage=coverage,
        checkpoints=checkpoints,
        rule_runs=runs,
        now=NOW,
    )


def row_of(bundle, rule_id):
    return next(r for r in bundle.rule_coverage() if r["rule_id"] == rule_id)


def run(rule_id: str, count: int = 0, source: str = "", status: str = "ok", message: str = ""):
    return {"rule_id": rule_id, "count": count, "source": source, "status": status, "message": message}


# ---------------------------------------------------------------------------
# 三种 0 条
# ---------------------------------------------------------------------------


def test_zero_hits_with_readable_source_is_clean() -> None:
    """0 条 + 日志读到了 → 「查了，没问题」。这是唯一可以叫干净的那种。"""
    bundle = run_with(
        [run("ssh_brute_force", source="auth")],
        coverage=[SourceCoverage(name="auth", path="/var/log/auth.log", status=STATUS_OK)],
    )
    row = row_of(bundle, "ssh_brute_force")
    assert row["verdict"] == "已执行"
    assert "没问题" in row["note"]


def test_zero_hits_with_missing_source_is_not_clean() -> None:
    """0 条 + 依赖的日志源没读到 → 「未查到」，**不许**落进「已执行」。

    这条最容易漏：规则确实跑了、确实返回 0 条，引擎侧一切正常，
    但"跑了"和"查到了"是两件事。
    """
    bundle = run_with(
        [run("ssh_brute_force", source="auth")],
        coverage=[SourceCoverage(name="auth", path=None, status=STATUS_MISSING, reason="不存在")],
    )
    row = row_of(bundle, "ssh_brute_force")
    assert row["verdict"] == "未查到"
    assert "auth" in row["note"]
    assert "0 条不等于没问题" in row["note"]


def test_zero_hits_with_unreadable_source_is_not_clean() -> None:
    """``unreadable`` 与 ``missing`` 是两种"没查到"，都不许读成干净。"""
    bundle = run_with(
        [run("sudo_failure", source="auth")],
        coverage=[
            SourceCoverage(name="auth", path="/var/log/auth.log", status=STATUS_UNREADABLE, reason="权限不足")
        ],
    )
    assert row_of(bundle, "sudo_failure")["verdict"] == "未查到"


def test_file_integrity_without_checkpoint_is_undecidable() -> None:
    """``file_integrity`` 0 条且无任何哈希断点 → 「无法判定」。

    引擎侧不注入 ``baseline_path`` 时它恒为 0 条，与"文件真的没被改"外观相同。
    这是本轮最该被报告说出来的一条（A 从 11-08 提到今天）。
    """
    bundle = run_with([run("file_integrity")])
    row = row_of(bundle, "file_integrity")
    assert row["verdict"] == "无法判定"
    assert "基线" in row["note"]


def test_file_integrity_with_completed_checkpoint_is_clean() -> None:
    """有哈希断点且跑完 → 0 条是真没有差异，不许再报「无法判定」（否则天天误报）。"""
    bundle = run_with(
        [run("file_integrity")],
        checkpoints=[{"rule_id": "file_integrity", "status": "completed", "total": 5, "done": 5}],
    )
    assert row_of(bundle, "file_integrity")["verdict"] == "已执行"


# ---------------------------------------------------------------------------
# 没跑起来的那几种
# ---------------------------------------------------------------------------


def test_failed_rule_is_marked_not_executed() -> None:
    """引擎报 timeout / error → 「未执行」，原因照抄引擎给的 message。"""
    bundle = run_with([run("file_integrity", status="timeout", message="超过 60s")])
    row = row_of(bundle, "file_integrity")
    assert row["verdict"] == "未执行"
    assert row["note"] == "超过 60s"


def test_unimplemented_rule_is_marked_not_executed() -> None:
    bundle = run_with([run("web_scan_detect", status="unimplemented", message="无 checker")])
    assert row_of(bundle, "web_scan_detect")["verdict"] == "未执行"


def test_rule_with_hits_is_always_executed() -> None:
    """有结论就是执行过了，哪怕它依赖的源后来读不到 —— 结论已经拿到了。"""
    bundle = run_with(
        [run("ssh_brute_force", count=3, source="auth")],
        coverage=[SourceCoverage(name="auth", path=None, status=STATUS_MISSING)],
    )
    row = row_of(bundle, "ssh_brute_force")
    assert row["verdict"] == "已执行"
    assert row["count"] == 3


def test_compensated_findings_count_matches_report_body() -> None:
    """引擎侧 0 条、但报告里实际有 N 条 → 表里必须是 N，不能是 0。

    这不是假想：``tools/c_acceptance.py`` 由于引擎没注入 ``baseline_path``，
    会在引擎之后自己补一批 ``file_integrity`` 结论。若这张表只数 ``task.findings``，
    就会出现「§1.2 说 file_integrity 0 条、§2 却列了 3 条」—— 同一份报告自相矛盾，
    答辩时一眼就被看穿。
    """
    from intranet_inspection.models import Evidence, Finding, Severity

    def hash_finding(n: int) -> Finding:
        return Finding(
            rule_id="file_integrity",
            level=Severity.MEDIUM,
            title=f"基线外新增文件：/etc/cron.d/x{n}",
            subject=f"/etc/cron.d/x{n}",
            evidence=Evidence(
                raw_lines=[f"backdoor{n}"],
                locations=[f"/etc/cron.d/x{n}:1"],
                reproduce=f"ls -l /etc/cron.d/x{n}",
            ),
        )

    bundle = AlertPipeline().run(
        [hash_finding(1), hash_finding(2), hash_finding(3)],
        rule_runs=[run("file_integrity", count=0)],  # 引擎侧确实是 0 条
        checkpoints=[{"rule_id": "file_integrity", "status": "completed", "total": 3, "done": 3}],
        now=NOW,
    )

    row = row_of(bundle, "file_integrity")
    assert row["count"] == 3, "表里的结论数必须与正文一致"
    assert row["verdict"] == "已执行"
    # 正文里确实有 3 条，表说 3 条，两边对得上
    assert len([a for a in bundle.alerts if a.rule_id == "file_integrity"]) == 3


# ---------------------------------------------------------------------------
# 报告渲染
# ---------------------------------------------------------------------------


def test_report_renders_rule_coverage_and_names_unresolved() -> None:
    """报告正文要出这张表，并**点名**没有取得结论的规则。"""
    bundle = run_with(
        [
            run("ssh_brute_force", count=2, source="auth"),
            run("sudo_failure", source="auth"),
            run("file_integrity"),
        ],
        coverage=[SourceCoverage(name="auth", path=None, status=STATUS_MISSING)],
    )
    text = render_markdown(build_context(bundle))

    assert "1.2 检查项覆盖" in text
    # 「启用 3 条、1 条有结论」这句要在，否则读者不知道 0 条有几个
    assert "本轮启用 **3** 条规则" in text
    # 两条没取得结论的被点名
    assert "2 条没有取得结论" in text
    assert "`sudo_failure`" in text
    assert "`file_integrity`" in text
    # 有结论的那条不能出现在「没取得结论」里
    assert "ssh_brute_force`、`file_integrity" not in text


def test_report_omits_section_when_no_rule_runs() -> None:
    """老调用（没传 ``rule_runs``）不能凭空造一节，也不能崩。"""
    bundle = AlertPipeline().run([], now=NOW)
    text = render_markdown(build_context(bundle))
    assert "检查项覆盖" not in text
