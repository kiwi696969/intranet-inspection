"""「未能判定」与结论完整性测试（C 侧，2026-11-12 对接 A/B 的最新口径）。

这一组用例守的是一句话：**"没查到"和"查了没问题"必须长得不一样。**

来源：

- B 2026-11-10：三类 INFO（权限位未知 / shadow 不可读 / 仅 mtime 变化）混在「信息」
  里会被读成"这项检查通过了"，建议单列「未能判定 / 需人工确认」；
- A 2026-11-12：``RunResult.checkpoints[].status == "pending"`` 意味着本轮被打断，
  报告必须写明"结论不完整"，否则"0 条高危"会被读成"没问题"；
- A 2026-11-12（契约 v1.1）：``unreadable`` **按轮聚合**为一条，``missing`` 保持逐条。
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from types import SimpleNamespace

from intranet_inspection.alert import (
    RULE_ID_DATA_SOURCE_MISSING,
    UNREADABLE_SUBJECT,
    AlertPipeline,
    bundle_from_result,
)
from intranet_inspection.alert.models import UNDETERMINED_HINTS, undetermined_reason
from intranet_inspection.models import Evidence, Finding, Severity
from intranet_inspection.reader import (
    STATUS_MISSING,
    STATUS_OK,
    STATUS_UNREADABLE,
    SourceCoverage,
)
from intranet_inspection.report import build_context, render_markdown

NOW = datetime(2026, 11, 12, 22, 0, 0, tzinfo=timezone.utc)


def source_finding(name: str, level: Severity = Severity.INFO, host: str = "web-01") -> Finding:
    """模拟引擎 ``engine.coverage.missing_finding`` 的产出（subject 口径必须一致）。"""
    return Finding(
        rule_id=RULE_ID_DATA_SOURCE_MISSING,
        level=level,
        title=f"日志源 {name} 未读到",
        subject=f"log_source:{name}",
        host=host,
        evidence=Evidence(
            locations=[f"/var/log/{name}.log"],
            reproduce=f"ls -l /var/log/{name}.log",
            config_ref=f"targets.log_sources[{name}].candidates",
        ),
        detail="依赖该日志源的规则本轮结论为空，不代表没有问题",
    )


def unknown_mode_finding() -> Finding:
    """B 的 ``fs_meta._unknown_mode_finding`` 的产出形状（权限位不可信）。"""
    return Finding(
        rule_id="suid_scan",
        level=Severity.INFO,
        title="有 3 个路径无法判定权限位，已跳过",
        subject="/usr/bin",
        host="web-01",
        evidence=Evidence(
            locations=["/usr/bin/passwd"],
            config_ref="reader.mode",
            reproduce="stat -c '%a %n' /usr/bin/passwd",
        ),
        detail="这些路径本轮**没有**参与判定，不要把本轮的『无告警』当成合规结论。",
    )


def shadow_unreadable_finding() -> Finding:
    """``passwd_audit._note`` 的产出形状（子检查没做成）。"""
    return Finding(
        rule_id="uid_zero_account",
        level=Severity.INFO,
        title="子检查未执行",
        subject="/etc/shadow",
        host="web-01",
        evidence=Evidence(
            locations=["/etc/shadow"],
            config_ref="passwd_audit 子检查",
            reproduce="ls -l /etc/shadow",
        ),
        detail="/etc/shadow 不可读，空口令检查未执行；本项结论不完整，报告口径需注明。",
    )


def mtime_only_finding() -> Finding:
    """``file_integrity`` 的「内容未变仅 mtime 变化」—— 这是**真结论**，不是未判定。"""
    return Finding(
        rule_id="file_integrity",
        level=Severity.INFO,
        title="文件内容未变但 mtime 变化：/etc/passwd",
        subject="/etc/passwd",
        host="web-01",
        evidence=Evidence(
            locations=["/etc/passwd"],
            config_ref="mtime 1794490000 -> 1794493000",
            reproduce="stat -c '%y %n' /etc/passwd",
        ),
        detail="哈希与基线一致，仅修改时间不同。",
    )


# ------------------------------------------------------------ unreadable 聚合


def test_two_unreadable_sources_collapse_into_one_medium() -> None:
    """契约 v1.1：``unreadable`` 按轮聚合为一条（逐条会把真正该看的那条淹掉）。"""
    coverages = [
        SourceCoverage(name="auth", path="/var/log/auth.log", status=STATUS_UNREADABLE, reason="无权限"),
        SourceCoverage(name="nginx", path="/var/log/nginx/access.log", status=STATUS_UNREADABLE, reason="无权限"),
    ]
    bundle = AlertPipeline().run([], coverage=coverages, now=NOW)

    unreadable = [a for a in bundle.alerts if a.subject == UNREADABLE_SUBJECT]
    assert len(unreadable) == 1
    assert unreadable[0].severity is Severity.MEDIUM
    assert "2 个日志源" in unreadable[0].title
    # 两个路径都要留证据，否则只报了"有几个读不到"却说不出是哪几个
    assert len(unreadable[0].evidence.locations) == 2


def test_missing_sources_stay_one_per_source() -> None:
    """``missing`` 保持逐条 —— 每个缺失源的处置动作不同（装没装 nginx / 路径配错）。"""
    coverages = [
        SourceCoverage(name="auth", path=None, status=STATUS_MISSING, reason="不存在"),
        SourceCoverage(name="secure", path=None, status=STATUS_MISSING, reason="不存在"),
    ]
    bundle = AlertPipeline().run([], coverage=coverages, now=NOW)
    missing = [a for a in bundle.alerts if a.rule_id == RULE_ID_DATA_SOURCE_MISSING]
    assert len(missing) == 2
    assert all(a.severity is Severity.INFO for a in missing)


def test_engine_findings_are_not_duplicated() -> None:
    """引擎已经产出 ``data_source_missing`` 时，流水线不许再补一条同义告警。"""
    coverages = [SourceCoverage(name="auth", path=None, status=STATUS_MISSING, reason="不存在")]
    bundle = AlertPipeline().run([source_finding("auth")], coverage=coverages, now=NOW)

    assert len([a for a in bundle.alerts if a.rule_id == RULE_ID_DATA_SOURCE_MISSING]) == 1


def test_engine_info_for_unreadable_is_escalated_not_kept() -> None:
    """引擎对 unreadable 也出 info；C 侧要把它提升到 medium 并汇进聚合条。"""
    coverages = [
        SourceCoverage(name="auth", path="/var/log/auth.log", status=STATUS_UNREADABLE, reason="无权限")
    ]
    bundle = AlertPipeline().run(
        [source_finding("auth")], coverage=coverages, now=NOW
    )
    rows = [a for a in bundle.alerts if a.rule_id == RULE_ID_DATA_SOURCE_MISSING]
    assert len(rows) == 1
    assert rows[0].severity is Severity.MEDIUM
    assert "无法读取" in rows[0].title


# ------------------------------------------------------- 未判定条目与告警计数


def test_undetermined_reason_only_matches_non_conclusions() -> None:
    assert undetermined_reason(unknown_mode_finding()) is not None
    assert undetermined_reason(shadow_unreadable_finding()) is not None
    # 真结论（内容未变，只是 mtime 变了）不能被当成"没查"收走
    assert undetermined_reason(mtime_only_finding()) is None


def test_undetermined_info_is_not_counted_as_alert() -> None:
    """B 的核心诉求：未判定条目不占告警额度。"""
    bundle = AlertPipeline().run(
        [unknown_mode_finding(), shadow_unreadable_finding()], now=NOW
    )

    assert bundle.total == 0
    assert sum(bundle.counts().values()) == 0
    # 但它们必须还在（不是被丢掉）
    assert len(bundle.undetermined_alerts()) == 2
    assert bundle.undetermined_total == 2
    # 原始分节统计仍能看出"信息级产出过 2 条"，便于自查
    assert bundle.raw_counts()["info"] == 2


def test_undetermined_items_cover_four_kinds() -> None:
    """四类来源都要能出现在同一区块：数据源 / 检查项 / 断点 / 未实现规则。"""
    coverages = [
        SourceCoverage(name="auth", path=None, status=STATUS_MISSING, reason="不存在"),
        SourceCoverage(name="nginx", path="/var/log/nginx/a.log", status=STATUS_UNREADABLE, reason="无权限"),
        SourceCoverage(name="secure", path="/var/log/secure", status=STATUS_OK),
    ]
    checkpoints = [
        {"rule_id": "file_integrity", "status": "pending", "total": 5, "done": 3},
        {"rule_id": "suid_scan", "status": "completed", "total": 12, "done": 12},
    ]
    bundle = AlertPipeline().run(
        [unknown_mode_finding()],
        coverage=coverages,
        checkpoints=checkpoints,
        unimplemented=["web_injection"],
        now=NOW,
    )

    kinds = {item["kind"] for item in bundle.undetermined_items()}
    assert kinds == {"data_source", "check", "resume", "unimplemented"}

    # completed 的断点不是"未判定"，不许混进来
    resume_rows = [i for i in bundle.undetermined_items() if i["kind"] == "resume"]
    assert [row["object"] for row in resume_rows] == ["file_integrity"]

    # 两类数据源缺口都**已作为告警报出过一次**（unreadable→medium、missing→info），
    # 在本区重复列出只为"一眼看全"，标"已计入"避免被当成漏算
    data_rows = {i["object"]: i for i in bundle.undetermined_items() if i["kind"] == "data_source"}
    assert data_rows["nginx"]["counted"] is True
    assert data_rows["auth"]["counted"] is True
    # 真正不计入告警数的是 check / resume / unimplemented 三类
    assert all(
        item["counted"] is False
        for item in bundle.undetermined_items()
        if item["kind"] in ("check", "resume", "unimplemented")
    )


def test_pending_checkpoint_makes_conclusion_incomplete() -> None:
    """A 2026-11-12：``status=pending`` 必须让报告写明"结论不完整"。"""
    bundle = AlertPipeline().run(
        [],
        checkpoints=[{"rule_id": "file_integrity", "status": "pending", "total": 5, "done": 3}],
        now=NOW,
    )
    assert bundle.conclusion_complete is False
    assert bundle.pending_checkpoints[0]["rule_id"] == "file_integrity"

    text = render_markdown(build_context(bundle))
    assert "本轮结论不完整" in text
    assert "断点已保存 file_integrity" in text


def test_unimplemented_rules_are_reported_as_not_run() -> None:
    bundle = AlertPipeline().run([], unimplemented=["web_injection"], now=NOW)
    assert bundle.conclusion_complete is False

    context = build_context(bundle)
    assert context["meta"]["unimplemented"] == ["web_injection"]
    text = render_markdown(context)
    assert "规则未实现" in text
    # 不能出现"无问题"这类结论句
    assert "本轮结论不完整" in text


# ------------------------------------------------------------- 平台与主机归属


def test_platform_is_recorded_and_explained() -> None:
    """B 2026-11-12：报告要写明运行平台，权限类结论依赖它。"""
    bundle = AlertPipeline().run([unknown_mode_finding()], now=NOW)
    assert bundle.platform  # 自动探测，不会是空串

    context = build_context(bundle)
    assert context["meta"]["platform"] == bundle.platform
    assert context["meta"]["platform_note"]
    text = render_markdown(context)
    assert "运行平台" in text
    assert "平台依赖" in text


def test_non_posix_platform_note_warns_about_permissions() -> None:
    bundle = AlertPipeline().run([], platform="Windows 10", permission_inspectable=False, now=NOW)
    context = build_context(bundle)
    assert context["meta"]["permission_inspectable"] is False
    assert "无法判定" in context["meta"]["platform_note"]


def test_host_comes_from_finding_not_localhost() -> None:
    """``Finding.host`` 自契约 v1.1 稳定存在，Alert 直接转发（不再 getattr 兜底）。"""
    bundle = AlertPipeline().run([source_finding("auth", host="web-02")], now=NOW)
    assert bundle.alerts[0].host == "web-02"


# ------------------------------------------------------- RunResult 适配（鸭子类型）


def test_bundle_from_result_adapts_run_result() -> None:
    """C 的报告层能直接吃 A 的 ``RunResult``，且不 import engine（层次不能倒）。"""
    result = SimpleNamespace(
        findings=[unknown_mode_finding()],
        coverage=[SourceCoverage(name="auth", path=None, status=STATUS_MISSING, reason="不存在")],
        checkpoints=[{"rule_id": "file_integrity", "status": "pending", "total": 4, "done": 2}],
        unimplemented_tasks=[SimpleNamespace(rule_id="web_injection")],
        finished_at=NOW,
        dry_run=False,
    )
    bundle = bundle_from_result(result)

    assert bundle.dry_run is False
    assert bundle.generated_at == NOW
    assert bundle.unimplemented == ("web_injection",)
    assert bundle.pending_checkpoints[0]["rule_id"] == "file_integrity"
    assert bundle.conclusion_complete is False
    assert bundle.total == 1  # missing 那条 —— 未判定的 suid_scan 不计数


def test_bundle_from_result_tolerates_missing_attributes() -> None:
    """旧 ``RunResult`` 没有 checkpoints 不该让报告直接崩。"""
    result = SimpleNamespace(findings=[], coverage=(), finished_at=NOW)
    bundle = bundle_from_result(result)
    assert bundle.checkpoints == ()
    assert bundle.unimplemented == ()
    assert bundle.conclusion_complete is True


# ---------------------------------------------------------------------------
# A 2026-11-13：checkpoints[].status 有三种（pending / resumed / completed），
# 报告必须**一支一句**，不能把 resumed 当被打断、也不能把 pending 当跑完。
# ---------------------------------------------------------------------------


def test_resumed_checkpoint_is_complete_and_reports_savings() -> None:
    """``resumed`` 是「续上了并跑完」，只说省了多少，不许自称结论不完整。"""
    bundle = AlertPipeline().run(
        [],
        checkpoints=[
            {
                "rule_id": "file_integrity",
                "status": "resumed",
                "total": 5,
                "done": 5,
                "reused_hashes": 4,
                "new_hashes": 1,
                "resumed": True,
            }
        ],
        now=NOW,
    )

    # 跑完了 → 不是未判定项、结论完整
    assert bundle.pending_checkpoints == []
    assert bundle.conclusion_complete is True
    assert render_markdown(build_context(bundle)).find("本轮结论不完整") == -1

    text = render_markdown(build_context(bundle))
    assert "复用上次已算的 4 个哈希" in text
    assert "本轮只算 1 个" in text


def test_pending_wins_over_resumed_flag() -> None:
    """``resumed: true`` + ``status: pending`` → 仍按"结论不完整"报。

    这是 A 22:10 样例里的真实组合：续上了，但这一轮又被中断。若按"任一信号亮起即算
    跑完"，没跑完的那部分会被读成"查了没问题" —— 正是这一整组用例要防的事。
    """
    bundle = AlertPipeline().run(
        [],
        checkpoints=[
            {
                "rule_id": "file_integrity",
                "status": "pending",
                "total": 5,
                "done": 3,
                "reused_hashes": 1,
                "new_hashes": 0,
                "resumed": True,
            }
        ],
        now=NOW,
    )

    assert bundle.conclusion_complete is False
    text = render_markdown(build_context(bundle))
    assert "本轮算到 3/5 个文件" in text
    assert "结论不完整" in text
    # 不能因为 resumed=true 就只说"省了多少"
    assert "复用上次已算的 1 个哈希" not in text


def test_completedWithout_reuse_only_reports_file_count() -> None:
    """``completed`` 且无复用：只报文件数，不编造"省了多少"。"""
    bundle = AlertPipeline().run(
        [],
        checkpoints=[
            {"rule_id": "file_integrity", "status": "completed", "total": 7, "done": 7}
        ],
        now=NOW,
    )
    text = render_markdown(build_context(bundle))
    assert "算完 7 个文件" in text
    assert "复用" not in text


def test_mode_hint_does_not_pin_snapshot_manifest_version() -> None:
    """未判定的处置建议里不许钉死快照清单版本号。

    2026-11-14：B 把清单从 v2 推到 v3（目录条目录进清单），而这里原文写的是
    「离线回放请用清单 v2」—— 照着做的人会去找一份 v2 快照，其实 v3 才录得全。
    版本号写进用户可见文案就是"上游一升级就变成错指导"，改说"v2 及以后"。
    """
    hint = UNDETERMINED_HINTS["mode"]
    assert "v2 及以后" in hint
    # 不许出现「清单 vN」这种钉死版本的说法（「v2 及以后」是区间，不是钉死）
    assert not re.search(r"清单 ?v\d", hint)


def test_every_undetermined_hint_says_what_to_do_next() -> None:
    """每条未判定建议都得有"下一步"，不能只说"未判定"。

    报告里给出原因却不给动作，读者只知道"没查"，不知道要去找谁 ——
    这正是「未覆盖只写原因等于承认缺项」的同一条要求，只是换到未判定项上。
    """
    assert set(UNDETERMINED_HINTS) == {"mode", "subcheck", "resume", "unimplemented"}
    for key, hint in UNDETERMINED_HINTS.items():
        assert len(hint) >= 10, f"{key} 的建议太短，等于没说下一步：{hint!r}"


def test_mode_hint_says_windows_snapshot_has_no_posix_mode() -> None:
    """未判定的处置建议必须写明：Windows 采集的快照换清单版本也复核不了。

    2026-11-14 晚 B 把目录条目录进清单 v3，说法升级成"回放能复核目录权限"。实测不是：

    - ``FileReader._platform_mode()`` 在 Windows 上对**任何**路径都返回 0
      （Windows 的 ``st_mode`` 是合成值 0o666 / 目录恒 0o777，照抄会把每个文件
      都说成"全局可写"，所以宁可报"未知"）；
    - 于是 ``create_snapshot`` 在 Windows 上写出来的清单，mode 全是 0，**清单是不是 v3 都一样**。

    后果：运维照着「换新清单就能复核」去做，重采一遍还是同一条 INFO，以为工具坏了。
    这类文案的坑在于它"上一版是对的"，改上上游之后才变成错指导 —— 跟清单 v2 那条同源。
    """
    hint = UNDETERMINED_HINTS["mode"]
    assert "Windows" in hint
    # 判据不是"出现 Windows 三个字"，而是它给出了别的出路（平台 / 采集位置）
    assert "目标机" in hint


def test_windows_snapshot_mode_is_zero_so_replay_cannot_judge(tmp_path) -> None:
    """从采集侧坐实上一条：Windows 上采出来的清单，v3 + 目录条目，mode 依然是 0。

    这条不测报告文案，测的是"文案为什么必须那么写"的**事实来源**。
    在 Linux 上跑时它会自然变成"目录 mode 非 0"，所以用平台分支断言，
    而不是把 0 钉死 —— 钉死等于让这条用例只能在 Windows 上活。
    """
    import os

    from intranet_inspection.reader.file_reader import FileReader, _POSIX_PERMISSION_BITS
    from intranet_inspection.reader.snapshot import create_snapshot

    target = tmp_path / "etc"
    (target / "cron.d").mkdir(parents=True)
    (target / "cron.d" / "backdoor").write_text("x\n", encoding="utf-8")

    manifest = create_snapshot(FileReader(), [str(target)], str(tmp_path / "snap"))

    dir_entries = [e for e in manifest.entries.values() if e.kind == "dir"]
    assert dir_entries, "请求的是目录，清单里必须有 kind=dir 条目（v3 的意义就在这）"

    for entry in dir_entries:
        if _POSIX_PERMISSION_BITS:
            assert entry.mode != 0, "POSIX 平台采集必须带真实 mode"
        else:
            assert entry.mode == 0, "非 POSIX 平台采集的 mode 必须是 0（未知），不能编一个合成值"
    assert os.name  # 用一下，避免 lint 报"只 import 没使用"
