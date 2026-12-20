"""报告层测试：四件事必须出现在报告里，且排版不许挤成一行。

为什么专门测"排版"：Markdown 列表与代码块对换行极敏感，Jinja2 的 ``trim_blocks``
会把 ``{% for %}`` 后面的换行吃掉，曾经把 ``- 位置：…- 复现命令：…`` 拼成一行 ——
内容都在，但复制复现命令时会带上半句话，运维照着执行必然失败。
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import pytest
from jinja2 import Environment

from intranet_inspection.alert import RULE_ID_DATA_SOURCE_MISSING, AlertPipeline
from intranet_inspection.compliance import build_matrix, load_compliance
from intranet_inspection.models import Evidence, Finding, Severity
from intranet_inspection.reader import STATUS_MISSING, STATUS_OK, STATUS_SKIPPED, SourceCoverage
from intranet_inspection.report import (
    build_context,
    render_html,
    render_markdown,
    write_reports,
)

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 11, 12, 15, 30, 0, tzinfo=timezone.utc)


def log_finding(rule_id: str = "ssh_brute_force", level: Severity = Severity.HIGH) -> Finding:
    return Finding(
        rule_id=rule_id,
        level=level,
        title="SSH 暴力破解：192.168.96.1 在 5 分钟内失败 13 次",
        subject="192.168.96.1",
        evidence=Evidence(
            raw_lines=["2026-11-08T13:21:02 lab-ubuntu sshd[2048]: Failed password for root from 192.168.96.1"],
            locations=["tests/fixtures/logs/auth_ubuntu24.log:4"],
            reproduce="grep -nE 'Failed password' tests/fixtures/logs/auth_ubuntu24.log",
        ),
        detail="阈值 10 次／5 分钟",
    )


def hash_findings() -> list[Finding]:
    """哈希三态：修改 / 删除 / 新增。三种写法必须能区分，不能都变成空字符串。"""
    return [
        Finding(
            rule_id="file_integrity",
            level=Severity.HIGH,
            title="关键文件内容被修改",
            subject="/etc/ssh/sshd_config",
            evidence=Evidence(
                locations=["/etc/ssh/sshd_config"],
                hash_diff="aaa -> bbb",
                reproduce="sha256sum /etc/ssh/sshd_config",
            ),
        ),
        Finding(
            rule_id="file_integrity",
            level=Severity.HIGH,
            title="基线中的文件已消失",
            subject="/etc/crontab",
            evidence=Evidence(
                locations=["/etc/crontab"],
                hash_diff="ccc -> <missing>",
                reproduce="ls -l /etc/crontab",
            ),
        ),
        Finding(
            rule_id="file_integrity",
            level=Severity.MEDIUM,
            title="基线外新增文件",
            subject="/etc/cron.d/backdoor",
            evidence=Evidence(
                locations=["/etc/cron.d/backdoor"],
                hash_diff="<absent> -> ddd",
                reproduce="stat /etc/cron.d/backdoor && sha256sum /etc/cron.d/backdoor",
            ),
        ),
    ]


@pytest.fixture(scope="module")
def cmap():
    return load_compliance(ROOT / "rules" / "compliance.yaml")


@pytest.fixture()
def bundle(cmap):  # noqa: ANN001
    coverage = (
        SourceCoverage(name="auth", path="/var/log/auth.log", status=STATUS_OK, lines=4412),
        SourceCoverage(name="nginx_access", path=None, status=STATUS_SKIPPED, reason="optional"),
        SourceCoverage(
            name="syslog", path=None, status=STATUS_MISSING, reason="候选路径均不存在：/var/log/syslog"
        ),
    )
    pipeline = AlertPipeline(compliance=cmap, enabled_rule_ids=["ssh_brute_force", "file_integrity"])
    return pipeline.run(
        [log_finding(), *hash_findings()],
        coverage=coverage,
        sources=(),
        now=NOW,
        dry_run=False,
    )


def test_coverage_block_matches_contract_format(bundle) -> None:  # noqa: ANN001
    text = render_markdown(build_context(bundle, cmap=None))
    assert "数据源覆盖：" in text
    assert "auth ✓ /var/log/auth.log 4412 行" in text
    assert "nginx_access ✗ 未找到（optional，跳过）" in text


def test_missing_source_is_visibly_different_from_empty_result(bundle) -> None:  # noqa: ANN001
    text = render_markdown(build_context(bundle))
    assert "本轮有日志源未读到" in text
    assert "未读到 ≠ 没有问题" in text
    assert RULE_ID_DATA_SOURCE_MISSING in text


def test_hash_diff_three_states_are_all_rendered(bundle) -> None:  # noqa: ANN001
    text = render_markdown(build_context(bundle))
    assert "aaa -> bbb" in text
    assert "ccc -> <missing>" in text
    assert "<absent> -> ddd" in text


def test_evidence_bullets_stay_on_separate_lines(bundle) -> None:  # noqa: ANN001
    text = render_markdown(build_context(bundle))
    lines = text.splitlines()
    assert "- 位置：`tests/fixtures/logs/auth_ubuntu24.log:4`" in lines
    assert "- 复现命令：`grep -nE 'Failed password' tests/fixtures/logs/auth_ubuntu24.log`" in lines
    # 挤成一行的典型症状
    assert not any("`- " in line for line in lines)


def test_report_shows_compliance_matrix_and_uncovered_reasons(bundle, cmap) -> None:  # noqa: ANN001
    matrix = build_matrix(cmap, [alert.finding for alert in bundle.alerts], enabled_rule_ids=["ssh_brute_force", "file_integrity"])
    text = render_markdown(build_context(bundle, matrix=matrix, cmap=cmap))
    assert "等保合规矩阵" in text
    assert "覆盖 4/11 个控制点" in text
    assert "本期未覆盖的控制点" in text
    assert "需接入防病毒软件状态查询" in text
    # 数值顺序，不是字符串顺序
    assert text.index("| 8.1.4.9") < text.index("| 8.1.4.10")


def test_report_separates_unmapped_findings(bundle, cmap) -> None:  # noqa: ANN001
    text = render_markdown(build_context(bundle, cmap=cmap))
    assert "未映射条款的发现（安全增强项）" in text
    assert "8.1.4.1 身份鉴别、8.1.4.3 安全审计、8.1.4.4 入侵防范" in text


def test_html_report_is_self_contained(bundle, cmap) -> None:  # noqa: ANN001
    matrix = build_matrix(cmap, enabled_rule_ids=["ssh_brute_force"])
    html = render_html(build_context(bundle, matrix=matrix, cmap=cmap, host="lab-ubuntu"))
    assert "<table" in html and "lab-ubuntu" in html
    assert "证据链" in html and "未读到" in html
    # autoescape 生效：日志里的 < 不该被当成标签
    assert "&lt;" in html or "<script" not in html


@pytest.mark.parametrize(("render", "name"), [
    (render_markdown, "report.md.j2"),
    (render_html, "report.html.j2"),
])
def test_template_reuse_and_reload(tmp_path, monkeypatch, render, name):
    monkeypatch.setattr("intranet_inspection.report.generator.TEMPLATE_DIR", tmp_path)
    template = tmp_path / name
    template.write_text("v1 {{ host }}", encoding="utf-8")
    compiled = []
    original = Environment.compile

    def count_compile(self, *args, **kwargs):
        compiled.append(1)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Environment, "compile", count_compile)
    assert render({"host": "alpha"}) == "v1 alpha"
    assert render({"host": "beta"}) == "v1 beta"
    assert len(compiled) == 1

    # 显式推进修改时间，避免依赖文件系统的时间精度或 sleep。
    later = template.stat().st_mtime + 10
    template.write_text("v2 {{ host }}", encoding="utf-8")
    os.utime(template, (later, later))
    assert render({"host": "gamma"}) == "v2 gamma"


def test_write_reports_creates_both_formats(tmp_path: Path, bundle, cmap) -> None:  # noqa: ANN001
    paths = write_reports(bundle, tmp_path, matrix=build_matrix(cmap), cmap=cmap, stem="r")
    assert paths["markdown"].exists() and paths["html"].exists()
    assert "内网安全巡检报告" in paths["markdown"].read_text(encoding="utf-8")


def test_empty_run_says_so_instead_of_looking_clean(cmap) -> None:  # noqa: ANN001
    empty = AlertPipeline(compliance=cmap).run([], dry_run=True, now=NOW)
    text = render_markdown(build_context(empty, matrix=build_matrix(cmap), cmap=cmap))
    assert "本轮无「高」级告警" in text
    assert "不等于该系统不存在该类问题" in text


def test_report_filename_uses_local_time(tmp_path: Path) -> None:
    """文件名与正文的「生成时间」必须是同一个时区。

    用 UTC 命名的话，下午两点的报告叫 ``report-20261113-061307``，
    运维按"今天下午那份"去翻会挑到凌晨那个。
    """
    moment = datetime(2026, 11, 13, 6, 13, 7, tzinfo=timezone.utc)
    bundle = AlertPipeline().run([log_finding()], now=moment)
    paths = write_reports(bundle, out_dir=tmp_path)
    assert paths["markdown"].stem == f"report-{moment.astimezone():%Y%m%d-%H%M%S}"


# ---------------------------------------------------------------------------
# 原始行「显示 M/N 行」（A 2026-11-13，契约 v1.3）
#
# 需求来源：boolean 只能表达"截断过"，说不出"截了 32 行还是 1 行"，而这两者对
# "会不会漏掉关键行"完全不同。A 给的两个字段是数字，并附三条口径：
#   - None 与 0 不等价（0 是断言"一条都没命中"，None 是"这轮没统计"）
#   - 总数未知时不许拿 len(raw_lines) 冒充（分母恒等于分子，写成 5/5 更误导）
#   - 这两个数不进指纹（由 Evidence.stable_token 剔除 raw_lines 保证）
# ---------------------------------------------------------------------------


def _evidence_with_counts(total: int | None, shown: int | None, lines: int = 5) -> Evidence:
    """造一份带 raw_lines_total / raw_lines_shown 的证据。

    用 setattr 而不是构造参数：本侧基线（B 的 -v2）里的 ``Evidence`` 还没有这两个字段，
    它们在 A 的契约主干上（v1.3）。C 侧只消费、不改契约层，所以这里模拟"字段存在"。
    """
    ev = Evidence(
        raw_lines=[f"line-{i}" for i in range(lines)],
        locations=["/var/log/auth.log:37"],
        reproduce="grep -nE 'Failed password' /var/log/auth.log",
    )
    ev.raw_lines_total = total
    ev.raw_lines_shown = shown
    return ev


def test_raw_lines_label_shows_shown_over_total() -> None:
    """截断过：必须能看到分母，否则读不出"截了多少"。"""
    from intranet_inspection.report.generator import _raw_lines_label

    assert _raw_lines_label(_evidence_with_counts(37, 5)) == "显示 5/37 行"


def test_raw_lines_label_does_not_fake_total_when_unknown() -> None:
    """总数未统计：写「显示 5 行 · 总数未统计」，**不许**退化成 5/5。

    这是 A 特意点出来的坑：拿 ``len(raw_lines)`` 冒充总数，分母恒等于分子，
    写出来天然自洽，读者会以为"命中 5 行、全给你看了"。

    措辞用「·」而不是括号，是因为模板已经写成「原始行（{{ label }}）」——
    再套一层括号会渲染成「（显示 5 行（总数未统计））」。
    """
    from intranet_inspection.report.generator import _raw_lines_label

    label = _raw_lines_label(_evidence_with_counts(None, None))
    assert label == "显示 5 行 · 总数未统计"
    assert "5/5" not in label


def test_raw_lines_total_zero_is_not_treated_as_unknown() -> None:
    """``0`` 是有信息的断言，不能和 ``None``（没统计）混为一谈。"""
    from intranet_inspection.report.generator import _raw_lines_label

    assert _raw_lines_label(_evidence_with_counts(0, 0, lines=0)) == "显示 0/0 行"


def test_report_renders_raw_lines_label() -> None:
    """报告正文里要出现「原始行（显示 5/37 行）」。"""
    finding = log_finding()
    finding.evidence = _evidence_with_counts(37, 5)
    bundle = AlertPipeline().run([finding], now=NOW)
    text = render_markdown(build_context(bundle))
    assert "原始行（显示 5/37 行）" in text


def test_raw_lines_counts_do_not_change_fingerprint() -> None:
    """计数不许进指纹，否则同一问题每天换指纹，冷静期库直接失效。"""
    a = log_finding()
    a.evidence = _evidence_with_counts(37, 5)
    b = log_finding()
    b.evidence = _evidence_with_counts(3, 1)

    assert AlertPipeline().run([a], now=NOW).alerts[0].fingerprint == (
        AlertPipeline().run([b], now=NOW).alerts[0].fingerprint
    )


# ---------------------------------------------------------------- JSON 报告（FR-10.2）
def test_write_reports_also_writes_json(tmp_path: Path, bundle, cmap) -> None:  # noqa: ANN001
    """FR-10.2 要 HTML / JSON / Markdown 三种；缺一种就是 P0 没做完。

    这组用例在补 JSON 之前**一条都过不了** —— 早期只有 md + html，
    而"报告支持三种格式"写在需求表里，没人去核对。
    """
    paths = write_reports(bundle, tmp_path, matrix=build_matrix(cmap), cmap=cmap, stem="r")
    assert set(paths) == {"markdown", "html", "json"}
    assert paths["json"].is_file()


def test_json_report_is_machine_readable(tmp_path: Path, bundle, cmap) -> None:  # noqa: ANN001
    """JSON 的消费方是脚本：字段稳定、证据完整、能反序列化回来。"""
    import json

    paths = write_reports(bundle, tmp_path, matrix=build_matrix(cmap), cmap=cmap, stem="r")
    data = json.loads(paths["json"].read_text(encoding="utf-8"))

    assert set(data) == {"meta", "extra", "compliance", "report"}
    assert data["meta"]["host"]
    assert data["compliance"]["total"] == 11
    report = data["report"]
    assert report["total"] == bundle.total
    # 证据链要完整：报告最核心的价值就是"这条结论凭什么"
    first = (report["alerts"] or report["undetermined_alerts"] or report["suppressed"])[0]
    assert first["evidence"]["locations"]
    assert first["evidence"]["reproduce"]
    assert first["fingerprint"]


def test_json_report_carries_the_replay_marker(tmp_path: Path, bundle, cmap) -> None:  # noqa: ANN001
    """``extra`` 要原样进 JSON：机器也得知道"这份是快照回放"。"""
    import json

    paths = write_reports(
        bundle,
        tmp_path,
        matrix=build_matrix(cmap),
        cmap=cmap,
        stem="r",
        extra={"snapshot_replay": "快照回放 run_id=x"},
    )
    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    assert data["extra"]["snapshot_replay"].startswith("快照回放")


def test_json_report_has_no_derived_totals(tmp_path: Path, bundle, cmap) -> None:  # noqa: ANN001
    """不加"高危 N 条"这类汇总 —— 与明细打架时没人知道该信谁。

    ``report.counts`` 是 ``AlertBundle`` 自己的按级计数，属明细侧；
    这里禁的是"再补一层 meta.high_count"那种冗余字段。
    """
    import json

    paths = write_reports(bundle, tmp_path, matrix=build_matrix(cmap), cmap=cmap, stem="r")
    meta = json.loads(paths["json"].read_text(encoding="utf-8"))["meta"]
    assert not any(key.endswith("_count") for key in meta)


def test_uncovered_section_never_lists_a_covered_clause(bundle, cmap) -> None:  # noqa: ANN001
    """矩阵判「已覆盖」的条款，不许同时出现在 §3.1 的未覆盖清单里。

    2026-11-20 A 与 B 提的正是这个形状：§3 矩阵第 7 行写「8.1.4.7 本期未覆盖」，
    而 §4 明细里 `file_integrity` 命中 2 条（关键文件被改/被删，high）。把 .7 挂上之后，
    如果只改 `compliance.yaml` 不改渲染，矛盾会从「矩阵 vs 明细」原样挪到「矩阵 vs 未覆盖节」——
    这一条把两头都钉住，谁改漏了都红。
    """
    matrix = build_matrix(cmap, [alert.finding for alert in bundle.alerts])
    text = render_markdown(build_context(bundle, matrix=matrix, cmap=cmap))

    head, tail = text.split("### 3.1 本期未覆盖的控制点", 1)
    section = tail.splitlines()
    kept = []
    for line in section:
        if line.startswith("## "):
            break
        kept.append(line)
    body = chr(10).join(kept)

    for row in matrix.rows:
        if row.covered:
            assert f"| {row.clause.id} |" not in body, (
                f"{row.clause.id} 已由 {'、'.join(row.rules)} 覆盖，却仍列在「本期未覆盖」清单里"
            )
    for row in matrix.uncovered:
        assert f"| {row.clause.id} |" in body, f"{row.clause.id} 未覆盖，却没进 §3.1 清单"


def test_coverage_scope_reads_baseline_paths_from_config(bundle, cmap) -> None:  # noqa: ANN001
    """8.1.4.7 的「覆盖范围」必须渲染配置里的实际路径，不能写死在模板里。

    这条来自一次真实的事实错误：模板里曾写死一份清单（含 `/etc/sudoers`），
    而默认基线 `config/example.yaml` 里根本没有它 —— 实际配的是 8 条别的路径。
    读者按报告去找基线会找不到，而报告本身看上去毫无问题。
    现在是「配置改、报告跟着改」，模板不许自带一份清单。
    """
    matrix = build_matrix(cmap, [alert.finding for alert in bundle.alerts])
    paths = ["/etc/passwd", "/etc/shadow", "/etc/cron.d"]
    text = render_markdown(
        build_context(bundle, matrix=matrix, cmap=cmap, baseline_paths=paths)
    )

    for path in paths:
        assert path in text, f"配置里的基线路径 {path} 没出现在报告里"
    assert "本次共 3 条" in text


def test_templates_do_not_hardcode_baseline_paths() -> None:
    """模板里不许出现具体基线路径 —— 写死的清单迟早跟配置走散。

    与上一条是一对：上一条证明「配置能进去」，这一条证明「模板没有自己那份」。
    只写前一条的话，模板里留着旧清单、同时又渲染配置值，两句话会同时印在报告上，
    而且都读得通 —— 这类"两处各说一套"是报告层反复要消灭的东西。
    """
    template_dir = Path(__file__).resolve().parents[1] / "src" / "intranet_inspection" / "report" / "templates"
    for name in ("report.md.j2", "report.html.j2"):
        source = (template_dir / name).read_text(encoding="utf-8")
        for banned in ("/etc/sudoers", "/etc/shadow", "/etc/cron.d", "var/demo"):
            assert banned not in source, f"{name} 里写死了基线路径：{banned}"

def test_coverage_scope_does_not_claim_zero_when_paths_are_unknown(bundle, cmap) -> None:  # noqa: ANN001
    """拿不到路径清单时，报告**不许**写「本次共 0 条」。

    这条来自一次自己造的假话：验收脚本直接调 ``write_reports`` 没传 ``baseline_paths``，
    模板就把"没传下来"渲染成"共 0 条"——读起来像"这一轮什么都没比对"，
    而 §4 里明明有 3 条 ``file_integrity`` 的命中。
    「0 条」的三种含义（没配 / 没传 / 真没有）在报告里必须分得开：
    拿不到就说不出条数，宁可不写。
    """
    matrix = build_matrix(cmap, [alert.finding for alert in bundle.alerts])
    text = render_markdown(build_context(bundle, matrix=matrix, cmap=cmap))

    assert "覆盖范围怎么读" in text, "前提没成立：这句应该照常出现"
    assert "共 0 条" not in text, "拿不到路径清单时不许断言条数"


def test_coverage_scope_renders_count_and_paths_when_known(bundle, cmap) -> None:  # noqa: ANN001
    """反过来：给了路径就要把条数与路径都印出来（与上一条合起来才是完整的判据）。"""
    matrix = build_matrix(cmap, [alert.finding for alert in bundle.alerts])
    text = render_markdown(
        build_context(bundle, matrix=matrix, cmap=cmap, baseline_paths=["/etc/passwd", "/etc/shadow"])
    )

    assert "本次共 2 条" in text
    assert "`/etc/passwd`" in text and "`/etc/shadow`" in text
