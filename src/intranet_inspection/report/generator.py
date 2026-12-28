"""报告生成（M5 交付项：Jinja2 模板 + 证据链呈现）。

报告要回答四个问题，缺一个都算不及格：

1. **这一轮到底看没看到东西？** —— 数据源覆盖（契约 §5.4）。"0 条高危"若发生在
   "auth.log 没读到"的前提下，是一句谎话，报告必须先把前提摆出来。
2. **报了什么，凭什么？** —— 每条告警带原始行 + ``文件:行号`` + 可复现命令；
   哈希类带 ``旧 -> 新``；配置类带 ``sshd_config:PermitRootLogin``。
3. **跟等保哪条要求有关？** —— 条款号 + 依据 + 合规矩阵。
4. **哪些没查到？** —— 本期未覆盖的 6 个控制点及原因。主动划范围，不是漏做。

模板与数据分离：``templates/`` 下是可改的版式，:func:`build_context` 是稳定的数据形状。
换模板不该动代码，改代码不该动模板。
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from ..alert.models import (
    FINISHED_CHECKPOINT_STATUS,
    SEVERITY_ORDER,
    Alert,
    AlertBundle,
    running_platform,
    severity_label,
)
from ..compliance.loader import ComplianceMap
from ..compliance.matrix import ComplianceMatrix
from ..reader.sources import format_coverage

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
TOOL_VERSION = "0.1.0"

#: 未判定项的四类来源 → 报告里的中文名。``kind`` 分开写而不是糊成一句，
#: 因为处置动作完全不同：改配置 / 换权限复检 / 下一轮续上 / 补 checker。
UNDETERMINED_KIND_LABEL: dict[str, str] = {
    "data_source": "日志源未读到",
    "check": "检查项未判定",
    "resume": "断点未跑完",
    "unimplemented": "规则未实现",
}

#: 数据源四态的解释。契约 §5.4 只说"必须可分"，这里是给人看的措辞。
COVERAGE_STATUS_NOTE: dict[str, str] = {
    "ok": "已读取，条数为实际读到的行数",
    "missing": "候选路径均不存在（**未读到，不等于没问题**）",
    "skipped": "optional 源缺失，属正常（站点未部署该服务）",
    "unreadable": "文件存在但无权限读取（要么权限配错，要么有人在挡）",
}


@lru_cache(maxsize=2)
def _env(template_dir: Path, autoescape: bool) -> Environment:
    # 两种格式各复用一个环境。每次仍调用 get_template 检查模板更新，渲染数据只传给 render。
    return Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html"]) if autoescape else False,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )


# --------------------------------------------------------------------- 数据形状


def _raw_lines_label(evidence: Any) -> str:
    """原始行的「显示 M/N 行」标签（A 2026-11-13 契约 v1.3）。

    boolean 只能说"截断过"，说不出"截了 32 行还是 1 行"，而后者才是会不会漏掉关键行的
    分界。三条口径一起守：

    1. ``None`` 与 ``0`` **不等价** —— ``raw_lines_total=0`` 是断言"一条都没命中"，
       ``None`` 是"这轮没统计"。两者在报告里必须长得不一样。
    2. 总数未知时**不许拿 ``len(raw_lines)`` 冒充**。那个分母恒等于分子，写出来是 5/5，
       比不写更误导 —— 它会让读者以为"命中 5 行、全给你看了"。
    3. 这两个数**不进指纹**（``Evidence.stable_token`` 已剔除 ``raw_lines``），
       否则同一问题会随命中行数变化换指纹，冷静期库第一个崩。

    字段由契约层提供，C 侧只消费；用 ``getattr`` 是为了在 A 合入前也能跑（老树没有这两个字段
    → 退化成"总数未统计"，而不是崩或者悄悄拿 len 顶替）。
    """
    shown = getattr(evidence, "raw_lines_shown", None)
    total = getattr(evidence, "raw_lines_total", None)
    if shown is None:
        shown = len(evidence.raw_lines)
    if total is None:
        # 用「·」而不是再套一层括号：模板已写成「原始行（{{ label }}）」，
        # 返回「显示 5 行（总数未统计）」会渲染成「（显示 5 行（总数未统计））」——
        # 括号套括号，读者会以为是排版出错
        return f"显示 {shown} 行 · 总数未统计"
    return f"显示 {shown}/{total} 行"


def alert_view(alert: Alert, cmap: ComplianceMap | None = None) -> dict[str, Any]:
    """把一条告警摊平成模板友好的 dict（模板里不做逻辑，只做展示）。

    Markdown 的列表与代码块**在这里拼好**（``evidence_md`` / ``raw_text``），
    不留给模板用 ``{% for %}`` 逐行渲染：Jinja2 的 ``trim_blocks`` 会把换行吃掉，
    拼出来的列表会挤成一行（``- 位置：…- 复现命令：…``）。这类问题排查起来很费时间，
    干脆把"排版"交给 Python 的 ``join``。
    """
    evidence = alert.evidence
    clauses = alert.compliance
    compliance_text = "、".join(clauses) if clauses else "未映射（安全增强项）"
    if clauses and cmap is not None:
        titles = [f"{cid} {cmap.clause(cid).title}" for cid in clauses if cmap.clause(cid)]
        if titles:
            compliance_text = "、".join(titles)

    bullets: list[str] = [
        "位置：" + "、".join(f"`{loc}`" for loc in evidence.locations),
    ]
    if evidence.hash_diff:
        bullets.append(f"哈希差异：`{evidence.hash_diff}`")
    if evidence.config_ref:
        bullets.append(f"配置项：`{evidence.config_ref}`")
    if evidence.reproduce:
        bullets.append(f"复现命令：`{evidence.reproduce}`")

    return {
        "rule_id": alert.rule_id,
        "title": alert.title,
        "subject": alert.subject,
        "detail": alert.detail,
        "host": alert.host,
        "severity": alert.severity.value,
        "severity_label": alert.severity_label,
        "severity_reason": list(alert.severity_reason),
        "severity_reason_text": " → ".join(alert.severity_reason),
        "compliance": list(clauses),
        "compliance_text": compliance_text,
        "fingerprint": alert.fingerprint,
        "occurrences": alert.occurrences,
        # 引擎冷却压住的条目没法给准确次数：那些是引擎（`inspect.db`）判的，
        # 报告层刻意不重跑 `apply_decision`（重跑会把 occurrences 翻倍、把窗口
        # 自己续期）。所以这里只能给下界「≥2」—— 引擎说"见过"，那至少是第二次。
        # 直接印 1 会被读成"第一次出现"，与"被抑制"自相矛盾。
        "occurrences_label": "≥2" if alert.suppressed_reason == "engine_cooldown" else str(alert.occurrences),
        "status": alert.status,
        "suppressed_reason": alert.suppressed_reason,
        "first_seen": _fmt(alert.first_seen),
        "last_seen": _fmt(alert.last_seen),
        "raw_lines": list(evidence.raw_lines),
        "raw_text": "\n".join(evidence.raw_lines),
        "raw_lines_label": _raw_lines_label(evidence),
        "locations": list(evidence.locations),
        "reproduce": evidence.reproduce,
        "hash_diff": evidence.hash_diff,
        "config_ref": evidence.config_ref,
        "evidence_md": "\n".join(f"- {line}" for line in bullets),
        "has_evidence": bool(evidence.raw_lines or evidence.hash_diff or evidence.config_ref),
    }


def _fmt(moment: datetime | None) -> str:
    if moment is None:
        return "—"
    if moment.tzinfo is not None:
        moment = moment.astimezone()
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def coverage_view(bundle: AlertBundle) -> dict[str, Any]:
    items = []
    for item in bundle.coverage:
        status = str(getattr(item, "status", ""))
        items.append(
            {
                "name": str(getattr(item, "name", "")),
                "status": status,
                "status_note": COVERAGE_STATUS_NOTE.get(status, ""),
                "path": getattr(item, "path", None) or "—",
                "lines": int(getattr(item, "lines", 0) or 0),
                "reason": str(getattr(item, "reason", "") or ""),
                "mark": "✓" if status == "ok" else "✗",
            }
        )
    read = [i for i in items if i["status"] == "ok"]
    gaps = [i for i in items if i["status"] in ("missing", "unreadable")]
    return {
        "sources": items,
        # 直接复用读取层的实现，而不是在报告里重写一遍排版 ——
        # 契约 §5.4 给的是**固定格式**，两处各写一份迟早会对不上
        "text": format_coverage(bundle.coverage),
        "read_count": len(read),
        "total": len(items),
        "gaps": gaps,
        "has_gap": bool(gaps),
    }


def _resume_lines(checkpoints: Sequence[Mapping[str, Any]]) -> list[str]:
    """断点续检的可读结论。

    三种情形含义完全不同，不能合成一句：**续上了**是"省了多少"的证据、
    **被打断**是"本轮结论不完整"的告示、**正常算完**只是文件数。
    文案口径与 A 的 ``RunResult.resume_lines()`` 保持一致 —— 同一个事实在终端和
    报告里用两套说法，答辩时会被问"到底哪个准"。

    ``status`` 有三种（A 2026-11-13）：``completed`` / ``resumed`` / ``pending``。
    ``resumed`` 与 ``completed`` 同属"跑完了"，差别只在复用旧哈希 —— 若把它并进
    ``else`` 分支，报告会给自己贴一句"结论不完整"，而实际上是完整的。
    """
    out: list[str] = []
    for item in checkpoints:
        rule_id = str(item.get("rule_id", "?"))
        total = int(item.get("total") or 0)
        done = int(item.get("done") or 0)
        reused = int(item.get("reused_hashes") or 0)
        fresh = int(item.get("new_hashes") or 0)
        status = str(item.get("status", ""))
        # 优先级：``pending`` 最硬 —— 它意味着**没跑完**，此时 ``resumed=true`` 也救不了
        # （A 的样例里就有 ``resumed: true`` + ``status: pending``：续上了，但这一轮又被
        # 打断）。反过来若按"任一信号亮起即算跑完"，没跑完的那部分会被读成"查了没问题"。
        if status == "pending":
            unfinished = True
        elif status in FINISHED_CHECKPOINT_STATUS:
            unfinished = False
        else:
            # status 缺失（老快照 / 手工构造的 checkpoints）：只能靠 resumed 标志判。
            unfinished = not bool(item.get("resumed"))
        if unfinished:
            out.append(
                f"断点已保存 {rule_id}：本轮算到 {done}/{total or '?'} 个文件，"
                "下次自动从断点继续（结论不完整，不代表没有风险）"
            )
        elif reused:
            out.append(
                f"断点续检 {rule_id}：复用上次已算的 {reused} 个哈希，"
                f"本轮只算 {fresh} 个（共 {total or done} 个文件）"
            )
        elif done:
            out.append(f"哈希校验 {rule_id}：算完 {done} 个文件")
        else:
            out.append(f"断点续检 {rule_id}：复用上次缓存，本轮无新增待算文件")
    return out


def resume_view(bundle: AlertBundle) -> dict[str, Any]:
    """断点续检（FR-9.3）在报告里的呈现。"""
    lines = _resume_lines(bundle.checkpoints)
    return {
        "lines": lines,
        "pending": list(bundle.pending_checkpoints),
        "has_any": bool(lines),
        "has_pending": bool(bundle.pending_checkpoints),
    }


def undetermined_view(bundle: AlertBundle) -> dict[str, Any]:
    """「未能判定 / 需人工确认」区块。

    这一区存在的唯一目的：**不让「没查」被读成「没问题」**。

    B 在 2026-11-10 提过一次（三类 INFO），A 在 2026-11-12 提了另一个入口
    （``checkpoints.status=pending`` → 结论不完整）。两者是同一件事的两个入口，
    所以并进同一个区块，不各开一节 —— 否则读者要自己把两处拼起来才看得懂。
    """
    items = []
    for item in bundle.undetermined_items():
        row = dict(item)
        row["kind_label"] = UNDETERMINED_KIND_LABEL.get(row.get("kind", ""), "未判定")
        row["counted_label"] = "已计入告警数" if row.get("counted") else "未计入告警数"
        items.append(row)

    by_kind: dict[str, int] = {}
    for row in items:
        by_kind[row["kind"]] = by_kind.get(row["kind"], 0) + 1

    return {
        # 叫 rows 不叫 items：Jinja 里 ``undetermined.items`` 会取到 dict.items 方法
        "rows": items,
        "total": len(items),
        "by_kind": by_kind,
        "has_any": bool(items),
    }


def platform_note(permission_inspectable: bool | None) -> str:
    """为什么报告要写平台：权限类结论**依赖平台**，换台机器结论就变。"""
    if permission_inspectable is None:
        return "平台信息未记录，权限类结论请人工确认"
    if permission_inspectable:
        return "本平台有可信 POSIX 权限位，权限类与 SUID 类结论可直接采信"
    return (
        "本平台没有可信的 POSIX 权限位（Windows 的 st_mode 是合成值），"
        "权限类与 SUID 类检查只能给出「无法判定」，不要读成「合规」"
    )


def build_context(
    bundle: AlertBundle,
    *,
    matrix: ComplianceMatrix | None = None,
    cmap: ComplianceMap | None = None,
    host: str = "localhost",
    tool_version: str = TOOL_VERSION,
    extra: Mapping[str, Any] | None = None,
    baseline_paths: Sequence[str] = (),
) -> dict[str, Any]:
    """构造模板上下文。报告换了版式，这个函数的输出形状不变。"""
    sections = []
    for label, level, alerts in bundle.sections():
        sections.append(
            {
                "label": label,
                "key": level.value,
                "count": len(alerts),
                "alerts": [alert_view(a, cmap) for a in alerts],
            }
        )

    unmapped = [alert_view(a, cmap) for a in bundle.unmapped()]
    suppressed = [alert_view(a, cmap) for a in bundle.suppressed_active()]

    matrix_view: dict[str, Any] | None = None
    if matrix is not None:
        rows = [
            {
                "clause": row.clause.id,
                "title": row.clause.title,
                "summary": row.clause.summary,
                "covered": row.covered,
                "rules": "、".join(row.rules) or "—",
                "hits": row.hits,
                "verdict": row.verdict,
                "reason": row.reason,
                "need": row.need,
                "has_hits": row.hits > 0,
            }
            for row in matrix.rows
        ]
        matrix_view = {
            "rows": rows,
            "covered": matrix.covered_count,
            "total": matrix.total,
            "summary": matrix.summary_line(),
            "level": matrix.level,
            "standard": matrix.standard,
            "uncovered": [r for r in rows if not r["covered"]],
            "noncompliant": [r for r in rows if r["verdict"] == "不符合"],
        }

    counts = bundle.counts()
    platform_label = bundle.platform or running_platform()[0]
    undetermined = undetermined_view(bundle)
    rule_rows = bundle.rule_coverage()
    return {
        "meta": {
            "host": host,
            # 报告文件名只到秒，同秒两轮会重名。这个 id 是终端与报告"同一次运行"的锚点，
            # 缺了它，守护模式里看到两份 5 分钟前的报告分不清谁是谁。
            "run_id": bundle.run_id or "-",
            "generated_at": _fmt(bundle.generated_at),
            "tool_version": tool_version,
            "dry_run": bundle.dry_run,
            "mode": "影子模式（只记录不发送）" if bundle.dry_run else "正式模式",
            "total": bundle.total,
            "suppressed": bundle.suppressed_count,
            # 回放态下 ``suppressed`` 恒为 0，但这个 0 的意思是"没判"而不是"没抑制"。
            # 模板靠这个标记把两者分开写 —— 少一个 if，报告就会印一句假话。
            "replay": bundle.replay,
            "counts": {severity_label(level): counts[level.value] for level in SEVERITY_ORDER},
            "rule_count": len(bundle.rule_ids()),
            "delivery_errors": list(bundle.delivery_errors),
            # --- 运行平台：权限类与 SUID 类结论依赖它，必须写在报告里
            "platform": platform_label,
            "permission_inspectable": bundle.permission_inspectable,
            "platform_note": platform_note(bundle.permission_inspectable),
            # --- 结论完整性：False 时报告不许出现「未发现问题」这种结论句
            "conclusion_complete": bundle.conclusion_complete,
            "undetermined_total": undetermined["total"],
            "unimplemented": list(bundle.unimplemented),
            "raw_counts": bundle.raw_counts(),
            # 8.1.4.7 那句「覆盖范围怎么读」的括号里要写登记了哪些路径。
            # 这个值**只能来自配置**：模板里曾经写死一份清单（含 /etc/sudoers），
            # 而默认基线里根本没有它 —— 报告说是 5 条、实际配的是 8 条，两边走散。
            # 现在配置改，报告跟着改。
            "baseline_paths": list(baseline_paths),
        },
        "coverage": coverage_view(bundle),
        "rules": {
            "rows": rule_rows,
            "total": len(rule_rows),
            "with_hits": sum(1 for r in rule_rows if r["count"]),
            # 0 条里「没查成」的那些 —— 报告要单独点出来，不能混在「已执行」里
            "unresolved": [
                r for r in rule_rows if r["verdict"] in ("未查到", "无法判定", "未执行")
            ],
        },
        "sections": sections,
        "suppressed": suppressed,
        "unmapped": unmapped,
        "matrix": matrix_view,
        "undetermined": undetermined,
        "resume": resume_view(bundle),
        "stats": dict(bundle.stats),
        "extra": dict(extra or {}),
    }


# --------------------------------------------------------------------- 渲染


def render_markdown(context: Mapping[str, Any]) -> str:
    return _env(TEMPLATE_DIR, False).get_template("report.md.j2").render(**context)


def render_html(context: Mapping[str, Any]) -> str:
    return _env(TEMPLATE_DIR, True).get_template("report.html.j2").render(**context)


#: 本工具产出的报告文件名形如 ``report-20261113-182705.md``。
#: 保留策略**只碰这一类**：报告目录常被运维顺手放别的东西（手写复盘、导出的 csv），
#: 按 `*.md` 通配去删会连别人的文件一起清掉。
REPORT_STEM_RE = re.compile(r"^report-\d{8}-\d{6}$")
REPORT_SUFFIXES: tuple[str, ...] = (".md", ".html", ".json")


def prune_reports(out_dir: str | Path, keep: int) -> list[Path]:
    """只保留最近 ``keep`` 轮的报告，返回被删掉的路径。

    **为什么需要它**：``write_reports`` 每轮写一份带时间戳的新文件，这是对的（归档要留痕），
    但 M7 的守护模式按 ``--interval`` 每 5 分钟跑一轮 —— 一天 288 份、一天一对 md+html，
    两周后报告目录里躺着 4000 个文件，磁盘和 ``ls`` 一起废掉。

    两条刻意的规矩：

    1. **按"轮"分组，不按文件数**：同一轮的 ``.md`` 与 ``.html`` 必须同生共死。
       按文件数算保留 10 个会留下 5 轮的 md 和 5 轮的 html，归档就断了。
    2. **只认本工具的文件名**：``report-YYYYmmdd-HHMMSS`` 之外的东西一律不动 ——
       删别人的文件是不可逆的，而报告目录是运维会手工放东西的地方。

    ``keep <= 0`` 表示不清理（默认行为），与"清理到 0 份"区分开：
    配置写 0 的人的意图是"别管我"，不是"删光"。
    """
    if keep <= 0:
        return []
    directory = Path(out_dir)
    if not directory.is_dir():
        return []

    groups: dict[str, list[Path]] = {}
    for path in directory.iterdir():
        if not path.is_file() or path.suffix not in REPORT_SUFFIXES:
            continue
        if not REPORT_STEM_RE.match(path.stem):
            continue
        groups.setdefault(path.stem, []).append(path)

    # stem 里的时间戳是 ``YYYYmmdd-HHMMSS``，字典序 == 时间序，不用解析成 datetime
    ordered = sorted(groups, reverse=True)
    removed: list[Path] = []
    for stem in ordered[keep:]:
        for path in groups[stem]:
            try:
                path.unlink()
            except OSError:  # pragma: no cover - 被占用/无权限时不该让整轮失败
                continue
            removed.append(path)
    return removed


_IPV4 = re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_WIN_USER = re.compile(r"([A-Za-z]:[\\/]Users[\\/])[^\\/\s\"']+")
_UNIX_HOME = re.compile(r"(/home/)[^/\s\"']+")
_REDACTED_RAW_LINE = "【已脱敏：原始行不随导出发送】"


def _redact_text(value: str) -> str:
    value = _IPV4.sub("<ip>", value)
    value = _EMAIL.sub("<email>", value)
    value = _WIN_USER.sub(r"\1<user>", value)
    value = _UNIX_HOME.sub(r"\1<user>", value)
    return value


def _redact_value(value: Any, key: str | None = None) -> Any:
    if isinstance(value, dict):
        return {k: _redact_value(v, k) for k, v in value.items()}
    if isinstance(value, list):
        if key == "raw_lines":
            # 保留条数（消费方可核对"显示 N 行"），不保留日志原文
            return [_REDACTED_RAW_LINE for _ in value]
        return [_redact_value(v) for v in value]
    if isinstance(value, str):
        if key == "raw_text":
            # markdown 模板渲染的是拼好的 raw_text，不是 raw_lines 列表；
            # 不单独处理的话 JSON/HTML 是占位、md 却是「遮了 IP 的原文」，三份口径不一。
            return _REDACTED_RAW_LINE if value else ""
        return _redact_text(value)
    return value


def render_json(bundle: AlertBundle, context: Mapping[str, Any], *, redact: bool = False) -> str:
    """JSON 报告（FR-10.2 要求 HTML / JSON / Markdown 三种）。

    为什么不用模板：JSON 的消费方是脚本（SIEM 入库、跨轮次比对、等保归档），
    字段名和结构本身就是接口。塞进 Jinja2 模板会让"版式"和"数据契约"混在一起，
    改一次排版就可能悄悄改了字段。

    为什么要 ``bundle`` 而不像另外两个渲染器那样只吃 ``context``：``context`` 里放的是
    **给人看的视图**（分级标签、`已覆盖` 之类的中文判定），机器要用的是模型本身
    （``Alert.to_dict()`` 里的 evidence / fingerprint / 时间戳）。从视图反推模型
    等于把一份数据翻译两遍，翻错了没人知道。

    结构只有三层：``meta``（哪一轮、什么配置）、``compliance``（合规矩阵）、
    ``report``（逐条告警，含完整证据）。**不加派生汇总**（如"高危 3 条"）：
    消费方自己 ``len()`` 更可靠 —— 汇总数与明细打架时，没人知道该信谁。
    """
    meta: Mapping[str, Any] = context.get("meta") or {}
    payload = {
        "meta": {
            "tool_version": meta.get("tool_version", ""),
            "host": meta.get("host", ""),
            "run_id": meta.get("run_id", ""),
            "generated_at": bundle.generated_at.isoformat(),
            "platform": meta.get("platform", ""),
            "dry_run": bundle.dry_run,
            "mode": meta.get("mode", ""),
            # 8.1.4.7 的覆盖范围是「配置里登记了哪些路径」，机器读的报告也要能回答
            # 「这一轮到底比对了什么」，否则同一条结论在两份报告里解释不通。
            "baseline_paths": list(meta.get("baseline_paths") or []),
        },
        # 生成方附注（快照回放标记、映射不自洽的问题清单）—— 机器也要能读到，
        # 否则"这份报告是回放出来的"只有人眼知道
        "extra": dict(context.get("extra") or {}),
        "compliance": context.get("matrix"),
        "report": bundle.to_dict(),
    }
    if redact:
        payload = _redact_value(payload)
        payload.setdefault("extra", {})["redacted"] = True
    return json.dumps(payload, ensure_ascii=False, indent=2, default=str)


def write_reports(
    bundle: AlertBundle,
    out_dir: str | Path,
    *,
    matrix: ComplianceMatrix | None = None,
    cmap: ComplianceMap | None = None,
    host: str = "localhost",
    tool_version: str = TOOL_VERSION,
    stem: str | None = None,
    extra: Mapping[str, Any] | None = None,
    baseline_paths: Sequence[str] = (),
    keep: int = 0,
    redact: bool = False,
) -> dict[str, Path]:
    """写 ``report.md`` / ``report.html`` / ``report.json``，返回路径表。文件名带时间戳便于归档。

    ``keep > 0`` 时写完顺手清理更早的报告（见 :func:`prune_reports`）。
    ``redact=True`` 时三种格式一起脱敏（``raw_lines`` 换占位、IPv4 / 邮箱 /
    家目录用户名遮盖、``extra.redacted=true``）—— 脱敏不能只做 JSON 那一份，
    否则同一轮报告的 md / html 里原文仍跟着走。
    """
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    # 文件名用**本地时间**，与报告正文的 `生成时间` 完全一致。
    # 用 UTC 的话下午两点的报告文件名是 `report-20261113-061307`，
    # 运维按"今天下午那份"去翻会挑到凌晨那个 —— 文件名和正文的时间必须是同一个时区，
    # 否则每个看报告的人都要在脑子里做一次换算。
    stem = stem or f"report-{bundle.generated_at.astimezone().strftime('%Y%m%d-%H%M%S')}"
    context = build_context(
        bundle,
        matrix=matrix,
        cmap=cmap,
        host=host,
        tool_version=tool_version,
        extra=extra,
        baseline_paths=baseline_paths,
    )
    if redact:
        context = _redact_value(dict(context))
        context.setdefault("extra", {})["redacted"] = True
    paths = {
        "markdown": out_dir / f"{stem}.md",
        "html": out_dir / f"{stem}.html",
        "json": out_dir / f"{stem}.json",
    }
    paths["markdown"].write_text(render_markdown(context), encoding="utf-8")
    paths["html"].write_text(render_html(context), encoding="utf-8")
    paths["json"].write_text(render_json(bundle, context, redact=redact), encoding="utf-8")
    # 清理放在写完之后：先落盘再删旧的，中途崩了至少这一轮的结论是完整的
    prune_reports(out_dir, keep)
    return paths
