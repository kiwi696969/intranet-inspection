"""可解释告警的数据模型（M3 交付项「可解释告警数据模型定义」）。

设计上只做一件事：**给契约里的 ``Finding`` 套一层运行期状态，不复制它的字段。**

为什么不像别的项目那样自定义一个 ``Alert`` 类把 rule_id / level / title 全都重抄一遍：

- ``Finding`` 是契约层（A 维护），字段一变，复制体就会悄悄掉队，报告和去重各认一套；
- ``fingerprint`` 是 ``Finding`` 的属性（``sha256(rule_id | subject | stable_token)``），
  复制体算出来的指纹只要差一个口径，去重就彻底失效 —— 这是 B 踩过的坑（行号进指纹）。
  所以 ``Alert.fingerprint`` 直接转发给 ``Finding.fingerprint``，不自己算。

本模块新增的只有"一条结论在时间轴上的状态"：
``severity``（策略算出来的最终级别）、``severity_reason``（为什么升/降）、
``occurrences``（窗口内第几次）、``status``（open/suppressed）、``first_seen`` / ``last_seen``。
"""

from __future__ import annotations

import os
import platform as _platform
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Sequence

from ..models import Finding, Severity

STATUS_OPEN = "open"
STATUS_SUPPRESSED = "suppressed"
STATUS_ACKNOWLEDGED = "acknowledged"
STATUS_RESOLVED = "resolved"

#: 报告与终端里显示的等级名。**不叫 P0/P1**：契约只有 4 级，再套一层 P 编号
#: 会让"P0"和"high"两套说法并行，答辩时必被问"到底是几级"。
SEVERITY_LABEL: dict[Severity, str] = {
    Severity.HIGH: "高",
    Severity.MEDIUM: "中",
    Severity.LOW: "低",
    Severity.INFO: "信息",
}

#: 报告里分节的顺序（严重 → 轻）
SEVERITY_ORDER: tuple[Severity, ...] = (Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)


def severity_label(level: Severity) -> str:
    return SEVERITY_LABEL.get(level, level.value)


# ---------------------------------------------------------------- 「未判定」识别
#
# 有一类 INFO 条目**不是"没有发现问题"，而是"这项没查成"**：
#
#   - ``suid_scan`` / ``perm_scan`` 的「N 个路径无法判定权限位」
#     （回放旧快照没有 mode；或当前平台没有 POSIX 权限位）
#   - ``passwd_audit`` 的「子检查未执行」（``/etc/shadow`` 不可读 → 空口令没查）
#
# B 在 2026-11-10 / 11-12 两次提过同一件事：它们混进「信息」并计入告警数，读者就会
# 把"巡检 16 项都看了"当成事实，而其中两项其实是空的。B 的建议是单列一区、不计入告警数。
#
# 判定用**语义锚点**而不是 rule_id：同一条规则既可能出真结论、也可能出未判定条目
# （``file_integrity`` 的「内容未变仅 mtime 变化」是**真结论**，不能一起收走），
# 按规则名一刀切会把真结论误标成"没查"。
UNDETERMINED_CONFIG_REFS = frozenset({"reader.mode"})
UNDETERMINED_TITLE_MARKS: tuple[str, ...] = ("无法判定", "子检查未执行")
UNDETERMINED_DETAIL_MARKS: tuple[str, ...] = ("本项结论不完整",)

#: ``checkpoints[].status`` 里表示「本轮跑完了」的取值。
#:
#: ``resumed`` 必须算跑完 —— 它和 ``completed`` 的唯一差别是复用了上次已算的哈希
#: （A 在 2026-11-13 把三种 status 摆出来：pending / resumed / completed）。把它归到
#: 「被打断」会让一份完整的报告自己声称"结论不完整"，比漏报更糟：读者会去重跑一轮补数据，
#: 而实际上这一轮该看的都看了。另一边，``pending`` 绝对不能算跑完 —— 没跑完的部分会被
#: 读成"查了没问题"。
FINISHED_CHECKPOINT_STATUS: tuple[str, ...] = ("completed", "resumed")

#: 未判定项的处置建议（报告里跟着原因一起给，否则读者只知道"没查"却不知道下一步做什么）
UNDETERMINED_HINTS: dict[str, str] = {
    # 这里刻意不写死清单版本号：快照清单已经从 v2 走到 v3（B 把目录条目录进清单），
    # 文案里钉一个版本号，上游一升级就成了给用户的错指导。
    #
    # 后半句（Windows 采集一律没有权限位）是 2026-11-14 晚补的。B 把目录条目录进清单后
    # 说法变成了"回放能复核"，但实测：Windows 上 ``FileReader._platform_mode()``
    # 对任何路径都返回 0（Windows 的 st_mode 是合成值，照抄会把每个文件说成"全局可写"），
    # 所以 **Windows 采出来的快照，无论清单多新，mode 全是 0** —— 照着"换新清单就能复核"
    # 去做的运维会在原地打转，反复重采还是那一条 INFO。
    "mode": (
        "在目标 Linux 上以 root 重跑该规则；离线回放请用带权限位的快照清单（v2 及以后都存 mode）。"
        "注意 Windows 采集的快照一律不带 POSIX 权限位，换清单版本也没用 —— 得在目标机上采集"
    ),
    "subcheck": "用 root 或有读权限的账号复检该项；非 root 巡检拿不到 /etc/shadow 是必然的",
    "resume": "下一轮会自动从断点继续；本轮不要把「0 条高危」当成「没有问题」",
    "unimplemented": "该规则尚无 checker，本轮完全没跑 —— 属于「没查」而不是「查了没问题」",
}


def running_platform() -> tuple[str, bool]:
    """(可读的平台名, 本平台是否有可信的 POSIX 权限位)。

    为什么报告必须写这一行：``suid_scan`` / ``perm_scan`` 的结论**依赖平台**。
    Windows 的 ``st_mode`` 是合成值（可写就报 ``0o666``、目录恒 ``0o777``），
    同一份代码在 Windows 上只能出"无法判定"，在 Linux 靶机上才能出真实结论。
    报告把平台写明，"为什么没有权限类告警"就自己解释清楚了（B 2026-11-12 建议）。
    """
    label = " ".join(
        part
        for part in (
            _platform.system() or "unknown",
            _platform.release() or "",
            _platform.machine() or "",
        )
        if part
    )
    return label, os.name != "nt"


def undetermined_reason(finding: Finding) -> str | None:
    """这条 Finding 是否属于「本轮没做出结论」。返回原因，否则 ``None``。"""
    if finding.level is not Severity.INFO:
        return None
    config_ref = str(finding.evidence.config_ref or "")
    if config_ref in UNDETERMINED_CONFIG_REFS or "无法判定权限位" in finding.title:
        return "权限位不可信（回放旧清单或当前平台无 POSIX 权限位），这些路径本轮未判定"
    if any(mark in finding.title for mark in UNDETERMINED_TITLE_MARKS):
        return f"子检查未执行：{finding.title}"
    if any(mark in (finding.detail or "") for mark in UNDETERMINED_DETAIL_MARKS):
        return finding.detail
    return None


@dataclass
class Alert:
    """一条可解释告警 = 契约 Finding + 运行期状态。"""

    finding: Finding
    severity: Severity
    severity_reason: tuple[str, ...] = ()
    occurrences: int = 1
    status: str = STATUS_OPEN
    suppressed_reason: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    #: 本次是否真正发出（冷静期内的重复告警为 False，但**仍入库**）
    notified: bool = True

    # ---------------------------------------------------------- 转发契约字段
    @property
    def rule_id(self) -> str:
        return self.finding.rule_id

    @property
    def subject(self) -> str:
        return self.finding.subject

    @property
    def title(self) -> str:
        return self.finding.title

    @property
    def detail(self) -> str:
        return self.finding.detail

    @property
    def compliance(self) -> list[str]:
        return list(self.finding.compliance)

    @property
    def evidence(self):
        return self.finding.evidence

    @property
    def fingerprint(self) -> str:
        """去重指纹。**转发契约属性，不自己算** —— 口径只允许有一个。"""
        return self.finding.fingerprint

    @property
    def host(self) -> str:
        """``Finding.host`` 自契约 v1.1 起是稳定字段（A 2026-11-12 确认），直接取。

        这里曾经写 ``getattr(self.finding, "host", "localhost")`` 兜底 —— 那时主干上
        ``Finding`` 还没有 host，兜底是为了让 C 的分支能在旧包上跑。现在两边一致了，
        兜底反而有害：它会把"字段丢了"这种契约破坏悄悄掩盖成 localhost。
        """
        return str(self.finding.host or "localhost")

    @property
    def severity_label(self) -> str:
        return severity_label(self.severity)

    @property
    def is_suppressed(self) -> bool:
        return self.status == STATUS_SUPPRESSED

    @property
    def undetermined_reason(self) -> str | None:
        """本轮没做出结论时给原因（见 :func:`undetermined_reason`）。"""
        return undetermined_reason(self.finding)

    @property
    def is_undetermined(self) -> bool:
        """True = 这条 INFO **不代表"没问题"**，它代表"这项没查成"。"""
        return self.undetermined_reason is not None

    # -------------------------------------------------------------- 序列化
    def to_dict(self) -> dict[str, Any]:
        """扁平结构：JSON 通道、报告模板、文件日志共用这一份，避免三处各拼一遍。"""
        data = self.finding.to_dict()
        data.update(
            {
                "host": self.host,
                "severity": self.severity.value,
                "severity_label": self.severity_label,
                "severity_reason": list(self.severity_reason),
                "occurrences": self.occurrences,
                "status": self.status,
                "suppressed_reason": self.suppressed_reason,
                "notified": self.notified,
                "first_seen": self.first_seen.isoformat() if self.first_seen else None,
                "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            }
        )
        return data


@dataclass
class AlertBundle:
    """一轮巡检的告警结果。报告层只吃这一个对象，不再回头翻 findings。"""

    alerts: list[Alert] = field(default_factory=list)
    suppressed: list[Alert] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    dry_run: bool = True
    #: 数据源覆盖（``reader.SourceCoverage`` 四态）。契约 §5.4 要求报告必须显式输出
    coverage: tuple[Any, ...] = ()
    stats: dict[str, int] = field(default_factory=dict)
    #: 通道投递失败的原因。契约 §二"不许因通道故障丢告警"：失败要留痕，报告里展示。
    delivery_errors: list[str] = field(default_factory=list)
    #: 运行平台（``platform.platform()`` 之类）。
    #:
    #: 为什么要进报告：权限类与 SUID 类结论**依赖平台** —— Windows 的 ``st_mode`` 是
    #: 合成值（可写就报 0o666、目录恒 0o777），同一份代码在 Windows 上只能出"无法判定"，
    #: 在 Linux 靶机上才能出真实结论。报告自己解释"为什么没有权限类告警"，
    #: 比答辩时口头解释强得多（B 2026-11-12 的建议）。
    platform: str = ""
    #: 当前平台是否有可信的 POSIX 权限位。None = 未知（不显示结论）。
    permission_inspectable: bool | None = None
    #: 断点续检进度（``RunResult.checkpoints`` 原样带入）。
    #: ``status != "completed"`` 意味着**本轮结论不完整**，报告必须写出来。
    checkpoints: tuple[dict[str, Any], ...] = ()
    #: 没有 checker 的规则 id（``RunResult.unimplemented``）。"没查"不许写成"没问题"。
    unimplemented: tuple[str, ...] = ()
    #: 受检主机名。取第一条结论的 ``Finding.host``（引擎注入 ``targets.host``）。
    #:
    #: 为什么放在 bundle 上而不是每条 Alert 上：邮件主题、syslog 的 ``host=`` 字段、
    #: 报告头部要的都是"这一轮检的是哪台机器"这一个值。没有告警的轮次（纯心跳邮件）
    #: 也必须能说出来，所以不能靠"从 alerts[0] 里翻"。
    host: str = ""
    #: 每条启用规则的执行结果（``RunResult.tasks`` 摘要）。
    #:
    #: 为什么报告需要它：报告头写着「命中规则数 10」，但启用的规则可能是 12 条 ——
    #: 剩下 2 条**是 0 条**。0 条有三种来源，外观完全相同：
    #:
    #:   * 跑了、没有命中           → 查了，没问题
    #:   * 依赖的日志源没读到       → 没查成
    #:   * ``file_integrity`` 没有基线 → 没查成
    #:
    #: 这正是契约 §5.4「读不到 ≠ 没问题」在**检查项**维度上的同一件事：日志源那一层
    #: 已经有了覆盖表，检查项这一层不能没有。A 2026-11-13 反复强调，故补。
    rule_runs: tuple[dict[str, Any], ...] = ()
    #: 本轮的 ``run_id``（引擎给的那一个）。报告头要印出来。
    #:
    #: 为什么必须有：报告文件名只到秒，同秒两轮会重名；而"这份报告是哪一轮"在
    #: 守护模式（每 5 分钟一轮、历史报告全在盘上）里是第一个要回答的问题。
    #: 终端（``inspect run --report``）与报告如果各跑一次引擎，这个 id 就会不同 ——
    #: 那正是 ``run --report`` 收敛要消灭的现象，所以 id 只能由同一次运行带下来。
    run_id: str = ""
    #: 这份 bundle 是从**快照回放**出来的（而不是现场跑）。
    #:
    #: 为什么报告层必须知道：回放不重判告警层冷静期，所以 ``suppressed`` 恒为空 ——
    #: 如果照样写「另有 0 条在冷静期内被抑制」，那就是一句**假话**（真相是没判，
    #: 不是没抑制）。0 条有三种含义，这是最容易被读错的那一种。
    replay: bool = False

    @property
    def host_label(self) -> str:
        """渲染用。空值回落 ``localhost`` —— 不回落的话邮件主题会变成 ``·  ·``。"""
        return self.host or "localhost"

    # -------------------------------------------------------------- 视图
    def active(self) -> list[Alert]:
        """计入告警数的条目（已排除「没做出结论」的那些）。"""
        return [a for a in self.alerts if not a.is_undetermined]

    def undetermined_alerts(self) -> list[Alert]:
        """跑到了、但没做出结论的条目。**不计入告警数，也不计入「无问题」。**

        两个来源都要看：第一轮它们落在 ``alerts`` 里（当时没被抑制），
        第二轮起引擎冷静期把它们放进 ``suppressed``。只看 ``alerts`` 会让
        第二轮 0.5 区的原因列凭空少一半。
        """
        return [a for a in (*self.alerts, *self.suppressed) if a.is_undetermined]

    def suppressed_active(self) -> list[Alert]:
        """计入「被抑制」条数的条目（与 :meth:`active` 对称，排除未判定）。

        未判定条目既不是告警、也不是抑制 —— 它们是"这一项没查成"，
        去处是 0.5 区。第二轮引擎把 13 条一起塞进 ``suppressed``，
        其中 2 条是「权限位不可信」的未判定结论；若原样计入，报告会写
        「抑制 13 条」而 0.5 区写着「2 项未判定（不计入告警数）」——
        同一轮里两个数互相打架，读者只会更糊涂。
        """
        return [a for a in self.suppressed if not a.is_undetermined]

    @property
    def suppressed_count(self) -> int:
        """报告/邮件/终端统一用的「被抑制」条数。"""
        return len(self.suppressed_active())

    def by_severity(self, level: Severity) -> list[Alert]:
        return [a for a in self.active() if a.severity is level]

    def sections(self) -> list[tuple[str, Severity, list[Alert]]]:
        """报告分节：高 → 中 → 低 → 信息（含空节，空节也要显式写"无"，否则像漏了）。

        未判定条目**不进分节** —— 它们的去处是「未能判定 / 需人工确认」那一区。
        """
        return [(severity_label(level), level, self.by_severity(level)) for level in SEVERITY_ORDER]

    def counts(self) -> dict[str, int]:
        """按等级统计**计入告警数**的条目。未判定条目不占额度。"""
        return {level.value: len(self.by_severity(level)) for level in SEVERITY_ORDER}

    def raw_counts(self) -> dict[str, int]:
        """不区分未判定的原始分节统计（只用于自查/对照，不直接进报告结论）。"""
        return {
            level.value: len([a for a in self.alerts if a.severity is level])
            for level in SEVERITY_ORDER
        }

    @property
    def undetermined_total(self) -> int:
        return len(self.undetermined_items())

    @property
    def pending_checkpoints(self) -> list[dict[str, Any]]:
        """没跑完的断点 —— 每一项都意味着结论不完整。

        ``resumed`` 不在此列：它是「续上了并且跑完」，只是复用了旧哈希。
        见 :data:`FINISHED_CHECKPOINT_STATUS`。
        """
        return [
            c
            for c in self.checkpoints
            if str(c.get("status", "")) not in FINISHED_CHECKPOINT_STATUS
        ]

    @property
    def conclusion_complete(self) -> bool:
        """本轮结论是否完整。False 时报告**不许**出现「未发现问题」这类结论句。"""
        return not (self.undetermined_items())

    def rule_coverage(self) -> list[dict[str, Any]]:
        """每条启用规则的执行情况 → 报告 §1 的「检查项覆盖」表。

        判断口径按严重程度从高到低一条条拦，**不合并**：

        ==================  ==========================================
        ``未执行``          引擎侧报 error / timeout / blocked / unimplemented
        ``未查到``          规则跑了，但它依赖的日志源本轮 missing / unreadable
        ``无法判定``        ``file_integrity`` 0 条且没有任何哈希断点记录
                            （= 没配基线，引擎侧不注入 ``baseline_path`` 时恒为 0）；
                            或该规则的结论**全部**是「未判定」（权限位不可信等）
        ``已执行``          0 条或 N 条，且上面的前提都成立
        ==================  ==========================================

        第一种和第四种好懂，中间两种是本表存在的理由：**它们的结论数同样是 0，
        同样不会出现在告警区，但一个是"没查"，一个是"查了没问题"。**

        「无法判定」的第二种来源容易被忽略：``suid_scan`` / ``perm_scan`` 在
        Windows 上会**产出 INFO 结论**说明"权限位不可信、本轮未判定"。这些结论
        计进 ``count``，却全部被归到 0.5 区、不计入告警数。只看 ``count`` 会写成
        「已执行，命中 1 条」—— 与 0.5 区「本轮没有结论」直接打架。
        """
        source_status = {
            str(getattr(item, "name", "")): str(getattr(item, "status", ""))
            for item in self.coverage
        }
        hashed_rules = {str(c.get("rule_id", "")) for c in self.checkpoints}
        # 报告里实际有几条，以 bundle 自己的条目为准：引擎跑出来的、补偿逻辑补的、
        # 被冷静期抑制的，都是"这条规则有产出"。只用 ``task.findings`` 会漏掉后两类，
        # 于是出现「§1.2 说 0 条、§2 却列了 3 条」这种自相矛盾。
        produced: dict[str, int] = {}
        undetermined: dict[str, int] = {}
        for alert in [*self.alerts, *self.suppressed]:
            produced[alert.rule_id] = produced.get(alert.rule_id, 0) + 1
            if alert.is_undetermined:
                undetermined[alert.rule_id] = undetermined.get(alert.rule_id, 0) + 1

        rows: list[dict[str, Any]] = []
        for run in self.rule_runs:
            rule_id = str(run.get("rule_id", "") or "?")
            status = str(run.get("status", "") or "")
            count = max(int(run.get("count") or 0), produced.get(rule_id, 0))
            source = str(run.get("source", "") or "")
            message = str(run.get("message", "") or "")

            if status in ("error", "timeout", "blocked", "unimplemented"):
                verdict, note = "未执行", message or "该规则本轮没有完成"
            elif count and undetermined.get(rule_id, 0) >= count:
                # 产出的结论全在 0.5 区：既不是命中，也不是"查了没问题"。
                verdict = "无法判定"
                note = (
                    f"{count} 条结论均为「未判定」（如权限位不可信），"
                    "不是命中 —— 见 0.5 节，别读成「有问题」也别读成「没问题」"
                )
            elif count:
                verdict, note = "已执行", f"命中 {count} 条"
            elif source and source_status.get(source) in ("missing", "unreadable"):
                verdict = "未查到"
                note = (
                    f"依赖的日志源 {source} 本轮未读到"
                    f"（{source_status[source]}），0 条不等于没问题"
                )
            elif rule_id == "file_integrity" and rule_id not in hashed_rules:
                verdict = "无法判定"
                note = "未取得基线差异，0 条不能读成「文件未被修改」"
            else:
                verdict = "已执行"
                note = "已读取、未命中（查了，没问题）"

            rows.append(
                {
                    "rule_id": rule_id,
                    "verdict": verdict,
                    "count": count,
                    "source": source or "—",
                    "note": note,
                }
            )
        return rows

    def undetermined_items(self) -> list[dict[str, Any]]:
        """所有「本轮没拿到结论」的项，供报告单列一区。

        四个来源语义各不相同，所以 ``kind`` 分开写，不做成一句话糊在一起：

        - ``data_source``：日志源读不到 —— ``unreadable`` 已作为中危告警单独报出（那条有
          合规意义：权限配错本身是问题），``missing`` 逐条 info（契约 v1.1：missing 逐条、
          unreadable **按轮聚合**为一条）
        - ``check``：规则跑到了但判不了（权限位未知 / ``/etc/shadow`` 不可读）
        - ``resume``：断点续检没跑完 → 结论不完整
        - ``unimplemented``：根本没有 checker → 完全没跑
        """
        items: list[dict[str, Any]] = []

        for cov in self.coverage:
            status = str(getattr(cov, "status", ""))
            if status not in ("unreadable", "missing"):
                continue
            is_unreadable = status == "unreadable"
            items.append(
                {
                    "kind": "data_source",
                    "object": str(getattr(cov, "name", "")),
                    "status": status,
                    "reason": str(getattr(cov, "reason", "") or "") or "候选路径均不存在",
                    "hint": (
                        "文件在但读不到：检查巡检账号权限，或确认是否有人刻意收紧"
                        if is_unreadable
                        else "确认该服务是否确实未部署；若应部署，日志路径配错了"
                    ),
                    # 这两类都**已经作为告警报出过一次**（unreadable → medium、
                    # missing → info），在这一区重复列出是为了让读者一眼看全"哪些没结论"，
                    # 标"已计入"避免被当成漏算。真正不计入告警数的是下面三类。
                    "counted": True,
                }
            )

        for alert in (*self.alerts, *self.suppressed):
            reason = alert.undetermined_reason
            if reason is None:
                continue
            items.append(
                {
                    "kind": "check",
                    "object": f"{alert.rule_id} · {alert.subject}",
                    "status": "undetermined",
                    "reason": reason,
                    "hint": UNDETERMINED_HINTS["mode"]
                    if "权限位" in reason
                    else UNDETERMINED_HINTS["subcheck"],
                    "counted": False,
                }
            )

        for checkpoint in self.pending_checkpoints:
            rule_id = str(checkpoint.get("rule_id", "?"))
            done = checkpoint.get("done", 0)
            total = checkpoint.get("total") or "?"
            items.append(
                {
                    "kind": "resume",
                    "object": rule_id,
                    "status": "pending",
                    "reason": f"断点已保存，本轮算到 {done}/{total} 个文件后被打断",
                    "hint": UNDETERMINED_HINTS["resume"],
                    "counted": False,
                }
            )

        for rule_id in self.unimplemented:
            items.append(
                {
                    "kind": "unimplemented",
                    "object": rule_id,
                    "status": "not_run",
                    "reason": "该规则没有 checker，本轮完全没有执行",
                    "hint": UNDETERMINED_HINTS["unimplemented"],
                    "counted": False,
                }
            )

        return items

    @property
    def total(self) -> int:
        """计入告警数的总数（不含未判定）。"""
        return len(self.active())

    def unmapped(self) -> list[Alert]:
        """没有挂任何等保条款的告警（报告里单列"安全增强项"，不进合规矩阵）。"""
        return [a for a in self.active() if not a.compliance]

    def rule_ids(self) -> list[str]:
        """有结论的规则（**含冷静期抑制的**），报告的「命中规则数」用它。

        不能用 ``active()`` 单看告警区：守护模式第二轮所有结论都在抑制区，
        那一刻 ``active()`` 是空的，报告头会写「命中规则数 0」——
        与第 4 节列着 13 条抑制告警直接矛盾。抑制不等于没命中。
        """
        return sorted(
            {a.rule_id for a in (*self.alerts, *self.suppressed) if not a.is_undetermined}
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at.isoformat(),
            "dry_run": self.dry_run,
            "host": self.host_label,
            "platform": self.platform,
            "permission_inspectable": self.permission_inspectable,
            "stats": self.stats,
            "counts": self.counts(),
            "raw_counts": self.raw_counts(),
            "total": self.total,
            "conclusion_complete": self.conclusion_complete,
            "undetermined": self.undetermined_items(),
            "checkpoints": list(self.checkpoints),
            "unimplemented": list(self.unimplemented),
            "delivery_errors": list(self.delivery_errors),
            "alerts": [a.to_dict() for a in self.active()],
            "undetermined_alerts": [a.to_dict() for a in self.undetermined_alerts()],
            "suppressed": [a.to_dict() for a in self.suppressed_active()],
        }
