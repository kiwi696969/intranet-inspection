"""SMTP 告警通道：把一轮告警发成一封邮件。

三个刻意的决定，每个都对应一种现场会踩的坑：

**1. 无告警的轮次默认不发信**（``notify_when_empty=False``）
每天一封"本轮无告警"听起来负责，实际结果是收件人三天后开始忽略这个发件人，
真实告警到达时也一样被忽略。要"心跳"就把这个开关打开，让它成为一个**明确的选择**。

**2. 正文里日志原文必须转义**
``subject`` / ``detail`` 里有大量来自被巡检机器的字符串 —— 攻击者的 UA、可疑 URL、
命令内容。原样拼进 HTML 等于给了对方一个往运维邮箱塞标记的机会（最轻是排版崩，
最坏是伪造一条"已处置"的批示）。所有取值过 :func:`html.escape`，这一条有测试守着。

**3. 发送失败不在这里重试**
``emit`` 抛异常，由流水线记进 ``delivery_errors`` 并在报告里展示。通道内部重试会让
一次巡检在网络抖动时卡住几分钟，而且"重试三次全失败"和"一次就失败"对运维是同一件事：
**这封信没发出去**。要重试是上层调度的事。

安全级别 ``security`` 取 ``none`` / ``starttls`` / ``ssl``，对应 25 / 587 / 465 三个常见端口。
"""

from __future__ import annotations

import html
import smtplib
from dataclasses import dataclass, field, replace
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Sequence

from ...models import Severity
from ..models import SEVERITY_ORDER, Alert, AlertBundle, severity_label

SECURITY_CHOICES = ("none", "starttls", "ssl")


def _local(moment) -> str:
    """转本地时区再格式化 —— 与报告层 ``report.generator._fmt`` 同口径。

    ``AlertBundle.generated_at`` 是 UTC。邮件主题直接印 UTC 会写"06:11"，
    而报告里写"14:11"，同一次巡检在两个地方显示不同时刻，收件人第一反应是
    "这是上一次的吧"。宁可两边都多一层转换，也不要两套时间。
    """
    return moment.astimezone().strftime("%Y-%m-%d %H:%M")


def _local_full(moment) -> str:
    return moment.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def _row(alert: Alert) -> tuple[str, str, str, str, str]:
    return (
        severity_label(alert.severity),
        alert.rule_id,
        alert.subject,
        "、".join(alert.compliance) or "—",
        alert.title,
    )


@dataclass
class SmtpChannel:
    """一封邮件承载一轮告警。``dry_run`` 时只渲染不发送（演示与联调用）。"""

    host: str = "localhost"
    sender: str = "inspect@localhost"
    recipients: Sequence[str] = field(default_factory=list)
    port: int = 25
    username: str | None = None
    password: str | None = None
    security: str = "none"
    subject_prefix: str = "[内网巡检]"
    timeout: float = 10.0
    #: 只把**这个级别及以上**的告警写进邮件。默认 ``medium``。
    #:
    #: 为什么不发全部：low 与 info 的设计意图就是"只入库、看日报"。把每一条 SUID 基线外
    #: 新增都塞进每封邮件，结果是邮件被当成噪声，而高风险那几封也跟着被跳过。
    #: 邮件是"要人现在动手"的通道，不是归档通道 —— 归档是 file / jsonl 那两个通道的职责。
    min_severity: str = "medium"
    notify_when_empty: bool = False
    dry_run: bool = False
    name: str = "smtp"

    def __post_init__(self) -> None:
        if self.security not in SECURITY_CHOICES:
            raise ValueError(
                f"security 只能是 {SECURITY_CHOICES}，收到 {self.security!r}"
                "（写成 'tls' / 'startTLS' 这类近义词会在连接时才炸，那时配置已经发到现场了）"
            )
        if self.min_severity not in {s.value for s in Severity}:
            raise ValueError(
                f"min_severity 只能是 high/medium/low/info，收到 {self.min_severity!r}"
            )

    # ------------------------------------------------------------ 过滤
    def scoped(self, bundle: AlertBundle) -> AlertBundle:
        """按 ``min_severity`` 裁一份视图。**所有渲染都必须基于它**。

        不裁的话会出现"主题写 18 条、正文只列 3 条"—— 收件人第一反应是邮件被截断了，
        然后他会去翻完整报告。一封需要"再解释一下"的邮件等于没发。
        """
        floor = Severity(self.min_severity).rank
        alerts = [a for a in bundle.alerts if a.severity.rank >= floor]
        suppressed = [a for a in bundle.suppressed if a.severity.rank >= floor]
        return replace(bundle, alerts=alerts, suppressed=suppressed)

    # ------------------------------------------------------------ 渲染
    def subject(self, bundle: AlertBundle) -> str:
        counts = bundle.counts()
        head = f"{self.subject_prefix} "
        if counts["high"]:
            head += f"[高 {counts['high']}] "
        head += (
            f"告警 {bundle.total} 条（高 {counts['high']} / 中 {counts['medium']}"
            f" / 低 {counts['low']} / 信息 {counts['info']}）"
        )
        head += f" · {bundle.host_label} · {_local(bundle.generated_at)}"
        return head

    def body_text(self, bundle: AlertBundle) -> str:
        """纯文本正文。邮件客户端关掉 HTML 时看到的就是这份，信息量不能打折。"""
        lines: list[str] = []
        lines.append(f"受检主机：{bundle.host_label}")
        lines.append(f"巡检时间：{_local_full(bundle.generated_at)}")
        lines.append(
            f"告警合计：{bundle.total} 条"
            f"（高 {bundle.counts()['high']} / 中 {bundle.counts()['medium']}"
            f" / 低 {bundle.counts()['low']} / 信息 {bundle.counts()['info']}）"
        )
        if bundle.suppressed:
            lines.append(
                f"另有 {bundle.suppressed_count} 条在冷静期内被抑制（抑制不等于没发生，明细见报告第 4 节）"
            )
        if not bundle.conclusion_complete:
            lines.append("")
            lines.append("⚠️ 本轮结论不完整：有断点未跑完或规则未实现，"
                         "下面「未发现」只对已跑到的部分成立。")

        for level in SEVERITY_ORDER:
            items = [a for a in bundle.alerts if a.severity is level]
            if not items:
                continue
            lines.append("")
            lines.append(f"── {severity_label(level)}（{len(items)} 条）──")
            for alert in items:
                lines.append(f"· [{alert.rule_id}] {alert.subject}：{alert.title}")
                if alert.compliance:
                    lines.append(f"  等保条款：{'、'.join(alert.compliance)}")
                if alert.evidence.locations:
                    lines.append(f"  证据位置：{alert.evidence.locations[0]}")
                if alert.evidence.reproduce:
                    lines.append(f"  复现：{alert.evidence.reproduce}")

        entries = bundle.undetermined_items()
        if entries:
            lines.append("")
            lines.append(f"── 未能判定 / 需人工确认（{len(entries)} 项，不计入告警数）──")
            for item in entries:
                lines.append(f"· {item['object']}：{item['reason']}")

        if bundle.delivery_errors:
            lines.append("")
            lines.append("── 通道投递异常 ──")
            for item in bundle.delivery_errors:
                lines.append(f"· {item}")
        return "\n".join(lines)

    def body_html(self, bundle: AlertBundle) -> str:
        """HTML 正文。**每一个来自日志的取值都过 html.escape**（见模块说明第 2 条）。"""
        c = bundle.counts()
        parts = [
            '<div style="font-family:-apple-system,Segoe UI,Microsoft YaHei,sans-serif;'
            'font-size:14px;color:#222">',
            f"<h2 style=\"margin:0 0 8px\">{html.escape(self.subject_prefix)} 巡检告警</h2>",
            "<table cellpadding=\"4\" style=\"border-collapse:collapse;font-size:13px\">",
            f"<tr><td>受检主机</td><td><b>{html.escape(bundle.host_label)}</b></td></tr>",
            f"<tr><td>巡检时间</td><td>{_local_full(bundle.generated_at)}</td></tr>",
            f"<tr><td>告警合计</td><td>{bundle.total} 条"
            f"（高 {c['high']} / 中 {c['medium']} / 低 {c['low']} / 信息 {c['info']}）</td></tr>",
        ]
        if bundle.suppressed:
            parts.append(
                f"<tr><td>冷静期抑制</td><td>{bundle.suppressed_count} 条"
                "（不等于没发生）</td></tr>"
            )
        parts.append("</table>")

        if not bundle.conclusion_complete:
            parts.append(
                '<p style="background:#fff4e5;border-left:4px solid #d97706;padding:8px">'
                "⚠️ <b>本轮结论不完整</b>：有断点未跑完或规则未实现，"
                "下面「未发现」只对已跑到的部分成立。</p>"
            )

        for level in SEVERITY_ORDER:
            items = [a for a in bundle.alerts if a.severity is level]
            if not items:
                continue
            parts.append(f"<h3 style=\"margin:16px 0 6px\">{severity_label(level)}（{len(items)} 条）</h3>")
            parts.append(
                '<table cellpadding="5" style="border-collapse:collapse;width:100%;font-size:13px">'
                '<tr style="background:#f3f4f6;text-align:left">'
                "<th>级别</th><th>规则</th><th>对象</th><th>等保条款</th><th>说明</th></tr>"
            )
            for alert in items:
                cells = "".join(f"<td>{html.escape(v)}</td>" for v in _row(alert))
                parts.append(f"<tr style=\"border-top:1px solid #e5e7eb\">{cells}</tr>")
            parts.append("</table>")

        entries = bundle.undetermined_items()
        if entries:
            parts.append(
                f"<h3 style=\"margin:16px 0 6px\">未能判定 / 需人工确认"
                f"（{len(entries)} 项，不计入告警数）</h3>"
            )
            parts.append("<ul style=\"margin:0;padding-left:20px\">")
            for item in entries:
                parts.append(
                    f"<li><b>{html.escape(str(item['object']))}</b>："
                    f"{html.escape(str(item['reason']))}</li>"
                )
            parts.append("</ul>")

        if bundle.delivery_errors:
            parts.append("<h3 style=\"margin:16px 0 6px\">通道投递异常</h3><ul style=\"padding-left:20px\">")
            for item in bundle.delivery_errors:
                parts.append(f"<li>{html.escape(item)}</li>")
            parts.append("</ul>")

        parts.append(
            '<p style="color:#6b7280;font-size:12px;margin-top:16px">'
            "本邮件由内网安全巡检系统自动生成；完整证据链与合规矩阵见同轮报告。</p></div>"
        )
        return "".join(parts)

    def build_message(self, bundle: AlertBundle) -> EmailMessage:
        message = EmailMessage()
        message["Subject"] = self.subject(bundle)
        message["From"] = self.sender
        message["To"] = ", ".join(self.recipients)
        message["Date"] = formatdate(localtime=True)
        message["Message-ID"] = make_msgid(domain="intranet-inspection")
        message.set_content(self.body_text(bundle))
        message.add_alternative(self.body_html(bundle), subtype="html")
        return message

    # ------------------------------------------------------------ 投递
    def emit(self, bundle: AlertBundle) -> int:
        if not self.recipients:
            raise ValueError(
                "smtp 通道没有配置收件人（alert.channels.smtp.recipients 为空）——"
                "空收件人不会报错，只会安静地什么都没发生"
            )
        scoped = self.scoped(bundle)
        if not scoped.alerts and not self.notify_when_empty:
            return 0

        message = self.build_message(scoped)
        if self.dry_run:
            return len(scoped.alerts)
        self._send(message)
        return len(scoped.alerts)

    def _send(self, message: EmailMessage) -> None:
        if self.security == "ssl":
            client: smtplib.SMTP = smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout)
        else:
            client = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
        try:
            client.ehlo()
            if self.security == "starttls":
                client.starttls()
                client.ehlo()
            if self.username:
                client.login(self.username, self.password or "")
            client.send_message(message)
        finally:
            # quit 本身可能抛（连接已断），不能让它盖住 send 的异常 ——
            # 那会把"认证失败"报成"连接关闭失败"，排查方向直接跑偏
            try:
                client.quit()
            except Exception:  # noqa: BLE001
                client.close()


__all__ = ["SECURITY_CHOICES", "SmtpChannel"]
