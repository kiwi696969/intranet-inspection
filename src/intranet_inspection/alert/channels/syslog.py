"""Syslog 告警通道：每条告警一行，投给中心日志平台。

**为什么不用 ``logging.handlers.SysLogHandler``**：它按 ``record.levelname`` 字符串去查
内部映射表，而我们的四级 ``high/medium/low/info`` 只有 ``info`` 恰好撞上标准名，
其余要么 KeyError、要么得自己 ``addLevelName`` 去污染全局命名 —— 一次配置写错就变成
运行期异常。RFC 5424 的报文本来就不复杂，自己拼比绕它的怪癖便宜，而且能测。

报文格式（RFC 5424，rsyslog / ELK / 态势感知都能解）::

    <PRI>1 2026-11-13T14:20:00Z web-01 intranet-inspection - - - rule="ssh_brute_force" ...

**UDP 是不可靠的，这一点必须写在文档里而不是藏在代码里。**
``SOCK_DGRAM`` 下发送成功只代表"本机把包交给网卡了"，丢包、对端没起、防火墙拦掉都不会
报错。所以审计与取证仍然以文件通道为准，syslog 是"顺带送一份给平台"，不是唯一副本。
契约 §二「不许因通道故障丢告警」靠的是多通道并行 + 失败留痕，不是指望 UDP 可靠。

等级映射：高 → ``err``(3)、中 → ``warning``(4)、低 → ``notice``(5)、信息 → ``info``(6)。
不用 ``crit``(2)：那在多数平台上会触发短信/电话升级，而"高危"在我们的定义里是
"需要当天处置"，不是"生产已经中断"。
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from datetime import timezone
from typing import Sequence

from ..models import SEVERITY_ORDER, Alert, AlertBundle, severity_label

SOCKTYPE_CHOICES = {"udp": socket.SOCK_DGRAM, "tcp": socket.SOCK_STREAM}

#: 我们的四级 → syslog severity 数字（RFC 5424 §6.2.1）。见模块说明，high 用 err 不用 crit。
SEVERITY_TO_SYSLOG: dict[str, int] = {"high": 3, "medium": 4, "low": 5, "info": 6}

#: facility 取值就是 PRI 里的那一段（已乘 8）：local0 = 16*8 = 128
FACILITY_CHOICES: dict[str, int] = {
    "kern": 0,
    "user": 8,
    "mail": 16,
    "daemon": 24,
    "auth": 32,
    "syslog": 40,
    "lpr": 48,
    "news": 56,
    "uucp": 64,
    "cron": 72,
    "authpriv": 80,
    "local0": 128,
    "local1": 136,
    "local2": 144,
    "local3": 152,
    "local4": 160,
    "local5": 168,
    "local6": 176,
    "local7": 184,
}


def _quote(value: object) -> str:
    """``key="value"`` 里的值：空格、引号、换行都得处理，否则一条日志会被切错字段。"""
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    text = text.replace("\r", " ").replace("\n", " ")
    return f'"{text}"'


@dataclass
class SyslogChannel:
    """一条告警一个报文，投到 ``host:port``。``dry_run`` 时只格式化不发送。"""

    host: str = "127.0.0.1"
    port: int = 514
    protocol: str = "udp"
    facility: str = "local0"
    tag: str = "intranet-inspection"
    dry_run: bool = False
    #: UDP 单包上限。超过就截断并显式打 ``truncated=1`` ——
    #: 悄悄截断会让平台侧看到的标题是半句，"半句标题"比缺一条更误导。
    max_bytes: int = 1024
    #: 送平台的级别下限。默认 ``info``（全量）。
    #:
    #: 和 SMTP 的 ``medium`` 不同，这里**故意不砍低危**：syslog 是日志平台不是通知渠道，
    #: 平台的价值在于"一个高危前后有多少低危"这类关联分析，砍掉低危等于破坏前提。
    #: "要不要现在通知人"由 SMTP 决定，"全量留档做关联"由这里决定，分工不重叠。
    min_severity: str = "info"
    name: str = "syslog"

    def __post_init__(self) -> None:
        if self.protocol not in SOCKTYPE_CHOICES:
            raise ValueError(
                f"protocol 只能是 {sorted(SOCKTYPE_CHOICES)}，收到 {self.protocol!r}"
            )
        if self.facility not in FACILITY_CHOICES:
            raise ValueError(f"facility 只能是 {sorted(FACILITY_CHOICES)}，收到 {self.facility!r}")
        if self.min_severity not in SEVERITY_TO_SYSLOG:
            raise ValueError(
                f"min_severity 只能是 high/medium/low/info，收到 {self.min_severity!r}"
            )

    # ------------------------------------------------------------ 渲染
    def format_line(self, alert: Alert, bundle: AlertBundle) -> str:
        """固定字段顺序。采集器按 key 取，顺序变了不影响，但人眼看日志时顺序就是可读性。"""
        parts = [
            f"rule={_quote(alert.rule_id)}",
            f"severity={_quote(alert.severity.value)}",
            f"severity_label={_quote(severity_label(alert.severity))}",
            f"host={_quote(bundle.host_label)}",
            f"subject={_quote(alert.subject)}",
            f"clauses={_quote(','.join(alert.compliance) or '-')}",
            f"fingerprint={_quote(alert.fingerprint)}",
            f"occurrences={alert.occurrences}",
            f"title={_quote(alert.title)}",
            f"run_at={_quote(bundle.generated_at.isoformat())}",
        ]
        if alert.evidence.locations:
            parts.append(f"location={_quote(alert.evidence.locations[0])}")
        if not bundle.conclusion_complete:
            # 一条告警本身没问题，但它所在的这一轮没跑完 —— 这条标记告诉平台
            # "别把这批数据当成完整的一轮"，否则平台侧的告警数会看起来"变少了"
            parts.append("run_complete=0")
        return " ".join(parts)

    def datagram(self, alert: Alert, bundle: AlertBundle) -> bytes:
        """拼一条 RFC 5424 报文。"""
        pri = FACILITY_CHOICES[self.facility] + SEVERITY_TO_SYSLOG[alert.severity.value]
        # RFC 5424 的 TIMESTAMP 带时区。这里统一转 UTC 再标 Z ——
        # 直接对本地时间 strftime 加 "Z" 是谎报时区，平台侧排序会错 8 小时。
        stamp = bundle.generated_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        # NILVALUE（"-"）占位：VERSION 之后的 hostname 用真实主机名，app-name 用 tag，
        # PROCID / MSGID / STRUCTURED-DATA 都没有就用 "-"
        body = self.format_line(alert, bundle).encode("utf-8")
        head = f"<{pri}>1 {stamp} {bundle.host_label} {self.tag} - - - ".encode("utf-8")
        raw = head + body
        if len(raw) <= self.max_bytes:
            return raw
        # 留出 " truncated=1" 的位置，避免截断把一个字段切成半个 key
        tail = b" truncated=1"
        keep = self.max_bytes - len(tail)
        return raw[:keep] + tail

    def scoped(self, bundle: AlertBundle) -> list[Alert]:
        """按 ``min_severity`` 取本轮要送的告警。未判定条目不在 ``by_severity`` 里。"""
        floor = SEVERITY_TO_SYSLOG.get(self.min_severity)
        if floor is None:
            raise ValueError(
                f"min_severity 只能是 high/medium/low/info，收到 {self.min_severity!r}"
            )
        return [
            alert
            for level in SEVERITY_ORDER
            for alert in bundle.by_severity(level)
            if SEVERITY_TO_SYSLOG[alert.severity.value] <= floor
        ]

    def payload(self, bundle: AlertBundle) -> list[bytes]:
        """一轮的全部报文。空轮次返回空列表（不假装发过心跳）。"""
        return [self.datagram(alert, bundle) for alert in self.scoped(bundle)]

    # ------------------------------------------------------------ 投递
    def emit(self, bundle: AlertBundle) -> int:
        frames = self.payload(bundle)
        if not frames:
            return 0
        if self.dry_run:
            return len(frames)

        sock_type = SOCKTYPE_CHOICES[self.protocol]
        with socket.socket(socket.AF_INET, sock_type) as sock:
            if sock_type == socket.SOCK_STREAM:
                sock.settimeout(5.0)
                sock.connect((self.host, self.port))
                for frame in frames:
                    sock.sendall(frame + b"\n")
            else:
                for frame in frames:
                    sock.sendto(frame, (self.host, self.port))
        return len(frames)


__all__: Sequence[str] = [
    "FACILITY_CHOICES",
    "SEVERITY_TO_SYSLOG",
    "SOCKTYPE_CHOICES",
    "SyslogChannel",
]
