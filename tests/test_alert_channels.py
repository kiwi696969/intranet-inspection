"""告警通道测试：SMTP 与 Syslog（C 侧，2026-11-13）。

这一组用例守三件事：

1. **同一份数据** —— 两个通道渲染的都是 ``AlertBundle``，不许各自少字段，
   否则"邮件里说的"和"库里存的"成了两件事；
2. **失败要吵** —— 缺收件人、配置写错在 ``emit`` 前就报错，不许安静地什么都不发；
3. **日志内容是不可信输入** —— ``subject`` / ``title`` 里可能是攻击者控制的 UA 或 URL，
   进 HTML 必须转义。

网络全部走本地回环或替身，不依赖外部服务。
"""

from __future__ import annotations

import socket
from datetime import datetime, timezone

import pytest

from intranet_inspection.alert.channels.smtp import SmtpChannel
from intranet_inspection.alert.channels.syslog import FACILITY_CHOICES, SyslogChannel
from intranet_inspection.alert.models import Alert, AlertBundle
from intranet_inspection.models import Evidence, Finding, Severity

NOW = datetime(2026, 11, 13, 14, 0, 0, tzinfo=timezone.utc)


def make_alert(
    rule_id: str = "ssh_brute_force",
    level: Severity = Severity.HIGH,
    subject: str = "192.168.96.1",
    title: str = "SSH 暴力破解",
    compliance: list[str] | None = None,
    host: str = "web-01",
) -> Alert:
    finding = Finding(
        rule_id=rule_id,
        level=level,
        title=title,
        subject=subject,
        host=host,
        compliance=compliance if compliance is not None else ["8.1.4.1", "8.1.4.4"],
        evidence=Evidence(
            locations=[f"/var/log/auth.log:12"],
            raw_lines=["Failed password for root from 192.168.96.1"],
            reproduce="grep 'Failed password' /var/log/auth.log",
        ),
    )
    return Alert(finding=finding, severity=level, severity_reason=["规则声明 high"])


def make_bundle(*alerts: Alert, **kwargs) -> AlertBundle:
    return AlertBundle(alerts=list(alerts), generated_at=NOW, dry_run=True, **kwargs)


# ------------------------------------------------------------------ SMTP


def test_smtp_rejects_empty_recipients() -> None:
    """空收件人不会报错，只会安静地什么都没发生 —— 所以必须在发之前拦住。"""
    channel = SmtpChannel(recipients=[], dry_run=True)
    with pytest.raises(ValueError, match="收件人"):
        channel.emit(make_bundle(make_alert()))


def test_smtp_rejects_near_miss_security_names() -> None:
    with pytest.raises(ValueError, match="security"):
        SmtpChannel(security="tls")


def test_smtp_silent_on_empty_round() -> None:
    """无告警不发电邮：否则收件人三天后就开始忽略这个发件人。"""
    channel = SmtpChannel(recipients=["ops@example.com"], dry_run=True)
    assert channel.emit(make_bundle()) == 0


def test_smtp_can_send_heartbeat_when_asked() -> None:
    channel = SmtpChannel(recipients=["ops@example.com"], dry_run=True, notify_when_empty=True)
    channel.emit(make_bundle())  # 不抛即可；返回条数 0 是"这封信里没有告警"
    assert channel.build_message(make_bundle()).get_content_type() == "multipart/alternative"


def test_smtp_subject_carries_counts_and_host() -> None:
    bundle = make_bundle(
        make_alert(level=Severity.HIGH),
        make_alert(rule_id="sshd_weak_config", level=Severity.MEDIUM, subject="sshd"),
        host="web-01",
    )
    subject = SmtpChannel(recipients=["o@e.com"]).subject(bundle)
    assert "[高 1]" in subject
    assert "高 1" in subject and "中 1" in subject
    assert "web-01" in subject


def test_smtp_body_lists_every_alert_with_clauses() -> None:
    bundle = make_bundle(make_alert(), make_alert(rule_id="cron_suspicious", subject="/etc/cron.d/x"))
    text = SmtpChannel(recipients=["o@e.com"]).body_text(bundle)
    assert "ssh_brute_force" in text
    assert "cron_suspicious" in text
    assert "8.1.4.1" in text
    assert "复现：" in text


def test_smtp_html_escapes_log_derived_values() -> None:
    """``subject`` 来自日志，攻击者能控制它 —— 原样拼进 HTML 等于把邮箱交给对方。

    最轻是排版崩（``<div>`` 未闭合），最坏是伪造一条带样式的"已处置"批示。
    """
    evil = make_alert(subject='<script>alert(1)</script>', title='" onclick="x')
    html = SmtpChannel(recipients=["o@e.com"]).body_html(make_bundle(evil))
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert 'onclick="x' not in html


def test_smtp_min_severity_filters_low_and_info() -> None:
    """low / info 的设计意图是"只入库"，不该把邮件变成噪声。"""
    bundle = make_bundle(
        make_alert(level=Severity.HIGH),
        make_alert(rule_id="suid_unexpected", level=Severity.LOW, subject="/usr/bin/x"),
        make_alert(rule_id="world_writable_sensitive", level=Severity.INFO, subject="/etc/passwd"),
    )
    channel = SmtpChannel(recipients=["o@e.com"], dry_run=True)
    scoped = channel.scoped(bundle)
    assert [a.rule_id for a in scoped.alerts] == ["ssh_brute_force"]
    # 主题与正文必须基于裁过的视图，否则"主题写 3 条、正文列 1 条"会被当成邮件被截断
    assert "告警 1 条" in channel.subject(scoped)
    assert "suid_unexpected" not in channel.body_text(scoped)


def test_smtp_all_low_is_nothing_to_send() -> None:
    bundle = make_bundle(make_alert(level=Severity.LOW, subject="/usr/bin/x"))
    channel = SmtpChannel(recipients=["o@e.com"], dry_run=True)
    assert channel.emit(bundle) == 0


def test_smtp_min_severity_configurable_to_low() -> None:
    bundle = make_bundle(make_alert(level=Severity.LOW, subject="/usr/bin/x"))
    channel = SmtpChannel(recipients=["o@e.com"], dry_run=True, min_severity="low")
    assert channel.emit(bundle) == 1


def test_smtp_rejects_unknown_min_severity() -> None:
    with pytest.raises(ValueError, match="min_severity"):
        SmtpChannel(min_severity="critical")


def test_smtp_mentions_incomplete_conclusion() -> None:
    bundle = make_bundle(make_alert(), unimplemented=("some_rule",))
    assert not bundle.conclusion_complete
    text = SmtpChannel(recipients=["o@e.com"]).body_text(bundle)
    assert "结论不完整" in text


def test_smtp_surfaces_delivery_errors() -> None:
    """前一个通道挂了、这个通道还能发 —— 邮件里必须写出来，否则运维不知道证据缺了一块。"""
    bundle = make_bundle(make_alert())
    bundle.delivery_errors.append("syslog: connection refused")
    assert "connection refused" in SmtpChannel(recipients=["o@e.com"]).body_text(bundle)


def test_smtp_dry_run_does_not_touch_network(monkeypatch: pytest.MonkeyPatch) -> None:
    import smtplib

    def boom(*args, **kwargs):  # pragma: no cover - 走到就是失败
        raise AssertionError("dry_run 不该连 SMTP")

    monkeypatch.setattr(smtplib, "SMTP", boom)
    monkeypatch.setattr(smtplib, "SMTP_SSL", boom)
    assert SmtpChannel(recipients=["o@e.com"], dry_run=True).emit(make_bundle(make_alert())) == 1


class FakeSMTP:
    """记录调用顺序的替身。不验证顺序的话，"先 login 后 starttls"这种错也能过测试。"""

    instances: list["FakeSMTP"] = []

    def __init__(self, host: str, port: int, timeout: float = 0) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self.calls: list[str] = []
        self.message = None
        FakeSMTP.instances.append(self)

    def ehlo(self) -> None:
        self.calls.append("ehlo")

    def starttls(self) -> None:
        self.calls.append("starttls")

    def login(self, user: str, password: str) -> None:
        self.calls.append(f"login:{user}")

    def send_message(self, message) -> None:
        self.calls.append("send")
        self.message = message

    def quit(self) -> None:
        self.calls.append("quit")

    def close(self) -> None:
        self.calls.append("close")


def test_smtp_starttls_order_and_login(monkeypatch: pytest.MonkeyPatch) -> None:
    import smtplib

    FakeSMTP.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    channel = SmtpChannel(
        host="mail.example.com",
        recipients=["o@e.com"],
        security="starttls",
        username="u",
        password="p",
    )
    assert channel.emit(make_bundle(make_alert())) == 1
    calls = FakeSMTP.instances[0].calls
    # starttls 必须在 login 之前：先发密码再升级加密等于明文传密码
    assert calls.index("starttls") < calls.index("login:u")
    assert calls[-1] == "quit"


def test_smtp_ssl_uses_smtp_ssl(monkeypatch: pytest.MonkeyPatch) -> None:
    import smtplib

    FakeSMTP.instances.clear()
    monkeypatch.setattr(smtplib, "SMTP_SSL", FakeSMTP)
    channel = SmtpChannel(recipients=["o@e.com"], security="ssl", port=465)
    assert channel.emit(make_bundle(make_alert())) == 1
    assert FakeSMTP.instances[0].port == 465


def test_smtp_quit_failure_does_not_mask_send_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """``quit`` 抛错不能盖住原来的异常 —— 否则"认证失败"会被报成"连接关闭失败"。"""
    import smtplib

    class Failing(FakeSMTP):
        def send_message(self, message) -> None:
            self.calls.append("send")
            raise smtplib.SMTPAuthenticationError(535, b"auth failed")

        def quit(self) -> None:
            raise OSError("already closed")

    monkeypatch.setattr(smtplib, "SMTP", Failing)
    with pytest.raises(smtplib.SMTPAuthenticationError):
        SmtpChannel(recipients=["o@e.com"]).emit(make_bundle(make_alert()))


# ------------------------------------------------------------------ Syslog


def test_syslog_pri_encodes_facility_and_severity() -> None:
    """local0(128) + err(3) = 131。PRI 算错的话平台侧的等级会整体偏一档。"""
    bundle = make_bundle(make_alert(level=Severity.HIGH))
    frame = SyslogChannel(dry_run=True).datagram(bundle.alerts[0], bundle)
    assert frame.startswith(b"<131>1 ")


def test_syslog_severity_mapping_uses_err_not_crit() -> None:
    from intranet_inspection.alert.channels.syslog import SEVERITY_TO_SYSLOG

    # high 用 err(3)：crit(2) 在多数平台会触发短信/电话升级，而"高危"是当天处置而非生产中断
    assert SEVERITY_TO_SYSLOG == {"high": 3, "medium": 4, "low": 5, "info": 6}


def test_syslog_line_carries_all_fields() -> None:
    bundle = make_bundle(make_alert(host="web-01"), host="web-01")
    line = SyslogChannel().format_line(bundle.alerts[0], bundle)
    for key in ("rule=", "severity=", "host=", "subject=", "clauses=", "fingerprint=", "run_at="):
        assert key in line
    assert '"ssh_brute_force"' in line
    assert "8.1.4.1,8.1.4.4" in line


def test_syslog_quotes_and_newlines_are_neutralised() -> None:
    """换行会把一行日志切成两行，采集器就多出一条没有字段的垃圾。"""
    alert = make_alert(subject='evil"\nrule="fake')
    line = SyslogChannel().format_line(alert, make_bundle(alert))
    assert "\n" not in line
    assert '\\"' in line


def test_syslog_truncates_long_message_with_marker() -> None:
    alert = make_alert(title="很长的标题" * 200)
    frame = SyslogChannel(max_bytes=200).datagram(alert, make_bundle(alert))
    assert len(frame) <= 200
    assert frame.endswith(b" truncated=1")


def test_syslog_rejects_bad_protocol_and_facility() -> None:
    with pytest.raises(ValueError, match="protocol"):
        SyslogChannel(protocol="sctp")
    with pytest.raises(ValueError, match="facility"):
        SyslogChannel(facility="local9")


def test_syslog_skips_undetermined_entries() -> None:
    """未判定条目不是告警，不该往中心平台推 —— 否则平台侧会多出一批"信息"噪声。"""
    from intranet_inspection.alert.models import undetermined_reason

    alert = make_alert(rule_id="suid_scan", level=Severity.INFO, subject="/usr/bin/x",
                       title="权限位未知，本轮无法判定")
    assert undetermined_reason(alert.finding) is not None
    bundle = make_bundle(alert)
    assert SyslogChannel().payload(bundle) == []


def test_syslog_udp_end_to_end_loopback() -> None:
    """真的发一次，收得到 —— 只测格式化的话，socket 参数写反了也发现不了。"""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(3.0)
    port = server.getsockname()[1]
    try:
        bundle = make_bundle(make_alert(), make_alert(rule_id="cron_suspicious", subject="/etc/cron.d/x"))
        sent = SyslogChannel(host="127.0.0.1", port=port).emit(bundle)
        assert sent == 2
        received = [server.recv(4096) for _ in range(2)]
    finally:
        server.close()
    assert all(frame.startswith(b"<131>1 ") for frame in received)
    assert any(b"cron_suspicious" in frame for frame in received)


def test_syslog_dry_run_does_not_open_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args, **kwargs):  # pragma: no cover - 走到就是失败
        raise AssertionError("dry_run 不该建 socket")

    monkeypatch.setattr(socket, "socket", boom)
    assert SyslogChannel(dry_run=True).emit(make_bundle(make_alert())) == 1


# ------------------------------------------------------------------ 装配


def test_default_channels_puts_files_first(tmp_path) -> None:
    """归档通道永远先于网络通道：网络全挂时也必须留下证据。"""
    from intranet_inspection.alert.channels import default_channels

    channels = default_channels(
        tmp_path / "alerts",
        jsonl=tmp_path / "a.jsonl",
        smtp=SmtpChannel(recipients=["o@e.com"], dry_run=True),
        syslog=SyslogChannel(dry_run=True),
    )
    assert [c.name for c in channels] == ["file", "jsonl", "smtp", "syslog"]


def test_default_channels_omits_unconfigured(tmp_path) -> None:
    """没配的通道就不存在，而不是"配了个空对象然后永远不发"。"""
    from intranet_inspection.alert.channels import default_channels

    assert [c.name for c in default_channels(tmp_path)] == ["file"]


def test_pipeline_records_channel_failure_without_dropping_alerts(tmp_path) -> None:
    """通道挂了 → 记录在 delivery_errors，告警本身一条不少（契约 §二）。"""
    from intranet_inspection.alert import AlertPipeline
    from intranet_inspection.alert.channels import FileChannel

    class Exploding:
        name = "boom"

        def emit(self, bundle) -> int:
            raise OSError("network down")

    pipeline = AlertPipeline(channels=[FileChannel(directory=tmp_path / "a"), Exploding()])
    bundle = pipeline.run([make_alert().finding], dry_run=False)
    assert bundle.total == 1
    assert any("boom" in e and "network down" in e for e in bundle.delivery_errors)
    # 文件通道先跑，所以证据仍然在
    assert list((tmp_path / "a").glob("alerts-*.json"))


# ------------------------------------------------------------------ 时间与级别口径


def test_smtp_subject_shows_local_time_not_utc() -> None:
    """``generated_at`` 是 UTC，但邮件主题要印本地时间。

    印 UTC 的话同一次巡检邮件写 06:11、报告写 14:11，收件人会以为手上是上一轮的东西。
    """
    bundle = make_bundle(make_alert())
    subject = SmtpChannel(recipients=["o@e.com"]).subject(bundle)
    expected = NOW.astimezone().strftime("%Y-%m-%d %H:%M")
    utc_shown = NOW.strftime("%Y-%m-%d %H:%M")
    assert expected in subject
    if utc_shown != expected:
        assert utc_shown not in subject


def test_syslog_timestamp_is_utc_with_z() -> None:
    """RFC 5424 的 TIMESTAMP 带时区。对本地时间直接加 Z 会让平台侧排序错 8 小时。"""
    bundle = make_bundle(make_alert())
    frame = SyslogChannel(dry_run=True).datagram(bundle.alerts[0], bundle).decode()
    assert " 2026-11-13T14:00:00Z " in frame


def test_syslog_sends_info_by_default() -> None:
    """syslog 去的是日志平台，低危/信息要保留 —— 否则"高危前后有多少低危"就分析不了。"""
    bundle = make_bundle(
        make_alert(level=Severity.HIGH),
        make_alert(rule_id="suid_unexpected", level=Severity.LOW, subject="/usr/bin/x"),
    )
    assert len(SyslogChannel(dry_run=True).payload(bundle)) == 2


def test_syslog_min_severity_can_drop_low() -> None:
    bundle = make_bundle(
        make_alert(level=Severity.HIGH),
        make_alert(rule_id="suid_unexpected", level=Severity.LOW, subject="/usr/bin/x"),
    )
    assert len(SyslogChannel(dry_run=True, min_severity="high").payload(bundle)) == 1


def test_syslog_rejects_unknown_min_severity() -> None:
    with pytest.raises(ValueError, match="min_severity"):
        SyslogChannel(min_severity="warning")


def test_pipeline_records_non_oserror_channel_failure(tmp_path) -> None:
    """配置类错误（``ValueError``）也必须被兜住。

    只捕 ``OSError`` 的版本能过掉上面那条用例（它抛的是 OSError），但真实的
    ``SmtpChannel.emit`` 在漏配收件人时抛的是 ``ValueError`` —— 那会把整轮巡检打崩，
    前面算好的告警、存好的状态、其他通道落好的盘一起作废。
    """

    class Misconfigured:
        name = "smtp"

        def emit(self, bundle) -> int:
            raise ValueError("没有配置收件人")

    from intranet_inspection.alert import AlertPipeline

    pipeline = AlertPipeline(channels=[Misconfigured()])
    bundle = pipeline.run([make_alert().finding], dry_run=False)
    assert bundle.total == 1
    assert any("没有配置收件人" in e for e in bundle.delivery_errors)
