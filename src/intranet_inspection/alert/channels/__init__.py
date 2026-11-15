"""告警通道路由。

级别 → 通道的对应关系（这张表是**设计意图**，实现由 :func:`default_channels` 给出）：

========  =============================  ==========================
级别       通道                           通知时机
========  =============================  ==========================
high       file + jsonl + smtp + syslog    即时（邮件主题带 ``[高 N]``）
medium     file + jsonl + smtp + syslog    即时
low        file + jsonl + syslog           只入库（日报里看 / 平台做关联）
info       file + syslog                   只入库
========  =============================  ==========================

三条由这张表推出来的规矩：

**① 归档通道永远先于网络通道。**
``FileChannel`` 排在最前面，是因为"网络通道全挂"必须仍然留下证据。契约 §二
「不许因通道故障丢告警」不是靠网络可靠，是靠"先落盘、再发通知、失败留痕"。

**② 邮件有级别下限**（默认 ``medium``）。
低与信息的设计意图就是只入库。把它们塞进每封邮件，结果是邮件被当成噪声，
高风险那几封跟着一起被跳过 —— 这是告警系统最常见的死法。

**③ syslog 不下限，全量送（默认 ``info``）。**
它去的是**日志平台**，不是通知渠道。平台的价值在于"一个高危前后有多少低危"这类
关联分析，砍掉低危等于破坏前提。"要不要现在通知人"归邮件管，"全量留档"归 syslog 管。

三者的分工是"**归档**（file/jsonl，全量、可取证）、**通知**（smtp，要人现在动手）、
**关联**（syslog，全量、字段化）"，不是三个冗余通道。

新增通道只需实现 ``Channel.emit(bundle) -> int``，流水线不用改。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from .base import Channel
from .files import FileChannel, JsonlChannel
from .smtp import SECURITY_CHOICES, SmtpChannel
from .syslog import FACILITY_CHOICES, SOCKTYPE_CHOICES, SyslogChannel

#: 每种通道认哪些键。**白名单是刻意的**：配置里 ``reciepients`` 这种拼错如果被静默忽略，
#: 结果是"配了邮件但永远不发"，在配置审查和事故复盘里都看不出来。
#: 部署顺序也在这一行里：``file`` 恒排第一（见模块顶部规则①）。
CHANNEL_KEYS: dict[str, tuple[str, ...]] = {
    "file": ("path",),
    "jsonl": ("path",),
    "smtp": (
        "host",
        "port",
        "sender",
        "recipients",
        "username",
        "password",
        "security",
        "subject_prefix",
        "min_severity",
        "notify_when_empty",
        "dry_run",
    ),
    "syslog": ("host", "port", "protocol", "facility", "tag", "min_severity", "dry_run", "max_bytes"),
}

#: 装配顺序 = 投递顺序，与模块顶部那张表一致，与配置里写的先后无关。
CHANNEL_ORDER: tuple[str, ...] = ("file", "jsonl", "smtp", "syslog")


def default_channels(
    directory: Path | str,
    *,
    jsonl: Path | str | None = None,
    smtp: SmtpChannel | None = None,
    syslog: SyslogChannel | None = None,
) -> list[Channel]:
    """按上表装配通道。**顺序即投递顺序**，文件类固定在前。

    没配的通道就不存在（返回列表里没有它），而不是"配了个空对象然后永远不发" ——
    后者在配置审查时看不出来，在事故复盘时也看不出来。
    """
    channels: list[Channel] = [FileChannel(directory=Path(directory))]
    if jsonl is not None:
        channels.append(JsonlChannel(path=Path(jsonl)))
    if smtp is not None:
        channels.append(smtp)
    if syslog is not None:
        channels.append(syslog)
    return channels


__all__: Sequence[str] = [
    "CHANNEL_KEYS",
    "CHANNEL_ORDER",
    "Channel",
    "FACILITY_CHOICES",
    "FileChannel",
    "JsonlChannel",
    "SECURITY_CHOICES",
    "SOCKTYPE_CHOICES",
    "SmtpChannel",
    "SyslogChannel",
    "channels_from_config",
    "default_channels",
]


def _as_mapping(item: Any) -> Mapping[str, Any]:
    """吃 pydantic 模型（``AlertChannelConfig``）或已经摊平的 dict。

    ``model_dump()`` 而不是 ``__dict__``：pydantic v2 的 extra 键存在 ``model_extra`` 里，
    ``__dict__`` 拿不到 —— 只读 ``type`` 的话，配了 ``host`` 也装配成默认值。
    """
    if hasattr(item, "model_dump"):
        return item.model_dump()
    if isinstance(item, Mapping):
        return item
    raise TypeError(f"通道配置必须是对象，收到 {type(item).__name__}")


def channels_from_config(alert_config: Any) -> list[Channel]:
    """把 ``alert.channels`` 配置装配成真通道。

    **这是 M4/M5 的一个集成缺口**：配置层一直在校验 ``alert.channels``，但此前没有任何
    代码把它变成通道对象 —— 部署方按文档配了邮件，装上之后一条都不会发，而配置校验是绿的。
    现在补上，并且让"配了但没生效"不再可能静默发生：

    - 未知的键 → 直接抛 ``ValueError``（拼错不会退化成"永远不发"）
    - 同一类型配多个 → 全部保留（比如两个归档目录、两台 syslog）
    - 返回顺序固定 ``file → jsonl → smtp → syslog``，与配置里的书写顺序无关

    参数接受 ``AlertConfig`` 或任何带 ``channels`` 属性的对象，也接受裸 list —— 这样
    CLI、测试、验收脚本三处不用各写一份装配逻辑。
    """
    if isinstance(alert_config, Mapping):
        # 整份配置 dict（``{"channels": [...]}``）或已经是通道列表本身
        raw = alert_config.get("channels", alert_config)
    elif hasattr(alert_config, "channels"):
        raw = alert_config.channels
    else:
        raw = alert_config  # 裸 list / tuple
    items = [_as_mapping(item) for item in (raw or ())]

    by_type: dict[str, list[Channel]] = {key: [] for key in CHANNEL_ORDER}
    for entry in items:
        kind = str(entry.get("type", "") or "").strip()
        if kind not in CHANNEL_KEYS:
            known = ", ".join(CHANNEL_ORDER)
            raise ValueError(f"未知告警通道 {kind!r}，可选 {known}")
        allowed = CHANNEL_KEYS[kind]
        unknown = sorted(set(entry) - set(allowed) - {"type"})
        if unknown:
            raise ValueError(
                f"通道 {kind} 不认识键 {unknown}，可用键是 {list(allowed)}"
                "（静默忽略拼错的键，等于配了不发）"
            )
        by_type[kind].append(_build_channel(kind, {k: entry[k] for k in allowed if k in entry}))

    channels: list[Channel] = []
    for kind in CHANNEL_ORDER:
        channels.extend(by_type[kind])
    return channels


def _build_channel(kind: str, params: dict[str, Any]) -> Channel:
    """单个通道的构造。缺必填键在这里报错，不靠 dataclass 默认值蒙混过去。"""
    if kind in {"file", "jsonl"}:
        if not params.get("path"):
            raise ValueError(f"通道 {kind} 必须配 path")
        path = Path(str(params["path"]))
        return FileChannel(directory=path) if kind == "file" else JsonlChannel(path=path)

    if kind == "smtp":
        recipients = params.get("recipients") or ()
        if isinstance(recipients, str):
            # YAML 里写 `to: soc@internal` 而不是列表，是很自然的写法；
            # 直接当序列用会逐字符变成收件人，所以这里拆开。
            recipients = [recipients]
        return SmtpChannel(
            host=str(params.get("host") or "localhost"),
            port=int(params.get("port") or 25),
            sender=str(params.get("sender") or "inspect@localhost"),
            recipients=[str(item) for item in recipients],
            username=params.get("username"),
            password=params.get("password"),
            security=str(params.get("security") or "none"),
            subject_prefix=str(params.get("subject_prefix") or "[内网巡检]"),
            min_severity=str(params.get("min_severity") or "medium"),
            notify_when_empty=bool(params.get("notify_when_empty", False)),
            dry_run=bool(params.get("dry_run", False)),
        )

    return SyslogChannel(
        host=str(params.get("host") or "127.0.0.1"),
        port=int(params.get("port") or 514),
        protocol=str(params.get("protocol") or "udp"),
        facility=str(params.get("facility") or "local0"),
        tag=str(params.get("tag") or "intranet-inspection"),
        min_severity=str(params.get("min_severity") or "info"),
        max_bytes=int(params.get("max_bytes") or 1024),
        dry_run=bool(params.get("dry_run", False)),
    )
