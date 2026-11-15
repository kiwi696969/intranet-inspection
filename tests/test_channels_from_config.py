"""``channels_from_config`` —— 配置里的 ``alert.channels`` 真的变成通道。

**这组用例存在的原因**：配置层一直在校验 ``alert.channels``，但在本模块之前，
没有任何代码把它实例化成通道对象。于是出现一种最难查的失效：
配置校验全绿、日志里没有任何错误、告警一条不发。部署方按文档配好邮件，
上线后以为是"没检出问题"。

所以这里测的不是"能不能构造"，而是那几条允许"配了不发"的路径有没有被堵死：
未知键、缺必填、类型写错。
"""

from __future__ import annotations

import pytest

from intranet_inspection.alert import channels_from_config
from intranet_inspection.alert.channels import CHANNEL_ORDER


def kinds(channels) -> list[str]:
    return [channel.name for channel in channels]


# ------------------------------------------------------------------ 正常路径


def test_config_order_is_archive_first() -> None:
    """投递顺序固定：归档在前、通知在后，**与配置里写的先后无关**。

    契约 §二「不许因通道故障丢告警」靠的就是这个顺序：file 先落盘，
    后面邮件/syslog 全挂也还有证据。
    """
    channels = channels_from_config(
        [
            {"type": "syslog", "host": "10.0.0.53"},
            {"type": "smtp", "host": "mail.internal", "recipients": ["soc@internal"]},
            {"type": "jsonl", "path": "var/alerts/alerts.jsonl"},
            {"type": "file", "path": "var/alerts"},
        ]
    )
    assert kinds(channels) == ["file", "jsonl", "smtp", "syslog"]


def test_only_configured_channels_exist() -> None:
    """没配的通道就不存在，而不是"配了个空对象永远不发"。"""
    channels = channels_from_config([{"type": "file", "path": "var/alerts"}])
    assert kinds(channels) == ["file"]


def test_relative_paths_are_kept_as_written() -> None:
    """路径不在这一层展开 —— 相对路径的基准是配置文件所在目录，由配置层解析。"""
    channel = channels_from_config([{"type": "jsonl", "path": "var/alerts/a.jsonl"}])[0]
    assert str(channel.path).replace("\\", "/") == "var/alerts/a.jsonl"


def test_single_recipient_string_is_not_split_into_characters() -> None:
    """YAML 里写 ``to: soc@internal`` 而不是列表，是很自然的写法。

    直接把它当序列用会变成一堆单字符收件人 —— 邮件全发不出去，而配置是"合法"的。
    """
    channel = channels_from_config(
        [{"type": "smtp", "host": "mail.internal", "recipients": "soc@internal"}]
    )[0]
    assert list(channel.recipients) == ["soc@internal"]


def test_severity_floors_follow_the_design_table() -> None:
    """邮件有下限（medium），syslog 不下限（info）—— 这是两条不同的设计意图。"""
    smtp, syslog = channels_from_config(
        [
            {"type": "smtp", "host": "mail.internal", "recipients": ["a@b"]},
            {"type": "syslog", "host": "10.0.0.53"},
        ]
    )
    assert smtp.min_severity == "medium"
    assert syslog.min_severity == "info"


def test_multiple_channels_of_same_type_are_all_kept() -> None:
    """两个归档目录 / 两台 syslog 都要保留：现场常见"本地 + 集中"双写。"""
    channels = channels_from_config(
        [
            {"type": "file", "path": "var/alerts"},
            {"type": "file", "path": "var/alerts-remote"},
        ]
    )
    assert kinds(channels) == ["file", "file"]


def test_dry_run_flag_reaches_the_channel() -> None:
    """影子模式要真的传到通道里，否则演练时会真的发信/发 syslog。"""
    smtp = channels_from_config(
        [{"type": "smtp", "host": "mail.internal", "recipients": ["a@b"], "dry_run": True}]
    )[0]
    assert smtp.dry_run is True


def test_pydantic_model_is_accepted() -> None:
    """配置层给的是 ``AlertChannelConfig`` 模型，extra 键存在 ``model_extra`` 里。

    读 ``__dict__`` 会拿不到 host —— 装配成默认的 localhost，看着"配了"其实没生效。
    """
    from intranet_inspection.config.schema import AlertChannelConfig

    model = AlertChannelConfig(**{"type": "smtp", "host": "mail.internal", "recipients": ["a@b"]})
    channel = channels_from_config([model])[0]
    assert channel.host == "mail.internal"


# ------------------------------------------------------------------ 失效路径


def test_unknown_key_is_an_error_not_a_silent_skip() -> None:
    """``reciepients`` 这种拼错必须炸。

    静默忽略的结果是"配了邮件但永远不发"，而配置校验、日志、报告三处都看不出来。
    """
    with pytest.raises(ValueError, match="不认识键"):
        channels_from_config(
            [{"type": "smtp", "host": "mail.internal", "reciepients": ["a@b"]}]
        )


def test_file_channel_without_path_is_an_error() -> None:
    """缺必填键不许靠 dataclass 默认值蒙混过去。"""
    with pytest.raises(ValueError, match="必须配 path"):
        channels_from_config([{"type": "file"}])


def test_unknown_type_is_an_error() -> None:
    """schema 层已拦过，这里再兜一次：代码没跟上 schema 时要响，不能静默丢通道。"""
    with pytest.raises(ValueError, match="未知告警通道"):
        channels_from_config([{"type": "webhook", "url": "http://x"}])


def test_empty_config_yields_no_channels() -> None:
    """一条都不配就是没有通道 —— 由报告层的"通道（未配置）"显式交代，不是静默。"""
    assert channels_from_config([]) == []
    assert channels_from_config({"channels": []}) == []


def test_channel_order_constant_matches_docstring_table() -> None:
    """顺序是契约，不是实现细节：改它等于改"通道故障不丢告警"的前提。"""
    assert CHANNEL_ORDER == ("file", "jsonl", "smtp", "syslog")
