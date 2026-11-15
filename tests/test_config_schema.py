"""schema 层：整份配置的形状与取值集合。

这层测试的价值不在"能不能读进来"，而在**拒绝什么**：
配置错误里最贵的一类不是报错，而是"没报错但静默失效"。
所以每个用例都是先写一个"看起来对但实际错"的配置，再断言它被拦下。
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from intranet_inspection.config.schema import AppConfig, supported_formats
from intranet_inspection.preprocess.parsers import PARSERS


def _source(**overrides):
    base = {"name": "auth", "format": "syslog", "candidates": ["/var/log/auth.log"]}
    base.update(overrides)
    return base


# ---------------------------------------------------------------- 默认值
def test_empty_config_uses_defaults():
    """最小配置只需 targets，其余全走内置默认值。"""
    app = AppConfig.model_validate({})
    assert app.tool.dry_run is True          # 影子模式默认开：首次部署不得外发告警
    assert app.engine.max_workers == 8
    assert app.engine.task_timeout == 60.0
    assert app.engine.incremental is True
    assert app.report.include_data_source_coverage is True
    assert app.targets.log_sources == []


def test_multiline_merge_window_defaults_to_none():
    """多行合并默认关 —— 这个开关会影响"5 分钟内失败 N 次"的计数结果。"""
    app = AppConfig.model_validate({"targets": {"log_sources": [_source()]}})
    assert app.targets.log_sources[0].merge_window_seconds is None


# ---------------------------------------------------------------- format 白名单
def test_format_whitelist_is_same_source_as_parsers():
    """白名单必须与解析器注册表同源，防止两份清单各自漂移。"""
    allowed = set(supported_formats())
    assert set(PARSERS).issubset(allowed)
    assert {"w3c", "iis"}.issubset(allowed)


def test_rejects_unknown_format():
    """写错 format 会解析出 0 条事件，报告显示"0 高危"，比报错危险得多。"""
    with pytest.raises(ValidationError) as exc:
        AppConfig.model_validate({"targets": {"log_sources": [_source(format="syslog2")]}})
    assert "syslog2" in str(exc.value)


def test_rejects_relative_candidate_path():
    with pytest.raises(ValidationError) as exc:
        AppConfig.model_validate(
            {"targets": {"log_sources": [_source(candidates=["auth.log"])]}}
        )
    assert "绝对路径" in str(exc.value)


def test_rejects_empty_candidates():
    with pytest.raises(ValidationError):
        AppConfig.model_validate({"targets": {"log_sources": [_source(candidates=[])]}})


def test_candidates_accept_windows_drive_path():
    """`candidates` 与 `baseline_paths` 必须同一个绝对路径判据。

    只认 ``startswith("/")`` 的写法会让 Windows 演示机上任何 ``D:/...`` 候选
    都被判非法 —— 而"这台机器跑不起来"往往会被当成"配置写错了"，
    实际是校验器自己把平台差异当成了错误。
    """
    app = AppConfig.model_validate(
        {
            "targets": {
                "log_sources": [
                    _source(candidates=["D:/logs/auth.log", "/var/log/auth.log"])
                ]
            }
        }
    )
    assert app.targets.log_sources[0].candidates[0] == "D:/logs/auth.log"

def test_rejects_bad_source_name():
    """规则用 params.source 按名字引用，名字里有空格会让引用变成猜谜。"""
    with pytest.raises(ValidationError):
        AppConfig.model_validate({"targets": {"log_sources": [_source(name="my auth")]}})


def test_rejects_duplicate_source_names():
    with pytest.raises(ValidationError) as exc:
        AppConfig.model_validate(
            {
                "targets": {
                    "log_sources": [
                        _source(name="auth"),
                        _source(name="auth", candidates=["/var/log/secure"]),
                    ]
                }
            }
        )
    assert "重复" in str(exc.value)


# ---------------------------------------------------------------- 未知键
def test_rejects_unknown_key_in_section():
    """``candidate`` 少个 s 被静默忽略，症状是"这条日志源永远 missing"。"""
    with pytest.raises(ValidationError) as exc:
        AppConfig.model_validate(
            {"targets": {"log_sources": [_source(candidate="/var/log/auth.log")]}}
        )
    assert "candidate" in str(exc.value)


def test_rejects_unknown_top_level_section():
    with pytest.raises(ValidationError):
        AppConfig.model_validate({"targtes": {}})


# ---------------------------------------------------------------- 范围
@pytest.mark.parametrize(
    "workers", [0, -1, 257]
)
def test_rejects_out_of_range_workers(workers):
    with pytest.raises(ValidationError):
        AppConfig.model_validate({"engine": {"max_workers": workers}})


def test_rejects_non_positive_timeout():
    with pytest.raises(ValidationError):
        AppConfig.model_validate({"engine": {"task_timeout": 0}})


# ---------------------------------------------------------------- 告警通道
def test_alert_channel_type_whitelist():
    with pytest.raises(ValidationError) as exc:
        AppConfig.model_validate({"alert": {"channels": [{"type": "fille", "path": "/tmp"}]}})
    assert "fille" in str(exc.value)


def test_alert_channel_keeps_type_specific_keys():
    """smtp 的 host / to 无法预先枚举，必须允许。"""
    app = AppConfig.model_validate(
        {"alert": {"channels": [{"type": "smtp", "host": "mail.internal", "to": ["soc@x"]}]}}
    )
    channel = app.alert.channels[0]
    assert channel.type == "smtp"
    assert channel.host == "mail.internal"       # type: ignore[attr-defined]


# ---------------------------------------------------------------- 辅助视图
def test_source_by_name():
    app = AppConfig.model_validate(
        {"targets": {"log_sources": [_source(name="auth"), _source(name="web")]}}
    )
    assert app.source_by_name("web") is not None
    assert app.source_by_name("nope") is None


# ---------------------------------------------------------------- 守护模式（FR-1.2）
def test_daemon_defaults_are_sane():
    """默认 5 分钟一轮、启动即跑 —— 开箱就要能用，不用先查文档。"""
    daemon = AppConfig.model_validate({}).daemon
    assert daemon.interval == 300
    assert daemon.max_failures == 5
    assert daemon.run_on_start is True


@pytest.mark.parametrize("value", [0, -1, 0.0])
def test_daemon_interval_must_be_positive(value):
    """0 或负数不是"关闭守护"，是忙等 —— 必须在这里拦住，不然 CPU 会被吃满。"""
    with pytest.raises(ValidationError):
        AppConfig.model_validate({"daemon": {"interval": value}})


def test_daemon_rejects_unknown_key():
    """写成 intervall 不报错的话，实际周期还是默认 300s，没人看得出来。"""
    with pytest.raises(ValidationError) as exc:
        AppConfig.model_validate({"daemon": {"intervall": 60}})
    assert "intervall" in str(exc.value)


def test_daemon_max_failures_must_be_at_least_one():
    """0 意味着"一次都不许失败"，那守护进程第一轮失败就退出，与"重试"相反。"""
    with pytest.raises(ValidationError):
        AppConfig.model_validate({"daemon": {"max_failures": 0}})
