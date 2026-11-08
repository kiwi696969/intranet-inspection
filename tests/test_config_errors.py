"""错误形态与定位：文件 + 行号 + 字段路径 + 期望。

FR-4.2 要的是"错误提示需含文件名、行号、期望类型"。这三样缺任何一样，
使用者就得自己数行数、自己猜该填什么 —— 于是报错只起到了"告诉你失败"的作用，
没起到"告诉你怎么改"的作用。
"""

from __future__ import annotations

import pytest

from intranet_inspection.config.errors import (
    ORIGIN_CLI,
    ConfigError,
    ConfigIssue,
    warning_text,
)
from intranet_inspection.config.loader import load_config
from intranet_inspection.config.yamlio import load_yaml_document


# ---------------------------------------------------------------- 渲染
def test_issue_renders_all_four_parts():
    issue = ConfigIssue(
        message="需要布尔值",
        file="config/prod.yaml",
        line=12,
        field_path="tool.dry_run",
        expected="true / false",
        hint="影子模式必须显式写",
    )
    text = issue.render()
    assert "config/prod.yaml:12" in text
    assert "tool.dry_run" in text
    assert "需要布尔值" in text
    assert "期望：true / false" in text
    assert "提示：影子模式必须显式写" in text


def test_single_error_has_no_numbering():
    text = ConfigError.single("出错", file="a.yaml", line=1).to_text()
    assert "1)" not in text
    assert "a.yaml:1" in text


def test_multiple_errors_are_counted_and_numbered():
    error = ConfigError([ConfigIssue("a"), ConfigIssue("b", file="x.yaml", line=3)])
    text = error.to_text()
    assert "（2 处）" in text
    assert "1)" in text and "2)" in text


def test_warning_text_carries_location():
    assert warning_text("规则被覆盖", file="rules/a.yaml", line=9) == "规则被覆盖（rules/a.yaml:9）"
    assert warning_text("没有位置") == "没有位置"


# ---------------------------------------------------------------- 行号
def test_line_index_points_at_the_key_not_the_file_head(config_factory):
    path = config_factory(
        """
        tool:
          dry_run: true
        engine:
          max_workers: 1
        targets:
          log_sources:
            - name: auth
              format: nope
              candidates: [/var/log/auth.log]
        """
    )
    doc = load_yaml_document(path)
    assert doc.line_of(("targets", "log_sources", 0, "format")) == 8
    assert doc.line_of(("engine", "max_workers")) == 4


def test_line_index_falls_back_to_parent(config_factory):
    doc = load_yaml_document(config_factory("tool:\n  dry_run: true\n"))
    # 找不到更细的路径时，回退到父节点而不是报 None
    assert doc.line_of(("tool", "unknown", "deeper")) == 1


def test_yaml_syntax_error_reports_line(config_factory):
    path = config_factory(
        """
        tool:
          dry_run: true
           engine: bad-indent
        """
    )
    with pytest.raises(ConfigError) as exc:
        load_yaml_document(path)
    assert exc.value.first.line == 3
    assert "YAML 语法错误" in exc.value.to_text()


def test_duplicate_key_is_detected(config_factory):
    """PyYAML 静默只留最后一个 —— 于是"我配了但没生效"永远查不出来。"""
    path = config_factory(
        """
        engine:
          max_workers: 2
        engine:
          max_workers: 9
        """
    )
    with pytest.raises(ConfigError) as exc:
        load_config(path, env={})
    text = exc.value.to_text()
    assert "重复" in text
    assert "上一" in text


def test_non_mapping_top_level_is_rejected(config_factory):
    path = config_factory("- a\n- b\n")
    with pytest.raises(ConfigError) as exc:
        load_yaml_document(path)
    assert "映射" in exc.value.to_text()


# ---------------------------------------------------------------- 文案质量
def test_messages_are_chinese_not_pydantic_english(config_factory):
    """配置层是给运维看的，不是给框架作者看的。"""
    path = config_factory("engine:\n  max_workers: 0\n")
    with pytest.raises(ConfigError) as exc:
        load_config(path, env={})
    text = exc.value.to_text()
    assert "Input should be" not in text
    assert "小于允许的最小值 1" in text


def test_expected_shows_concrete_bound(config_factory):
    with pytest.raises(ConfigError) as exc:
        load_config(config_factory("engine:\n  max_workers: 300\n"), env={})
    assert "不大于 256" in exc.value.to_text()


def test_extra_key_explains_why_it_is_strict(config_factory):
    with pytest.raises(ConfigError) as exc:
        load_config(config_factory("tool:\n  dryrun: true\n"), env={})
    text = exc.value.to_text()
    assert "未定义的键" in text
    assert "静默失效" in text


def test_all_issues_reported_at_once(config_factory):
    """改一轮跑一轮的体验很差，能一次报全就一次报全。"""
    path = config_factory(
        """
        tool:
          dry_run: "maybe"
        engine:
          max_workers: 0
          task_timeout: -1
        """
    )
    with pytest.raises(ConfigError) as exc:
        load_config(path, env={})
    assert len(exc.value.issues) >= 3


@pytest.mark.parametrize(
    ("text", "expected_word"),
    [
        ("engine:\n  max_workers: not-int\n", "整数"),
        ("targets:\n  log_sources: not-a-list\n", "列表"),
        ("targets:\n  log_sources:\n    - not-a-mapping\n", "映射"),
    ],
)
def test_type_errors_say_what_was_expected(config_factory, text, expected_word):
    with pytest.raises(ConfigError) as exc:
        load_config(config_factory(text), env={})
    assert expected_word in exc.value.to_text()


def test_cli_override_error_mentions_cli_origin(config_factory):
    with pytest.raises(ConfigError) as exc:
        load_config(config_factory(""), env={}, cli_overrides={"engine.max_workers": 0})
    issue = exc.value.first
    assert issue.origin == ORIGIN_CLI
    assert "命令行" in (issue.hint or "")
