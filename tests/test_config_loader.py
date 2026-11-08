"""loader 层：优先级链、路径基准、指纹、非致命提示。

优先级链（FR-4.3）如果用"看代码猜"来验证，永远测不出问题 —— 三层都能设值时，
唯一可靠的验证方式是**同一个键在四层里给四个不同的值**，看最后留下的是谁。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from intranet_inspection.config.errors import ORIGIN_CLI, ORIGIN_ENV, ConfigError
from intranet_inspection.config.loader import (
    check_config,
    env_overrides,
    load_config,
    parse_scalar,
)

MINIMAL = """
tool:
  dry_run: true
engine:
  max_workers: 2
targets:
  log_sources:
    - name: auth
      format: syslog
      candidates: [/var/log/auth.log, /var/log/secure]
"""


# ---------------------------------------------------------------- 优先级链
def test_file_value_used_when_no_override(config_factory):
    loaded = load_config(config_factory(MINIMAL), env={})
    assert loaded.app.engine.max_workers == 2
    assert loaded.app.tool.dry_run is True


def test_env_beats_file(config_factory):
    loaded = load_config(
        config_factory(MINIMAL), env={"INSPECT_ENGINE__MAX_WORKERS": "4"}
    )
    assert loaded.app.engine.max_workers == 4
    assert loaded.overridden["engine.max_workers"] == ORIGIN_ENV


def test_cli_beats_env_and_file(config_factory):
    loaded = load_config(
        config_factory(MINIMAL),
        cli_overrides={"engine.max_workers": 6},
        env={"INSPECT_ENGINE__MAX_WORKERS": "4"},
    )
    assert loaded.app.engine.max_workers == 6
    assert loaded.overridden["engine.max_workers"] == ORIGIN_CLI


def test_default_value_used_when_absent(config_factory):
    loaded = load_config(config_factory(MINIMAL), env={})
    assert loaded.app.engine.task_timeout == 60.0     # 内置默认值


def test_none_cli_override_is_ignored(config_factory):
    """``--dry-run`` 不指定时是 None，不能把配置文件的值盖成 None。"""
    loaded = load_config(config_factory(MINIMAL), cli_overrides={"tool.dry_run": None}, env={})
    assert loaded.app.tool.dry_run is True


# ---------------------------------------------------------------- 环境变量解析
@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("true", True),
        ("no", False),
        ("8", 8),
        ("-3", -3),
        ("0.5", 0.5),
        ("syslog", "syslog"),
        ("  spaced  ", "  spaced  "),
    ],
)
def test_parse_scalar(raw, expected):
    assert parse_scalar(raw) == expected


def test_env_overrides_requires_double_underscore():
    """单下划线在 max_workers 这种键名里本来就有，不能当分隔符。"""
    env = {
        "INSPECT_ENGINE__MAX_WORKERS": "4",
        "INSPECT_DRY_RUN": "false",       # 缺节，忽略
        "INSPECT_CONFIG": "x.yaml",       # 自身，忽略
        "OTHER__KEY": "1",                # 无前缀，忽略
    }
    assert env_overrides(env) == {("engine", "max_workers"): 4}


def test_env_can_create_missing_section(config_factory):
    loaded = load_config(config_factory(""), env={"INSPECT_ENGINE__MAX_WORKERS": "3"})
    assert loaded.app.engine.max_workers == 3


# ---------------------------------------------------------------- 路径基准
def test_relative_paths_resolve_against_config_dir(config_factory, tmp_path):
    """从任何目录启动，``../var`` 都必须指向同一个文件（契约 §5.1）。"""
    path = config_factory(
        """
        cache:
          db_path: ../var/inspect.db
        report:
          output_dir: reports
        alert:
          channels:
            - type: jsonl
              path: ../var/alerts/alerts.jsonl
        """,
        name="app.yaml",
        subdir="conf",
    )
    loaded = load_config(path, env={})
    base = (tmp_path / "conf").resolve()
    assert loaded.app.cache.db_path == (base / "../var/inspect.db").resolve().as_posix()
    assert loaded.app.report.output_dir == (base / "reports").resolve().as_posix()
    assert loaded.app.alert.channels[0].path == (base / "../var/alerts/alerts.jsonl").resolve().as_posix()


def test_absolute_paths_are_kept(config_factory):
    loaded = load_config(
        config_factory("cache:\n  db_path: /var/lib/inspect/inspect.db\n"), env={}
    )
    assert loaded.app.cache.db_path == "/var/lib/inspect/inspect.db"


def test_rules_files_resolved_relative_to_config(config_factory, tmp_path):
    config_factory(
        """
        schema: rule.v1
        rules:
          - id: r1
            name: 测试规则
            level: low
            checker: demo
            params: {}
        """,
        name="rules.yaml",
    )
    path = config_factory(
        """
        rules:
          files: [rules.yaml]
        """
    )
    loaded = load_config(path, env={})
    assert loaded.app.rules.files == [(tmp_path / "rules.yaml").resolve().as_posix()]
    assert [r.id for r in loaded.rules.active] == ["r1"]


# ---------------------------------------------------------------- 指纹
def test_digest_is_stable_for_same_bytes(config_factory):
    path = config_factory(MINIMAL)
    first = load_config(path, env={}).digest
    second = load_config(path, env={}).digest
    assert first == second
    assert len(first) == 16


def test_digest_changes_when_rules_change(config_factory):
    """规则被改 = 检测逻辑被绕过，所以规则文件必须进指纹。"""
    rules = config_factory(
        """
        schema: rule.v1
        rules:
          - {id: r1, name: 规则1, level: low, checker: demo, params: {}}
        """,
        name="rules.yaml",
    )
    path = config_factory("rules:\n  files: [rules.yaml]\n")
    before = load_config(path, env={}).digest
    rules.write_text(
        """
schema: rule.v1
rules:
  - {id: r1, name: 规则1, level: high, checker: demo, params: {}}
""",
        encoding="utf-8",
    )
    after = load_config(path, env={}).digest
    assert before != after


# ---------------------------------------------------------------- 报错
def test_missing_config_file_is_actionable(tmp_path):
    with pytest.raises(ConfigError) as exc:
        load_config(tmp_path / "nope.yaml", env={})
    text = exc.value.to_text()
    assert "配置文件不存在" in text
    assert "--config" in text          # 告诉人怎么改
    assert "INSPECT_CONFIG" in text


def test_error_carries_file_and_line(config_factory):
    path = config_factory(
        """
tool:
  dry_run: true
targets:
  log_sources:
    - name: auth
      format: syslog2
      candidates: [/var/log/auth.log]
"""
    )
    with pytest.raises(ConfigError) as exc:
        load_config(path, env={})
    issue = exc.value.first
    assert issue.file and issue.file.endswith("config.yaml")
    assert issue.line == 6
    assert issue.field_path == "targets.log_sources[0].format"


def test_env_origin_is_reported_without_file_line(config_factory):
    """环境变量盖出来的错误不该指向文件里那一行的位置 —— 那一行是对的。"""
    with pytest.raises(ConfigError) as exc:
        load_config(config_factory(MINIMAL), env={"INSPECT_ENGINE__MAX_WORKERS": "0"})
    issue = exc.value.first
    assert issue.file is None
    assert issue.field_path == "engine.max_workers"
    assert "环境变量" in (issue.hint or "")


# ---------------------------------------------------------------- 非致命提示
def test_warns_when_dry_run_enabled(config_factory):
    loaded = load_config(
        config_factory(MINIMAL + "\nalert:\n  channels:\n    - type: file\n      path: /tmp/a\n"),
        env={},
    )
    assert any("影子模式" in w for w in loaded.warnings)


def test_warns_when_no_log_sources(config_factory):
    loaded = load_config(config_factory("tool:\n  dry_run: false\n"), env={})
    assert any("log_sources 为空" in w for w in loaded.warnings)


def test_warns_when_no_rules(config_factory):
    loaded = load_config(config_factory("tool:\n  dry_run: false\n"), env={})
    assert any("不会产出告警" in w for w in loaded.warnings)


def test_with_rules_false_skips_rule_loading(config_factory):
    loaded = load_config(config_factory(MINIMAL), env={}, with_rules=False)
    assert loaded.rules.rules == {}


# ---------------------------------------------------------------- 便捷接口
def test_check_config_returns_text_instead_of_raising(config_factory):
    ok, error = check_config(config_factory(MINIMAL), env={})
    assert ok is not None and error is None

    bad, error2 = check_config(config_factory("engine:\n  max_workers: 0\n"), env={})
    assert bad is None and error2 and "max_workers" in error2


def test_effective_yaml_is_merged_view(config_factory):
    """``config show`` 要能看出默认值填了什么、相对路径落在哪。"""
    loaded = load_config(
        config_factory("cache:\n  db_path: var/x.db\n"), env={}
    )
    text = loaded.effective_yaml()
    assert "max_workers: 8" in text
    assert Path(loaded.app.cache.db_path).is_absolute()
