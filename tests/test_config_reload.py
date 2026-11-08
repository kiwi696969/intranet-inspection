"""热加载（FR-4.4）：变更检测 + 改坏了不崩。

守护模式下"重载失败"的处理方式决定这个功能是帮忙还是添乱：

- 若重载失败就让进程退出 → 凌晨三点一条拼写错误能让巡检彻底停摆
- 若重载失败还继续用**新配置** → 更糟，等于用半解析的配置跑检查

所以正确行为是：**保留上一份可用配置，把错误记下来下一轮输出时带出**。
本文件的用例就是在锁这个行为。
"""

from __future__ import annotations

import os

import pytest

from intranet_inspection.config.errors import ConfigError
from intranet_inspection.config.reload import ConfigWatcher

BASE = """
tool:
  dry_run: true
engine:
  max_workers: 2
"""

CHANGED = """
tool:
  dry_run: true
engine:
  max_workers: 6
"""


def _touch(path, text: str) -> None:
    """写文件并把 mtime 推后 1 秒，避免文件系统时间精度导致"改了但没检测到"。"""
    path.write_text(text.lstrip("\n"), encoding="utf-8")
    stat = path.stat()
    os.utime(path, (stat.st_atime, stat.st_mtime + 1))


def test_watcher_loads_current_config(config_factory):
    watcher = ConfigWatcher(config_factory(BASE), env={})
    assert watcher.current.app.engine.max_workers == 2
    assert watcher.last_error is None


def test_no_change_no_reload(config_factory):
    watcher = ConfigWatcher(config_factory(BASE), env={})
    config, reloaded = watcher.poll()
    assert reloaded is False
    assert config is watcher.current
    assert watcher.reload_count == 0


def test_change_triggers_reload(config_factory):
    path = config_factory(BASE)
    watcher = ConfigWatcher(path, env={})
    _touch(path, CHANGED)
    config, reloaded = watcher.poll()
    assert reloaded is True
    assert config.app.engine.max_workers == 6
    assert watcher.reload_count == 1


def test_broken_change_keeps_previous_config(config_factory):
    """改坏了继续用旧配置跑，错误留给输出层报。"""
    path = config_factory(BASE)
    watcher = ConfigWatcher(path, env={})
    _touch(path, "engine:\n  max_workers: 0\n")

    config, reloaded, error = watcher.try_reload()
    assert reloaded is False
    assert config.app.engine.max_workers == 2      # 仍是旧值
    assert error is not None and "max_workers" in error


def test_broken_change_does_not_retry_every_poll(config_factory):
    """坏配置的时间戳要推进，否则每轮巡检都重试一次、日志刷屏。"""
    path = config_factory(BASE)
    watcher = ConfigWatcher(path, env={})
    _touch(path, "engine:\n  max_workers: 0\n")
    watcher.poll()
    assert watcher.changed() is False
    _, reloaded = watcher.poll()
    assert reloaded is False


def test_force_reload_raises_and_keeps_old(config_factory):
    path = config_factory(BASE)
    watcher = ConfigWatcher(path, env={})
    _touch(path, "tool: [not-a-mapping\n")
    with pytest.raises(ConfigError):
        watcher.reload()
    assert watcher.current.app.engine.max_workers == 2
    assert watcher.last_error


def test_deleted_config_is_detected(config_factory):
    """配置文件被删掉也要算变更 —— 否则会被当成"没改动"。"""
    path = config_factory(BASE)
    watcher = ConfigWatcher(path, env={})
    path.unlink()
    assert watcher.changed() is True
    config, reloaded = watcher.poll()
    assert reloaded is False
    assert config.app.engine.max_workers == 2
    assert watcher.last_error and "不存在" in watcher.last_error


def test_rules_file_change_is_detected(config_factory):
    """只盯主配置的话，改 rules/builtin.yaml 不生效，现场会以为热加载坏了。"""
    rules = config_factory(
        """
        schema: rule.v1
        rules:
          - {id: r1, name: 规则1, level: low, checker: demo, params: {}}
        """,
        name="rules.yaml",
    )
    path = config_factory("rules:\n  files: [rules.yaml]\n")
    watcher = ConfigWatcher(path, env={})
    assert watcher.changed() is False

    _touch(
        rules,
        """
        schema: rule.v1
        rules:
          - {id: r1, name: 规则1, level: high, checker: demo, params: {}}
          - {id: r2, name: 规则2, level: low, checker: demo, params: {}}
        """,
    )
    config, reloaded = watcher.poll()
    assert reloaded is True
    assert set(config.rules.rules) == {"r1", "r2"}


def test_cli_overrides_survive_reload(config_factory):
    path = config_factory(BASE)
    watcher = ConfigWatcher(path, env={}, cli_overrides={"tool.dry_run": False})
    _touch(path, CHANGED)
    config, reloaded = watcher.poll()
    assert reloaded is True
    assert config.app.tool.dry_run is False       # 命令行优先级高于文件，重载后仍生效
