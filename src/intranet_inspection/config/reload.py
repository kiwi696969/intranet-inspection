"""配置热加载（FR-4.4）。

守护模式下改配置不该重启进程 —— 但"热加载"真正难的不是重新读文件，
而是**改坏了怎么办**。

设计取舍：**重载失败时保留上一份可用配置，只记录错误**。
理由：凌晨三点有人把 ``max_workers`` 多打了一个字母，如果进程此时退出，
巡检就彻底停了，比继续用旧配置跑更危险。错误写进 ``last_error``，
下一次巡检的输出里带出来，人第二天看到再去改。

检测方式是 ``mtime`` 而不是轮询内容：配置文件是本地小文件，``stat`` 的开销
可以忽略，而每次读文件算哈希在慢速磁盘上反而更贵。另外把**规则文件**
也纳入监控 —— 只盯主配置的话，改 ``rules/builtin.yaml`` 不会生效，
现场会以为热加载坏了。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from .errors import ConfigError
from .loader import LoadedConfig, load_config


class ConfigWatcher:
    """持有一份配置，按需检测变更并重载。"""

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        cli_overrides: Mapping[str, Any] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self._path = path
        self._cli_overrides = dict(cli_overrides or {})
        self._env = env
        self._config = load_config(path, cli_overrides=self._cli_overrides, env=env)
        self._stamps = self._read_stamps()
        self.last_error: str | None = None
        self.reload_count = 0

    # ---------------------------------------------------------------- 状态
    @property
    def current(self) -> LoadedConfig:
        return self._config

    @property
    def watched_files(self) -> list[Path]:
        files = [self._config.path]
        files.extend(Path(f) for f in self._config.app.rules.files)
        return files

    def _read_stamps(self) -> dict[str, float]:
        stamps: dict[str, float] = {}
        for path in self.watched_files:
            try:
                stamps[str(path)] = path.stat().st_mtime
            except OSError:
                # 文件不存在也记一个哨兵值，这样"被删掉"同样会被识别为变更
                stamps[str(path)] = -1.0
        return stamps

    def changed(self) -> bool:
        """配置文件或任一规则文件的 mtime 变了 / 文件消失了。"""
        current = {}
        for path in self.watched_files:
            try:
                current[str(path)] = path.stat().st_mtime
            except OSError:
                current[str(path)] = -1.0
        return current != self._stamps

    # ---------------------------------------------------------------- 重载
    def reload(self) -> LoadedConfig:
        """强制重载。失败抛 :class:`ConfigError`，旧配置保持不变。"""
        try:
            config = load_config(
                self._path, cli_overrides=self._cli_overrides, env=self._env
            )
        except ConfigError as exc:
            self.last_error = exc.to_text()
            raise
        self._config = config
        self._stamps = self._read_stamps()
        self.last_error = None
        self.reload_count += 1
        return config

    def poll(self) -> tuple[LoadedConfig, bool]:
        """检测到变更就重载。返回 ``(当前配置, 是否发生了重载)``。

        重载失败**不抛异常**：守护进程要继续用旧配置跑下去。
        """
        if not self.changed():
            return self._config, False
        try:
            return self.reload(), True
        except ConfigError:
            # 把时间戳推进到当前，避免同一次坏改动每轮都重试刷屏
            self._stamps = self._read_stamps()
            return self._config, False

    def try_reload(self) -> tuple[LoadedConfig, bool, str | None]:
        """``poll`` 的显式版本：把错误文本一并交回调用方输出。"""
        config, reloaded = self.poll()
        return config, reloaded, self.last_error


__all__ = ["ConfigWatcher"]
