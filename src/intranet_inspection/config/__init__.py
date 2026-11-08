"""A · 配置解析与校验（FR-4.1 / 4.2 / 4.3 / 4.4）。

层次很清楚，一层只干一件事：

- :mod:`errors` —— 错误形态：文件 + 行号 + 字段路径 + 期望
- :mod:`yamlio` —— 读 YAML、建行号索引、检出重复键
- :mod:`schema` —— Pydantic 模型：整份配置的形状、``format`` 白名单
- :mod:`rules` —— 规则文件加载、同 id 覆盖记 warning、``overrides`` 合并
- :mod:`loader` —— 优先级链（命令行 > 环境变量 > 文件 > 默认值）、路径基准
- :mod:`reload` —— 热加载，改坏了保留上一份可用配置

与 B 的边界：``log_sources`` 的**单项**解析归 B 的 ``LogSource.from_config()``，
本包只负责**整体**校验。校验先通过，才允许调用 ``from_config()``。
"""

from .errors import ORIGIN_CLI, ORIGIN_ENV, ORIGIN_FILE, ConfigError, ConfigIssue
from .loader import (
    DEFAULT_CONFIG_PATH,
    ENV_CONFIG,
    ENV_PREFIX,
    LoadedConfig,
    check_config,
    env_overrides,
    load_config,
    parse_scalar,
)
from .reload import ConfigWatcher
from .rules import LEVELS, RuleDef, RuleSet, load_rules
from .schema import (
    ALERT_CHANNEL_TYPES,
    AlertChannelConfig,
    AlertConfig,
    AppConfig,
    CacheConfig,
    EngineConfig,
    LogSourceConfig,
    ReportConfig,
    RuleSwitchConfig,
    TargetsConfig,
    ToolConfig,
    supported_formats,
)

__all__ = [
    "ALERT_CHANNEL_TYPES",
    "AlertChannelConfig",
    "AlertConfig",
    "AppConfig",
    "CacheConfig",
    "ConfigError",
    "ConfigIssue",
    "ConfigWatcher",
    "DEFAULT_CONFIG_PATH",
    "ENV_CONFIG",
    "ENV_PREFIX",
    "EngineConfig",
    "LEVELS",
    "LoadedConfig",
    "LogSourceConfig",
    "ORIGIN_CLI",
    "ORIGIN_ENV",
    "ORIGIN_FILE",
    "ReportConfig",
    "RuleDef",
    "RuleSet",
    "RuleSwitchConfig",
    "TargetsConfig",
    "ToolConfig",
    "check_config",
    "env_overrides",
    "load_config",
    "load_rules",
    "parse_scalar",
    "supported_formats",
]
