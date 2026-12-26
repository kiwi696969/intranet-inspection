"""主配置的 schema —— 整份 YAML 的形状在这里定死。

分工（见 docs/a-review-b-v1.4.md 第五节）：

- **单项解析**归 B：``LogSource.from_config()`` 把 ``log_sources`` 的一项变成 dataclass
- **整体校验**归 A：本模块。校验先通过，才允许调用 ``from_config()``

为什么必须先校验再解析：写错一个 ``format`` 若直接进解析层，结果是**解析出 0 条
事件**，报告显示"本次 0 条高危"。这会被读成"系统很安全"，而真相是规则根本没跑。
所以 ``format`` 用白名单卡死，且白名单**与 ``preprocess.parsers.PARSERS`` 的键
保持同源**（运行时取，不复制一份常量）—— 两份清单各自维护，早晚会不一致。

``extra="forbid"`` 是刻意的：配置里把 ``candidates`` 写成 ``candidate`` 这种错，
若被静默忽略，症状是"这条日志源永远 missing"，比报错难查得多。
例外是 ``alert.channels`` —— 不同通道各有自己的键，无法预先枚举，故 ``extra="allow"``。
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

#: 告警通道类型白名单。拼错一个字母（``fille``）不该静默降级成"没配通道"。
ALERT_CHANNEL_TYPES: frozenset[str] = frozenset({"file", "jsonl", "smtp", "syslog", "webhook"})

#: Pydantic 错误类型 → 给人看的"期望"文案。loader 用它拼 FR-4.2 要求的"期望类型"。
EXPECTED_BY_TYPE: dict[str, str] = {
    "missing": "必填项，不能省略",
    "extra_forbidden": "不认识的键（检查拼写；若确为新增字段，先改 schema 再写配置）",
    "string_type": "字符串",
    "int_type": "整数",
    "int_parsing": "整数（不要带引号或单位）",
    "float_type": "数字",
    "float_parsing": "数字（不要带引号或单位）",
    "bool_type": "布尔值 true / false",
    "bool_parsing": "布尔值 true / false（yes/no、1/0 也可）",
    "list_type": "列表",
    "dict_type": "映射（key: value）",
    "greater_than_equal": "不小于下界",
    "less_than_equal": "不大于上界",
    "greater_than": "大于下界（不能等于）",
    "string_too_short": "非空字符串",
    "too_short": "至少一项",
    "value_error": "合法取值",
}


_WINDOWS_ABS = re.compile(r"^[A-Za-z]:[\\/]")


def _is_absolute_path(path: str) -> bool:
    """绝对路径判定：POSIX ``/`` 开头，或 Windows 盘符（``C:\\`` / ``C:/``）。

    原来只认 ``startswith("/")``。巡检目标机是 Linux，但开发与演示在本机 Windows 上跑，
    ``D:/demo/etc`` 是货真价实的绝对路径却被拒 —— 现场演示时会先卡在配置校验。
    相对路径仍然拒：它的基准是"配置文件所在目录"，换个人执行结果就不同。
    """
    return path.startswith("/") or bool(_WINDOWS_ABS.match(path))


def supported_formats() -> list[str]:
    """``format`` 的合法取值 —— 直接取自解析器注册表，保证两边不会漂移。

    延迟导入：``config`` 是更底层的模块，模块级导入 ``preprocess`` 会让
    "配置层依赖日志格式实现"变成硬依赖，将来 M6 换解析器时不好收拾。
    """
    from ..preprocess.parsers import PARSERS

    return sorted(set(PARSERS) | {"w3c", "iis"})


class _Section(BaseModel):
    """所有配置节的基类：不认识的键一律报错。"""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ToolConfig(_Section):
    version: str = "0.1.0"
    #: 影子模式。首次部署必须为 true：只记录不发送，确认告警质量后再关。
    dry_run: bool = True


class EngineConfig(_Section):
    #: 并发上限。别把生产机 IO 打满，内网老机器 8 已经偏激进。
    max_workers: int = Field(default=8, ge=1, le=256)
    #: 单个检查项超时（秒）。防止一个卡死的检查拖垮整轮。
    task_timeout: float = Field(default=60.0, gt=0)
    incremental: bool = True
    #: 断点续检（FR-9.3）。大范围哈希校验被打断后，下次从断点继续。
    #: 关掉等于"每次中断都从头重算"，只在怀疑进度记错时才需要。
    resume: bool = True


class DaemonConfig(_Section):
    """守护模式（FR-1.2）的调度参数。

    单独成节而不是塞进 ``engine``：``engine`` 描述"这一轮怎么跑"（并发、超时），
    这里描述"多久跑一轮"。前者一行配置改一次就跑完全一致，后者只在长时间驻留时
    才有意义，混在一起会让"改并发"和"改周期"看起来是同一类改动。
    """

    #: 巡检周期（秒）。从**本轮开始**计时，不是从本轮结束 —— 见 daemon.py 的说明。
    interval: float = Field(default=300.0, gt=0)
    #: 连续失败多少轮后退出。留默认值而不是无限重试：配置改坏时每 5 分钟
    #: 静默失败一次，人根本发现不了；退出后 systemd 会重启并留下失败记录。
    max_failures: int = Field(default=5, ge=1)
    #: 启动后立刻跑一轮。晚 5 分钟才出第一份结论会让人以为进程没起来。
    run_on_start: bool = True


class CacheConfig(_Section):
    #: SQLite 状态库路径。相对路径按**配置文件所在目录**解析。
    db_path: str = "var/inspect.db"
    #: 保留最近几轮的巡检快照（M5）。**0 = 不清理**。
    #:
    #: 默认 50 是"守护模式按 5 分钟一轮 ≈ 4 小时"：足够覆盖一次值班的排查窗口，
    #: 又不至于让库无限长（每份快照含证据行，量级 10–200 KB）。
    #: 配 0 的人要么是在做长期归档，要么不知道自己在干什么 —— 两种都该显式声明。
    snapshot_keep: int = Field(default=50, ge=0)


class LogSourceConfig(_Section):
    """``targets.log_sources[]`` 的一项。

    注意这里只做形状校验，真正的 dataclass 由 B 的 ``LogSource.from_config()`` 造。
    """

    name: str = Field(min_length=1)
    format: str = "syslog"
    candidates: list[str] = Field(min_length=1)
    #: 契约 §5.5 取值链的中间一环：日志行内没有主机名时（Web/auditd）用它补。
    #: 行内值优先，配置不能覆盖行内值 —— 归集目录写错时，真实主机名不该被悄悄改掉。
    host: str | None = Field(default=None, min_length=1)
    #: 站点没部署该服务时缺失属正常，不产出 data_source_missing
    optional: bool = False
    #: 多行合并窗口（秒）。**默认 None = 不合并**。
    #: 开与不开会让"5 分钟内失败 N 次"的计数结果不同，这种影响判定结果的开关
    #: 不能有隐含默认值（契约 v1.1 第 9 条裁定）。
    merge_window_seconds: float | None = Field(default=None, gt=0)

    @field_validator("format")
    @classmethod
    def _check_format(cls, value: str) -> str:
        allowed = supported_formats()
        if value not in allowed:
            raise ValueError(
                f"未知日志格式 {value!r}，可选 {', '.join(allowed)}"
            )
        return value

    @field_validator("name")
    @classmethod
    def _check_name(cls, value: str) -> str:
        # 规则通过 params.source: auth 引用它，名字里带空格/斜杠会让引用变成猜谜
        if not value.replace("_", "").replace("-", "").replace(".", "").isalnum():
            raise ValueError(
                f"日志源名称 {value!r} 只能用字母、数字、下划线、点、短横线"
            )
        return value

    @field_validator("candidates")
    @classmethod
    def _check_candidates(cls, value: list[str]) -> list[str]:
        for item in value:
            # 这里原来写死 ``item.startswith("/")``，与同文件里的 ``_is_absolute_path``
            # 口径不一致：Windows 盘符路径（``D:/demo/auth.log``）被判非法，
            # 本机演示会在配置校验这一步就卡住。C 侧 2026-11-12 实测触发，改为一处口径。
            if not _is_absolute_path(item):
                raise ValueError(
                    f"候选路径 {item!r} 必须是绝对路径"
                    "（相对路径会跟随进程 CWD 变化，不同目录启动读到不同文件）"
                )
        return value


class TargetsConfig(_Section):
    log_sources: list[LogSourceConfig] = Field(default_factory=list)
    #: 被巡检主机标识。只影响**默认 host** 与断点会话键，不参与日志解析：
    #: 日志里的主机名以行内值为准（契约 §5.5），这里填的是"这台机器叫什么"。
    #: 留空即 ``localhost``；多目标归集到同一状态库时要填，否则断点会串台。
    host: str = ""
    baseline_paths: list[str] = Field(default_factory=list)
    #: 落盘基线文件（`inspect baseline accept` 写出来的那份）。
    #:
    #: **留空 = 按 `var/baseline/baseline.json` 探测**。显式配置的价值是确定性：探测不到时
    #: `file_integrity` 会退化成"自己跟自己比"、恒 0 条，而 0 条与"文件都没变"在报告上
    #: 完全同形。演示靶场、测试环境这类"基线不在默认位置"的场景必须能指定。
    baseline_file: str = ""
    whitelist: list[str] = Field(default_factory=list)
    #: 单轮每个日志源最多保留的事件数（0 = 显式不限）。给内存兜底：默认 100000 条
    #: （与 10 万行验收口径同量级，留出多行合并/续行余量）；超限只取前 N 条并把截断
    #: 写进本轮 warnings —— 结论只覆盖部分日志，**不会冒充完整一轮**。
    max_events: int = Field(default=100_000, ge=0)

    @field_validator("baseline_file")
    @classmethod
    def _check_baseline_file(cls, value: str) -> str:
        """基线文件也要求绝对路径，理由同 ``baseline_paths``：相对路径的基准是配置目录还是
        CWD，会在"`accept` 写"和"`run` 读"之间分叉。"""
        if value and not _is_absolute_path(value):
            raise ValueError(f"路径 {value!r} 必须是绝对路径")
        return value

    @field_validator("baseline_paths", "whitelist")
    @classmethod
    def _check_abs(cls, value: list[str]) -> list[str]:
        for item in value:
            if not _is_absolute_path(item):
                raise ValueError(f"路径 {item!r} 必须是绝对路径")
        return value

    @model_validator(mode="after")
    def _check_unique_names(self) -> "TargetsConfig":
        seen: dict[str, int] = {}
        for index, source in enumerate(self.log_sources):
            if source.name in seen:
                raise ValueError(
                    f"日志源名称 {source.name!r} 重复（第 {seen[source.name]} 项与第 {index} 项）；"
                    "规则用 params.source 按名字引用，重名会让引用指向不确定的那一个"
                )
            seen[source.name] = index
        return self


class RuleSwitchConfig(_Section):
    """主配置只放开关与覆盖，不放规则定义（契约 §5.1）。"""

    files: list[str] = Field(default_factory=list)
    #: 空 = 启用 files 里所有 enabled: true 的规则
    enabled: list[str] = Field(default_factory=list)
    #: 优先级高于 enabled，用于现场临时关闭某条规则
    disabled: list[str] = Field(default_factory=list)
    #: 只覆盖 params 里的指定键，未提及的沿用规则文件里的值
    overrides: dict[str, dict[str, Any]] = Field(default_factory=dict)


class AlertChannelConfig(BaseModel):
    """告警通道。不同 type 有自己的键，故放开 extra。"""

    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)

    type: str

    @field_validator("type")
    @classmethod
    def _check_type(cls, value: str) -> str:
        if value not in ALERT_CHANNEL_TYPES:
            raise ValueError(
                f"未知告警通道 {value!r}，可选 {', '.join(sorted(ALERT_CHANNEL_TYPES))}"
            )
        return value


class AlertConfig(_Section):
    dedup_window_minutes: int = Field(default=60, ge=0)
    channels: list[AlertChannelConfig] = Field(default_factory=list)


class ReportConfig(_Section):
    output_dir: str = "var/reports"
    template: str = "default"
    #: 契约 §5.4：必须输出"哪些数据源没读到"，否则 0 告警会被读成很安全
    include_data_source_coverage: bool = True
    #: 保留最近几轮报告（每轮一对 md/html），``0`` = 不清理。
    #:
    #: M7 守护模式按 ``--interval`` 周期跑，每轮一份带时间戳的文件不清理的话，
    #: 5 分钟一轮就是一天 288 轮、两周 4000 多个文件 —— 归档该留痕，但不该无限长。
    #: 只删本工具命名的 ``report-YYYYmmdd-HHMMSS``，目录里别人的文件不动。
    keep: int = Field(default=0, ge=0)


class AppConfig(_Section):
    """整份主配置。每个节都有默认值，所以最小配置只需要写 ``targets``。"""

    tool: ToolConfig = Field(default_factory=ToolConfig)
    engine: EngineConfig = Field(default_factory=EngineConfig)
    daemon: DaemonConfig = Field(default_factory=DaemonConfig)
    cache: CacheConfig = Field(default_factory=CacheConfig)
    targets: TargetsConfig = Field(default_factory=TargetsConfig)
    rules: RuleSwitchConfig = Field(default_factory=RuleSwitchConfig)
    alert: AlertConfig = Field(default_factory=AlertConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)

    # ---------------------------------------------------------------- 便捷视图
    def source_by_name(self, name: str) -> LogSourceConfig | None:
        for source in self.targets.log_sources:
            if source.name == name:
                return source
        return None


__all__ = [
    "ALERT_CHANNEL_TYPES",
    "EXPECTED_BY_TYPE",
    "AlertChannelConfig",
    "AlertConfig",
    "AppConfig",
    "CacheConfig",
    "DaemonConfig",
    "EngineConfig",
    "LogSourceConfig",
    "ReportConfig",
    "RuleSwitchConfig",
    "TargetsConfig",
    "ToolConfig",
    "supported_formats",
]
