"""配置加载器 —— 优先级链、错误定位、路径基准。

FR-4.3 的优先级：**命令行 > 环境变量 > 配置文件 > 内置默认值**。

三个容易做错、做错了现场很难查的点，这里逐个钉死：

1. **相对路径基准是配置文件所在目录，不是进程 CWD**（契约 §5.1）。
   用户从 ``/opt`` 还是 ``/root`` 启动，``../var/inspect.db`` 必须指向同一个文件。
   否则症状是"昨晚的读数不见了"——其实是写到了另一个库里。
2. **报错要带行号**。Pydantic 只知道"哪个字段"，不知道"第几行"，所以拿
    :mod:`yamlio` 的行号索引把 ``loc`` 翻译成 ``文件:行``。
3. **不静默吞错**。一次把所有问题报出来，别让人改一轮跑一轮；但
   "不致命的问题"（规则被覆盖、override 键拼错）走 warning，不阻断启动 ——
   守护进程在半夜因为一条拼写错误退出，比配错更糟。
"""

from __future__ import annotations

import copy
import hashlib
import os
import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import yaml
from pydantic import ValidationError

from .errors import ORIGIN_CLI, ORIGIN_ENV, ORIGIN_FILE, ConfigError, ConfigIssue
from .rules import RuleSet, load_rules
from .schema import EXPECTED_BY_TYPE, AppConfig
from .yamlio import YamlDocument, display_path, format_loc, load_yaml_document

#: 默认配置文件。相对 CWD —— 这是唯一一个"相对 CWD"的路径，
#: 因为"你没告诉我配置在哪"只能按约定俗成的项目结构猜一次。
DEFAULT_CONFIG_PATH = "config/example.yaml"

ENV_PREFIX = "INSPECT_"
ENV_CONFIG = "INSPECT_CONFIG"

_INT_RE = re.compile(r"^[+-]?\d+$")
_FLOAT_RE = re.compile(r"^[+-]?\d+\.\d+$")
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


@dataclass
class LoadedConfig:
    """一份已校验、已解析路径、已加载规则的配置。"""

    app: AppConfig
    path: Path
    base_dir: Path
    digest: str
    rules: RuleSet
    warnings: list[str] = field(default_factory=list)
    #: 哪些键被环境变量 / 命令行覆盖过（排障用："为什么跑了 4 个线程"）
    overridden: dict[str, str] = field(default_factory=dict)
    #: 参与 digest 的文件（快照要记录配置指纹，事后能证明"用哪份配置跑的"）
    inputs: list[str] = field(default_factory=list)

    # ---------------------------------------------------------------- 视图
    def summary(self) -> dict[str, Any]:
        app = self.app
        return {
            "config": display_path(self.path),
            "digest": self.digest,
            "dry_run": app.tool.dry_run,
            "log_sources": [s.name for s in app.targets.log_sources],
            "baseline_paths": len(app.targets.baseline_paths),
            "rule_files": len(self.rules.files),
            "rules_total": len(self.rules.rules),
            "rules_active": len(self.rules.active),
            "alert_channels": [c.type for c in app.alert.channels],
            "warnings": len(self.warnings),
            "overridden": dict(self.overridden),
        }

    def effective_yaml(self) -> str:
        """生效配置（默认值 + 文件 + 环境变量 + 命令行 合并之后）。"""
        return yaml.safe_dump(
            self.app.model_dump(mode="json"), allow_unicode=True, sort_keys=False
        )


# ---------------------------------------------------------------- 环境变量 / 命令行
def parse_scalar(value: str) -> Any:
    """把环境变量字符串转成合适类型。

    只做最小推断：布尔 → 整数 → 浮点 → 字符串。``max_workers="8"`` 若不转成
    int，Pydantic 的非严格模式也会收，但 ``"yes"`` 这类会漏；显式转一次更可控。
    """
    text = value.strip()
    lowered = text.lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    if _INT_RE.match(text):
        return int(text)
    if _FLOAT_RE.match(text):
        return float(text)
    return value


def env_overrides(env: Mapping[str, str] | None = None) -> dict[tuple[str, ...], Any]:
    """``INSPECT_ENGINE__MAX_WORKERS=4`` → ``{("engine","max_workers"): 4}``

    双下划线分隔"节"与"键"：单下划线在 ``max_workers`` 这种键名里本来就有，
    用它当分隔符会切错。
    """
    source = os.environ if env is None else env
    result: dict[tuple[str, ...], Any] = {}
    for key, value in source.items():
        if not key.startswith(ENV_PREFIX) or key == ENV_CONFIG:
            continue
        body = key[len(ENV_PREFIX):]
        if "__" not in body:
            continue
        section, _, name = body.partition("__")
        if not section or not name:
            continue
        result[(section.lower(), name.lower())] = parse_scalar(value)
    return result


def _nest_set(target: dict[str, Any], path: Sequence[str], value: Any) -> None:
    node: dict[str, Any] = target
    for part in path[:-1]:
        nxt = node.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            node[part] = nxt
        node = nxt
    node[path[-1]] = value


# ---------------------------------------------------------------- 错误翻译
def _origin_of(loc: Sequence[Any], overridden: Mapping[str, str]) -> str:
    """判断这个错误位置是"文件里写的"还是"环境变量 / 命令行盖上去的"。

    Pydantic 报错的 ``loc`` 可能指到父节点（整个 section 类型错了），
    所以从最长前缀往最短找。
    """
    key = tuple(loc)
    while key:
        origin = overridden.get(format_loc(key) or "")
        if origin:
            return origin
        key = key[:-1]
    return ORIGIN_FILE


def _humanize(err: Mapping[str, Any]) -> str:
    """把 Pydantic 的英文原文换成中文。

    不改这一步的话，报错长这样：
    ``Input should be greater than or equal to 1`` —— 位置对了，但读起来还是要
    在脑子里翻译一次。配置层是给运维用的，不是给框架作者看的。
    """
    etype = str(err.get("type") or "")
    ctx = err.get("ctx") or {}
    value = err.get("input")
    if etype == "value_error":
        message = str(err.get("msg") or "")
        return message.removeprefix("Value error, ").removeprefix("Assertion failed, ")

    if etype == "missing":
        return "缺少必填项"
    if etype == "extra_forbidden":
        return "出现未定义的键"
    if etype in ("bool_type", "bool_parsing"):
        return f"需要布尔值，收到 {value!r}"
    if etype in ("int_type", "int_parsing"):
        return f"需要整数，收到 {value!r}"
    if etype in ("float_type", "float_parsing", "decimal_parsing"):
        return f"需要数字，收到 {value!r}"
    if etype == "string_type":
        return f"需要字符串，收到 {type(value).__name__}"
    if etype == "list_type":
        return f"需要列表，收到 {type(value).__name__}"
    if etype == "dict_type" or etype in ("model_type", "model_attributes_type"):
        return f"需要映射（key: value），收到 {type(value).__name__}"
    if etype == "greater_than_equal":
        return f"值 {value!r} 小于允许的最小值 {ctx.get('ge')}"
    if etype == "greater_than":
        return f"值 {value!r} 必须大于 {ctx.get('gt')}"
    if etype == "less_than_equal":
        return f"值 {value!r} 超过允许的最大值 {ctx.get('le')}"
    if etype == "less_than":
        return f"值 {value!r} 必须小于 {ctx.get('lt')}"
    if etype == "string_too_short":
        return f"字符串过短（至少 {ctx.get('min_length')} 个字符）"
    if etype == "too_short":
        return f"列表至少需要 {ctx.get('min_length')} 项"
    return str(err.get("msg") or "取值非法").removeprefix("Value error, ")


def _expected_for(err: Mapping[str, Any]) -> str | None:
    """FR-4.2 的"期望类型"。能算出具体边界的就别写"不小于下界"。"""
    etype = str(err.get("type") or "")
    ctx = err.get("ctx") or {}
    if etype == "greater_than_equal":
        return f"不小于 {ctx.get('ge')}"
    if etype == "greater_than":
        return f"大于 {ctx.get('gt')}"
    if etype == "less_than_equal":
        return f"不大于 {ctx.get('le')}"
    if etype == "less_than":
        return f"小于 {ctx.get('lt')}"
    if etype in ("string_too_short", "too_short"):
        return f"至少 {ctx.get('min_length')} 项"
    return EXPECTED_BY_TYPE.get(etype)


def _translate_validation_error(
    exc: ValidationError,
    doc: YamlDocument,
    overridden: Mapping[str, str],
) -> ConfigError:
    issues: list[ConfigIssue] = []
    for err in exc.errors():
        loc = tuple(err.get("loc") or ())
        message = _humanize(err)
        expected = _expected_for(err)

        origin = _origin_of(loc, overridden)
        if origin == ORIGIN_CLI:
            issues.append(
                ConfigIssue(
                    message=message,
                    field_path=format_loc(loc),
                    expected=expected,
                    hint="该值来自命令行参数，配置文件里的同名字段已被覆盖",
                    origin=ORIGIN_CLI,
                )
            )
        elif origin == ORIGIN_ENV:
            issues.append(
                ConfigIssue(
                    message=message,
                    field_path=format_loc(loc),
                    expected=expected,
                    hint="该值来自环境变量，配置文件里的同名字段已被覆盖",
                    origin=ORIGIN_ENV,
                )
            )
        else:
            hint = None
            if err.get("type") == "extra_forbidden":
                hint = "配置写错键名不会有任何提示，只会让这项设置静默失效，所以这里直接报错"
            issues.append(doc.issue(message, loc=loc, expected=expected, hint=hint))

    if not issues:  # pragma: no cover - pydantic 至少给一条
        return ConfigError.single("配置校验失败", file=doc.name)
    return ConfigError(issues, title="配置校验失败")


# ---------------------------------------------------------------- 路径解析
def _resolve(value: str, base: Path) -> str:
    """解析成绝对路径字符串。

    以 ``/`` 开头的路径**原样保留**（只做 posix 归一化）：这类路径描述的是被巡检
    主机上的位置（``/var/log/auth.log``），与运行本工具的机器无关。
    在 Windows 上做 ``Path.resolve()`` 会把它改写成 ``C:/var/...``，那是错的。
    """
    if value.startswith("/"):
        return posixpath.normpath(value)
    p = base / value
    try:
        return p.resolve().as_posix()
    except OSError:  # pragma: no cover - Windows 上极端路径
        return p.as_posix()


def _resolve_paths(app: AppConfig, base: Path) -> AppConfig:
    """把配置文件里的相对路径按"配置文件所在目录"解析成绝对路径。

    只解析**工具自己产出的路径**与**规则文件路径**。日志候选路径、基线路径
    必须是绝对路径（schema 已校验），它们描述的是被巡检主机上的位置，
    与配置文件放在哪无关。
    """
    cache = app.cache.model_copy(update={"db_path": _resolve(app.cache.db_path, base)})
    report = app.report.model_copy(update={"output_dir": _resolve(app.report.output_dir, base)})
    channels = []
    for channel in app.alert.channels:
        path_value = getattr(channel, "path", None)
        if path_value:
            # extra="allow" 的模型用 model_validate 重建，不走 model_copy：
            # model_copy 的 update 对 extra 字段不可靠（会进 __dict__ 而非 extras）
            merged = channel.model_dump()
            merged["path"] = _resolve(str(path_value), base)
            channels.append(type(channel).model_validate(merged))
        else:
            channels.append(channel)
    alert = app.alert.model_copy(update={"channels": channels})
    rules = app.rules.model_copy(
        update={"files": [_resolve(f, base) for f in app.rules.files]}
    )
    return app.model_copy(
        update={"cache": cache, "report": report, "alert": alert, "rules": rules}
    )


def _digest(paths: Iterable[Path]) -> tuple[str, list[str]]:
    """配置指纹：主配置 + 所有规则文件的字节内容。

    快照记录这个指纹，事后能回答"这次巡检用的是哪份配置"。
    规则文件纳入指纹是安全要求：规则被改 = 检测逻辑被绕过。
    """
    hasher = hashlib.sha256()
    used: list[str] = []
    for path in paths:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        hasher.update(path.name.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(data)
        hasher.update(b"\0")
        used.append(display_path(path))
    return hasher.hexdigest()[:16], used


# ---------------------------------------------------------------- 主入口
def load_config(
    path: str | Path | None = None,
    *,
    cli_overrides: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
    with_rules: bool = True,
) -> LoadedConfig:
    """加载并校验主配置。

    :param path: 配置文件路径。缺省顺序：``env[INSPECT_CONFIG]`` → ``config/example.yaml``
    :param cli_overrides: ``{"tool.dry_run": False}`` 形式的命令行覆盖
    :param env: 环境变量映射，默认取 ``os.environ``
    :param with_rules: 是否同时加载规则文件（只校验主配置时可关掉）
    """
    source_env = os.environ if env is None else env
    if path is None:
        path = source_env.get(ENV_CONFIG) or DEFAULT_CONFIG_PATH
    config_path = Path(path)
    if not config_path.is_absolute():
        config_path = (Path.cwd() / config_path).resolve()

    doc = load_yaml_document(config_path)
    raw = copy.deepcopy(doc.data)

    # ---- 优先级链：默认值（Pydantic 默认）< 文件 < 环境变量 < 命令行
    overridden: dict[str, str] = {}
    for loc, value in env_overrides(source_env).items():
        _nest_set(raw, loc, value)
        overridden[format_loc(loc) or ""] = ORIGIN_ENV
    for dotted, value in (cli_overrides or {}).items():
        if value is None:
            continue
        _nest_set(raw, dotted.split("."), value)
        overridden[dotted] = ORIGIN_CLI

    try:
        app = AppConfig.model_validate(raw)
    except ValidationError as exc:
        raise _translate_validation_error(exc, doc, overridden) from None

    base_dir = config_path.parent
    app = _resolve_paths(app, base_dir)

    rule_set = RuleSet()
    if with_rules:
        rule_set = load_rules(
            app.rules.files,
            base_dir=base_dir,
            overrides=app.rules.overrides,
            enabled=app.rules.enabled,
            disabled=app.rules.disabled,
            config_doc=doc,
        )

    digest, inputs = _digest([config_path] + [Path(f) for f in app.rules.files])

    loaded = LoadedConfig(
        app=app,
        path=config_path,
        base_dir=base_dir,
        digest=digest,
        rules=rule_set,
        warnings=[],
        overridden=overridden,
        inputs=inputs,
    )
    loaded.warnings.extend(rule_set.warnings)

    # 配置层面的"能跑但可疑"情况，统一在这里补
    if app.alert.channels and app.tool.dry_run:
        loaded.warnings.append(
            "tool.dry_run=true（影子模式）：告警只写本地文件，不会真的发出去"
        )
    if not app.targets.log_sources:
        loaded.warnings.append(
            "targets.log_sources 为空：没有配置任何日志源，日志类规则将无事可做"
        )
    if not app.rules.files:
        loaded.warnings.append(
            "rules.files 为空：没有加载任何规则文件，本轮不会产出告警（≠ 系统安全）"
        )
    return loaded


def check_config(
    path: str | Path | None = None,
    *,
    cli_overrides: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[LoadedConfig | None, str | None]:
    """``inspect config validate`` 用：不抛异常，返回 (结果, 错误文本)。"""
    try:
        return load_config(path, cli_overrides=cli_overrides, env=env), None
    except ConfigError as exc:
        return None, exc.to_text()


__all__ = [
    "DEFAULT_CONFIG_PATH",
    "ENV_CONFIG",
    "ENV_PREFIX",
    "LoadedConfig",
    "check_config",
    "env_overrides",
    "load_config",
    "parse_scalar",
]
