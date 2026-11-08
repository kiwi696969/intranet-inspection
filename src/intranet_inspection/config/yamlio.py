"""YAML 读取与行号索引。

PyYAML 的 ``safe_load`` 只给数据，不给"这一项在第几行"，而 FR-4.2 要求报错
带行号。所以这里读两次：

1. ``yaml.compose()`` 拿一份**带 mark 的节点树**，自己遍历建 ``配置路径 → 行号`` 索引
2. ``yaml.safe_load()`` 拿真正的 Python 数据交给 Pydantic

多读一次的开销可以忽略（配置文件就几十 KB），换来的是"错误能跳到具体某一行"。

顺带解决一个 PyYAML 的静默陷阱：**同一层出现重复键时 safe_load 只保留最后一个，
不报错**。配置里复制粘贴多了一段 ``log_sources``，前一段会被静默吃掉，
结果是"我明明配了这条日志源，为什么没生效"。这里显式检出并报错。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

import yaml

from .errors import ConfigError, ConfigIssue

#: 配置路径，例如 ``("targets", "log_sources", 0, "format")``
PathKey = tuple[Any, ...]


def display_path(path: Path) -> str:
    """尽量显示成相对路径，报错信息短一点、好读一点。"""
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except (ValueError, OSError):
        return path.as_posix()


@dataclass(frozen=True)
class YamlDocument:
    """一份已解析的 YAML 文件 + 行号索引。"""

    path: Path
    data: dict[str, Any]
    lines: dict[PathKey, int] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return display_path(self.path)

    def line_of(self, loc: Sequence[Any] | None) -> int | None:
        """按配置路径取行号；找不到就逐级回退到父节点。

        Pydantic 报的 ``loc`` 有时会指到父对象（例如整个 section 类型错了），
        回退能保证至少落到一个正确的行，不会指到文件头。
        """
        key: PathKey = tuple(loc or ())
        while key:
            if key in self.lines:
                return self.lines[key]
            key = key[:-1]
        return self.lines.get(())

    def issue(self, message: str, *, loc: Sequence[Any] | None = None, expected: str | None = None,
              hint: str | None = None) -> ConfigIssue:
        return ConfigIssue(
            message=message,
            file=self.name,
            line=self.line_of(loc),
            field_path=format_loc(loc),
            expected=expected,
            hint=hint,
        )


def format_loc(loc: Sequence[Any] | None) -> str | None:
    """``("targets","log_sources",0,"format")`` → ``targets.log_sources[0].format``"""
    if not loc:
        return None
    out = ""
    for part in loc:
        if isinstance(part, int):
            out += f"[{part}]"
        elif out:
            out += f".{part}"
        else:
            out = str(part)
    return out or None


def _walk(node: yaml.Node, path: PathKey, lines: dict[PathKey, int], dups: list[ConfigIssue], name: str) -> None:
    """遍历节点树，记录每个路径的起始行号，并检出重复键。"""
    if isinstance(node, yaml.MappingNode):
        seen: dict[Any, int] = {}
        for key_node, value_node in node.value:
            key = key_node.value
            child = path + (key,)
            lines.setdefault(child, key_node.start_mark.line + 1)
            if key in seen:
                dups.append(
                    ConfigIssue(
                        message=f"键 {key!r} 重复定义（上一次在第 {seen[key]} 行）",
                        file=name,
                        line=key_node.start_mark.line + 1,
                        field_path=format_loc(path) or None,
                        expected="同一层每个键只能出现一次",
                        hint="PyYAML 对重复键只保留最后一个，前一段会被静默忽略，"
                             "所以「配了却没生效」多半就是这里",
                    )
                )
            else:
                seen[key] = key_node.start_mark.line + 1
            _walk(value_node, child, lines, dups, name)
    elif isinstance(node, yaml.SequenceNode):
        for index, item in enumerate(node.value):
            child = path + (index,)
            lines.setdefault(child, item.start_mark.line + 1)
            _walk(item, child, lines, dups, name)


def load_yaml_document(path: str | Path, *, required: bool = True) -> YamlDocument:
    """读一份 YAML，返回数据 + 行号索引。语法错误直接抛 :class:`ConfigError`。"""
    p = Path(path)
    name = display_path(p)
    try:
        text = p.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        if not required:
            return YamlDocument(path=p, data={}, lines={})
        raise ConfigError.single(
            f"配置文件不存在：{name}",
            title="配置文件读取失败",
            file=name,
            expected="一个可读的 YAML 文件",
            hint="用 --config 指定路径，或设置环境变量 INSPECT_CONFIG；"
                 "仓库内的参考配置是 config/example.yaml",
        ) from None
    except OSError as exc:
        raise ConfigError.single(
            f"配置文件无法读取：{name}（{exc.strerror or exc}）",
            title="配置文件读取失败",
            file=name,
            expected="可读文件",
            hint="检查文件权限；内网环境常见原因是配置放在只有 root 可读的目录",
        ) from None

    # 1) 带 mark 的节点树，建行号索引
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        raise ConfigError.single(
            f"YAML 语法错误：{getattr(exc, 'problem', exc)}",
            title="配置文件解析失败",
            file=name,
            line=(mark.line + 1) if mark else None,
            expected="合法的 YAML",
            hint="最常见的是缩进用了 Tab、冒号后缺空格、引号没闭合",
        ) from None

    lines: dict[PathKey, int] = {}
    dups: list[ConfigIssue] = []
    if root is not None:
        _walk(root, (), lines, dups, name)

    # 2) 真正的数据
    data = yaml.safe_load(text) or {}
    if not isinstance(data, dict):
        raise ConfigError.single(
            f"顶层必须是映射（dict），收到 {type(data).__name__}",
            file=name,
            line=1,
            expected="以 key: value 开头的 YAML 映射",
            hint="如果这是规则文件，请确认顶层有 schema: rule.v1 与 rules: [...]",
        )
    if dups:
        raise ConfigError(dups, title="配置文件存在重复键")

    return YamlDocument(path=p, data=data, lines=lines)


def merge_dict(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """递归合并：patch 覆盖 base，dict 逐键合并，其它类型整体替换。

    规则 ``overrides`` 需要这个语义 —— 只覆盖 ``params`` 里点名的键，
    未提及的键沿用规则文件里的值。列表整体替换（不拼接），因为
    「白名单加一条」应该是显式写出完整列表，而不是猜合并顺序。
    """
    out = dict(base)
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merge_dict(out[key], value)
        else:
            out[key] = value
    return out
