"""检查项包：**导入本包即完成全部 checker 的自动发现**（契约 §四）。

契约写的是"新增检查项只需在 ``checks/`` 下实现类并加 ``@register``，引擎自动发现"。
空 ``__init__.py`` 做不到这一点：``import intranet_inspection.checks`` 不会执行任何
子模块，注册表始终是空的 —— ``inspect checkers`` 会显示"暂无检查项"，
而引擎按 ``rules[].checker`` 取类时会直接 ``KeyError``。测试没暴露这个问题，
是因为测试直接 ``from ...checks.log_rules import ...`` 绕过了包入口。

这里用 ``pkgutil`` 遍历本包，导入所有非下划线开头的模块，
让"加了文件就生效"这句承诺在真实运行时也成立。
"""

from __future__ import annotations

import importlib
import pkgutil

from .. import registry


def load_all() -> list[str]:
    """导入本包下所有 checker 模块，返回被导入的模块名（幂等）。"""
    loaded: list[str] = []
    for _finder, name, _ispkg in pkgutil.iter_modules(__path__):
        if name.startswith("_"):
            continue
        importlib.import_module(f"{__name__}.{name}")
        loaded.append(name)
    return loaded


def checker_ids() -> list[str]:
    """当前已注册的 checker 规范 id（不含别名）。"""
    return registry.ids()


# 导入即注册 —— 让 `import intranet_inspection.checks` 之后 registry 一定非空
load_all()

__all__ = ["load_all", "checker_ids"]

