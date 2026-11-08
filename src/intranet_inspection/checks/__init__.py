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

for _finder, _name, _ispkg in pkgutil.iter_modules(__path__):
    if _name.startswith("_"):
        continue
    importlib.import_module(f"{__name__}.{_name}")

del _finder, _name, _ispkg, importlib, pkgutil

__all__: list[str] = []
