"""等保 2.0 条款映射（契约 §6：``rules/compliance.yaml`` 归 C 独占）。

两层职责分得很清楚，不要混：

1. :mod:`loader` —— 把 YAML 读成对象，并按 ``rule_id`` 把条款号**注入** ``Finding.compliance``
   契约 §二 写的是"compliance 由配置注入"，所以 checker 里不该出现条款号；
2. :mod:`matrix` —— 把"11 个控制点 × 覆盖规则 × 本次命中"算成报告里那张合规矩阵。

>>> from intranet_inspection.compliance import load_compliance
>>> cmap = load_compliance("rules/compliance.yaml")
>>> cmap.clauses_for("ssh_brute_force")
['8.1.4.1', '8.1.4.3', '8.1.4.4']
"""

from .loader import (
    Clause,
    ComplianceError,
    ComplianceMap,
    MappingEntry,
    load_compliance,
    load_rule_ids,
)
from .matrix import (
    UNCOVERED_NEEDS,
    UNCOVERED_REASONS,
    ComplianceMatrix,
    MatrixRow,
    build_matrix,
)

__all__ = [
    "Clause",
    "ComplianceError",
    "ComplianceMap",
    "ComplianceMatrix",
    "MappingEntry",
    "MatrixRow",
    "UNCOVERED_NEEDS",
    "UNCOVERED_REASONS",
    "build_matrix",
    "load_compliance",
    "load_rule_ids",
]
