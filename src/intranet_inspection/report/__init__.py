"""C · 报告层（契约 §6：``report/`` 归 C）。

- :mod:`generator` —— 告警结果 → 模板上下文 → Markdown / HTML
- ``templates/`` —— 可改的版式（Jinja2），与数据形状解耦

报告固定回答四件事：数据源覆盖、每条告警的证据链、等保合规矩阵、本期未覆盖的控制点。
"""

from .generator import (
    COVERAGE_STATUS_NOTE,
    TEMPLATE_DIR,
    TOOL_VERSION,
    alert_view,
    build_context,
    coverage_view,
    prune_reports,
    render_html,
    render_json,
    render_markdown,
    write_reports,
)

__all__ = [
    "COVERAGE_STATUS_NOTE",
    "TEMPLATE_DIR",
    "TOOL_VERSION",
    "alert_view",
    "build_context",
    "coverage_view",
    "prune_reports",
    "render_html",
    "render_json",
    "render_markdown",
    "write_reports",
]
