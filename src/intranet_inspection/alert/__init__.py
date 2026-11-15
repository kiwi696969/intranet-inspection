"""C · 告警输出模块（契约 §6：``alert/`` 归 C）。

输入是各 checker 产出的 ``Finding``，输出是**一条能被追责的告警**：

- 分级（:mod:`severity`）—— 为什么是"高"，凭什么是"中"：给出 ``severity_reason``
- 去重与冷静期（:mod:`dedupe`）—— 同一问题不重复通知，但**一条都不丢**（抑制也入库）
- 通道（:mod:`channels`）—— 同一份结构化数据，落成 JSON / JSONL / 邮件 / syslog
- 流水线（:mod:`pipeline`）—— 把上面几步串成一次 ``run``

>>> from intranet_inspection.alert import AlertPipeline, JsonStateStore
>>> pipeline = AlertPipeline(store=JsonStateStore("var/alert_state.json"))
>>> bundle = pipeline.run(findings, coverage=reader.coverage, dry_run=True)
>>> bundle.counts()
{'high': 1, 'medium': 0, 'low': 0, 'info': 1}
"""

from .channels import (
    Channel,
    FileChannel,
    JsonlChannel,
    SmtpChannel,
    SyslogChannel,
    channels_from_config,
    default_channels,
)
from .dedupe import (
    ACTION_COOLDOWN,
    ACTION_NEW,
    ACTION_REOPEN,
    ACTION_SUMMARY,
    AlertState,
    Decision,
    DedupePolicy,
    JsonStateStore,
    apply_decision,
    decide,
)
from .models import (
    SEVERITY_LABEL,
    SEVERITY_ORDER,
    STATUS_ACKNOWLEDGED,
    STATUS_OPEN,
    STATUS_RESOLVED,
    STATUS_SUPPRESSED,
    UNDETERMINED_HINTS,
    Alert,
    AlertBundle,
    running_platform,
    severity_label,
    undetermined_reason,
)
from .pipeline import (
    RULE_ID_DATA_SOURCE_MISSING,
    UNREADABLE_SUBJECT,
    AlertPipeline,
    bundle_from_result,
    coverage_findings,
    escalate_unreadable,
)
from .severity import (
    FindingContext,
    SeverityPolicy,
    SeverityResult,
    evaluate_severity,
)

__all__ = [
    "ACTION_COOLDOWN",
    "ACTION_NEW",
    "ACTION_REOPEN",
    "ACTION_SUMMARY",
    "Alert",
    "AlertBundle",
    "AlertPipeline",
    "AlertState",
    "Channel",
    "Decision",
    "DedupePolicy",
    "FileChannel",
    "FindingContext",
    "JsonStateStore",
    "JsonlChannel",
    "RULE_ID_DATA_SOURCE_MISSING",
    "SEVERITY_LABEL",
    "SEVERITY_ORDER",
    "STATUS_ACKNOWLEDGED",
    "STATUS_OPEN",
    "STATUS_RESOLVED",
    "STATUS_SUPPRESSED",
    "SeverityPolicy",
    "SeverityResult",
    "SmtpChannel",
    "SyslogChannel",
    "UNDETERMINED_HINTS",
    "UNREADABLE_SUBJECT",
    "apply_decision",
    "bundle_from_result",
    "coverage_findings",
    "decide",
    "channels_from_config",
    "default_channels",
    "escalate_unreadable",
    "evaluate_severity",
    "running_platform",
    "severity_label",
    "undetermined_reason",
]
