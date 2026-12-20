"""B · 日志预处理层（FR-2.2/2.3/2.4/2.5）。

把「原始日志行」变成「所有 checker 都能直接用的 Event」：

- :mod:`timestamps` —— 6 种时间形态归一化到 UTC（含 RFC3164 补年份）
- :mod:`parsers` —— syslog / CLF / auditd / JSON 行 / 数据库文本 / W3C 六类解析器
- :mod:`multiline` —— Java 堆栈、Python traceback 合并
- :mod:`fields` —— ``Event.fields`` 的键名契约（见 docs/event-fields.md）
- :mod:`pipeline` —— 串起 Reader → Event 的流水线，带统计

>>> from intranet_inspection.reader import FileReader, LogSource
>>> from intranet_inspection.preprocess import Preprocessor
>>> source = LogSource(name="auth", candidates=("/var/log/auth.log",), fmt="syslog")
>>> for event in Preprocessor().iter_events(FileReader(), source):
...     print(event.locator, event.fields["action"])
"""

from .fields import (
    ACTIONS,
    CORE_KEYS,
    FIELD_KEYS,
    OPTIONAL_KEYS,
    FieldError,
    build_fields,
    validate_fields,
)
from .multiline import MultiLineMerger, Record, merge_lines
from .parsers import PARSERS, Parsed, W3CParser, classify_message, get_parser
from .pipeline import PreprocessStats, Preprocessor, collect_events
from .timestamps import (
    infer_year,
    parse_clf,
    parse_epoch_text,
    parse_iso8601,
    parse_rfc3164,
    parse_timestamp,
    parse_w3c,
    to_utc,
)

__all__ = [
    "ACTIONS",
    "CORE_KEYS",
    "FIELD_KEYS",
    "OPTIONAL_KEYS",
    "FieldError",
    "MultiLineMerger",
    "PARSERS",
    "Parsed",
    "PreprocessStats",
    "Preprocessor",
    "Record",
    "W3CParser",
    "build_fields",
    "classify_message",
    "collect_events",
    "get_parser",
    "infer_year",
    "merge_lines",
    "parse_clf",
    "parse_epoch_text",
    "parse_iso8601",
    "parse_rfc3164",
    "parse_timestamp",
    "parse_w3c",
    "to_utc",
    "validate_fields",
]
