"""核心数据模型 —— 接口契约的一部分，改动需全员评审（见 docs/contract.md）。"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"high": 3, "medium": 2, "low": 1, "info": 0}[self.value]


@dataclass(frozen=True)
class Event:
    """标准化事件。由 reader + preprocess 产出，checker 消费。"""

    ts: datetime
    source: str
    host: str = "localhost"
    fields: dict[str, Any] = field(default_factory=dict)
    raw: str = ""
    locator: str = ""

    def __post_init__(self) -> None:
        if not self.locator:
            raise ValueError("Event.locator 不可为空：证据链依赖它定位原始行")
        if not self.raw:
            raise ValueError("Event.raw 不可为空：证据链会丢失原始内容")


@dataclass
class Evidence:
    """证据链。每条 Finding 必填，用于证明结论可复现。"""

    raw_lines: list[str] = field(default_factory=list)
    locations: list[str] = field(default_factory=list)
    reproduce: str = ""
    hash_diff: str | None = None
    config_ref: str | None = None

    def is_complete(self) -> bool:
        has_proof = bool(self.raw_lines or self.hash_diff or self.config_ref)
        return bool(self.locations) and has_proof

    def summary(self) -> str:
        parts = list(self.locations[:3])
        if self.hash_diff:
            parts.append(self.hash_diff)
        if self.config_ref:
            parts.append(self.config_ref)
        return "|".join(parts)


@dataclass
class Finding:
    """巡检发现 / 告警。"""

    rule_id: str
    level: Severity
    title: str
    subject: str
    evidence: Evidence
    host: str = "localhost"
    compliance: list[str] = field(default_factory=list)
    detail: str = ""
    found_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self) -> None:
        if not isinstance(self.level, Severity):
            raise ValueError(
                f"Finding[{self.rule_id}].level 必须是 Severity 枚举，"
                f"收到 {type(self.level).__name__}={self.level!r}；"
                f"请用 Severity.HIGH 而不是字符串 \"high\""
            )
        if not self.evidence.is_complete():
            raise ValueError(
                f"Finding[{self.rule_id}] 证据不完整："
                "必须有 locations 且至少提供 raw_lines / hash_diff / config_ref 之一"
            )

    @property
    def fingerprint(self) -> str:
        """去重指纹。**只由语义身份决定，不含时间、行号、偏移等易变信息。**

        契约要求：同一问题跨轮次必须得到同一指纹，否则冷静期去重失效。
        历史实现把 ``evidence.summary()``（内含 ``文件:行号``）算进指纹，
        实测同一攻击仅因日志增长导致行号变化，指纹就会变（1221 → 1450 即变），
        去重完全失效。位置属于"证据"，不属于"身份"，故从指纹中剔除。
        """
        payload = f"{self.rule_id}|{self.host}|{self.subject}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "level": self.level.value,
            "title": self.title,
            "subject": self.subject,
            "host": self.host,
            "detail": self.detail,
            "compliance": self.compliance,
            "fingerprint": self.fingerprint,
            "found_at": self.found_at.isoformat(),
            "evidence": {
                "raw_lines": self.evidence.raw_lines,
                "locations": self.evidence.locations,
                "reproduce": self.evidence.reproduce,
                "hash_diff": self.evidence.hash_diff,
                "config_ref": self.evidence.config_ref,
            },
        }


@dataclass
class Snapshot:
    """巡检快照。用于时间点回放与两次快照差异对比。"""

    id: str
    created_at: datetime
    inputs: dict[str, Any] = field(default_factory=dict)
    config_digest: str = ""
    tool_version: str = ""
