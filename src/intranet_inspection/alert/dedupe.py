"""去重与冷静期（M3 交付项「去重」）。

要解决的问题不是"少发几条"，而是**别让真告警被噪声淹没**：SSH 暴力破解 5 分钟 13 条，
如果逐条通知，运维第二天就会把这条规则关掉 —— 连真正的入侵一起静音。

三段逻辑，各自独立、都能单独测：

1. **指纹**：``Finding.fingerprint``（契约层，``rule_id | subject | 稳定身份摘要``）。
   本模块**不自己算指纹**，只当它是 key。位置（行号）与哈希值不进指纹，否则日志一长、
   文件一改就又变成"新问题"，去重永远失效。
2. **判定**：:func:`decide` 是纯函数 —— 给"上次的状态 + 这次的时间"，返回
   ``new / summary / cooldown / reopen``。没有 IO，可以用固定时间点穷举。
3. **持久化**：:class:`JsonStateStore` 把每个指纹的状态落成 JSON，进程重启后冷静期仍然有效。
   写盘用"临时文件 + ``os.replace``"，避免断电写坏一半。

窗口按**最终级别**分档（跟通道路由同一套口径）：

========  =========  ============================================
级别       窗口        窗口内行为
========  =========  ============================================
high       15 分钟     首次通知；窗口内每 10 次补一条摘要
medium     1 小时      同上
low        24 小时     只入库，进日报
info       7 天        只入库，不通知
========  =========  ============================================
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from ..models import Severity

ACTION_NEW = "new"
ACTION_SUMMARY = "summary"
ACTION_COOLDOWN = "cooldown"
ACTION_REOPEN = "reopen"

#: 冷却中的动作集合：这些不发出通知，但仍入库
QUIET_ACTIONS = frozenset({ACTION_COOLDOWN})


def _default_windows() -> dict[Severity, timedelta]:
    return {
        Severity.HIGH: timedelta(minutes=15),
        Severity.MEDIUM: timedelta(hours=1),
        Severity.LOW: timedelta(hours=24),
        Severity.INFO: timedelta(days=7),
    }


@dataclass(frozen=True)
class DedupePolicy:
    """去重策略。窗口可整体替换，便于现场调（例如演练期把 high 调到 1 分钟）。"""

    windows: Mapping[Severity, timedelta] = field(default_factory=_default_windows)
    #: 窗口内每 N 次补一条摘要（不是每条都发）
    summary_every: int = 10

    def window_for(self, level: Severity) -> timedelta:
        return self.windows.get(level, timedelta(hours=1))

    def window_minutes(self, level: Severity) -> int:
        return int(self.window_for(level).total_seconds() // 60)


@dataclass
class AlertState:
    """单个指纹的持久状态。字段全部可 JSON 序列化（时间为 ISO 字符串）。"""

    fingerprint: str
    rule_id: str = ""
    subject: str = ""
    level: str = Severity.MEDIUM.value
    first_seen: str = ""
    last_seen: str = ""
    occurrences: int = 1
    #: 上次真正发出通知的时间。冷静期从这里起算 —— 用 last_seen 会让"一直在报"
    #: 的告警永远发不出去（每次都被刷新），所以必须单独记。
    notified_at: str | None = None
    status: str = "open"

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "rule_id": self.rule_id,
            "subject": self.subject,
            "level": self.level,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "occurrences": self.occurrences,
            "notified_at": self.notified_at,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AlertState":
        return cls(
            fingerprint=str(data.get("fingerprint") or ""),
            rule_id=str(data.get("rule_id") or ""),
            subject=str(data.get("subject") or ""),
            level=str(data.get("level") or Severity.MEDIUM.value),
            first_seen=str(data.get("first_seen") or ""),
            last_seen=str(data.get("last_seen") or ""),
            occurrences=int(data.get("occurrences") or 1),
            notified_at=data.get("notified_at"),
            status=str(data.get("status") or "open"),
        )


@dataclass(frozen=True)
class Decision:
    action: str
    occurrences: int
    reason: str
    window_minutes: int = 0

    @property
    def is_quiet(self) -> bool:
        return self.action in QUIET_ACTIONS


def _parse(value: str | None, fallback: datetime) -> datetime:
    if not value:
        return fallback
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return fallback
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def decide(
    previous: AlertState | None,
    *,
    fingerprint: str,
    level: Severity,
    now: datetime,
    policy: DedupePolicy | None = None,
) -> Decision:
    """判定这次该"发"还是"闭嘴"。

    四种结果：

    - ``new``      从没见过 → 通知
    - ``summary``  窗口内已达 ``summary_every`` 的整数倍 → 补一条摘要（别让持续攻击完全静音）
    - ``cooldown`` 窗口内重复 → 只累加计数，不通知
    - ``reopen``   冷静期已过又出现 → 重新通知（说明问题还在，且没人处理）
    """
    policy = policy or DedupePolicy()
    window = policy.window_for(level)
    minutes = policy.window_minutes(level)

    if previous is None:
        return Decision(ACTION_NEW, 1, "首次出现", minutes)

    occurrences = max(1, previous.occurrences) + 1
    reference = _parse(previous.notified_at or previous.last_seen, now)
    elapsed = now - reference

    if elapsed >= window:
        return Decision(ACTION_REOPEN, occurrences, f"距上次通知已过 {minutes} 分钟窗口", minutes)

    if policy.summary_every > 0 and occurrences % policy.summary_every == 0:
        return Decision(
            ACTION_SUMMARY,
            occurrences,
            f"窗口内第 {occurrences} 次，补一条摘要",
            minutes,
        )

    left = int((window - elapsed).total_seconds() // 60)
    return Decision(ACTION_COOLDOWN, occurrences, f"冷静期内（约剩 {left} 分钟）", minutes)


def apply_decision(
    states: dict[str, AlertState],
    decision: Decision,
    *,
    fingerprint: str,
    rule_id: str,
    subject: str,
    level: Severity,
    now: datetime,
    notified: bool,
) -> AlertState:
    """按判定结果更新状态表，返回最新状态。

    ``notified=False`` 时**不刷新** ``notified_at`` —— 这是冷静期能生效的关键；
    若每次巡检都刷新它，告警就永远出不去。
    """
    stamp = now.isoformat()
    previous = states.get(fingerprint)
    state = AlertState(
        fingerprint=fingerprint,
        rule_id=rule_id,
        subject=subject,
        level=level.value,
        first_seen=previous.first_seen if previous and previous.first_seen else stamp,
        last_seen=stamp,
        occurrences=decision.occurrences,
        notified_at=(stamp if notified else (previous.notified_at if previous else None)),
        status=previous.status if previous else "open",
    )
    states[fingerprint] = state
    return state


class JsonStateStore:
    """指纹状态的 JSON 持久化。一轮巡检只读写一次，不做逐条落盘。"""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)

    def load(self) -> dict[str, AlertState]:
        if not self.path.exists():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            # 状态文件坏了不能连带把巡检搞挂：当成"首次运行"重新开始，
            # 代价是多发一批告警（方向安全），而不是静默漏报。
            return {}
        items = raw.get("alerts") if isinstance(raw, dict) else None
        if not isinstance(items, dict):
            return {}
        return {key: AlertState.from_dict(value) for key, value in items.items() if isinstance(value, dict)}

    def save(self, states: Mapping[str, AlertState]) -> None:
        payload = {
            "version": 1,
            "count": len(states),
            "alerts": {key: state.to_dict() for key, state in sorted(states.items())},
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # 临时文件 + os.replace：中途断电也不会留下半个 JSON
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".alert_state.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
