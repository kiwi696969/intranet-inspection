"""核心数据模型 —— 接口契约的一部分，改动需全员评审（见 docs/contract.md）。"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


#: locator 尾部的行号（含区间）：`/var/log/auth.log:1221`、`a.log.2.gz:37-40`
_LOCATOR_LINE_SUFFIX = re.compile(r":\d+(?:-\d+)?$")

#: 身份摘要里直接列出路径的上限；超过就改用"计数 + 全量摘要"
_MAX_TOKEN_PATHS = 8

#: 指纹输入串的**唯一权威定义**。改 ``Finding.fingerprint`` 必须同步改这里。
#:
#: 指纹是"这条问题我通知过没有"的依据，消费方不止引擎自己：
#: C 的 ``alert_state.json`` 也用指纹做冷静期。输入串一改，新旧指纹就不可比 ——
#: 旧条目变成永远不会再命中的死条目，现存问题会被重发一遍。
#: 所以消费方需要知道"算法换没换"，这就需要版本号。
FINGERPRINT_SCHEME = "sha256(rule_id|host|subject|stable_token)[:16]"

#: 指纹算法版本。历史：1 = ``rule_id|subject|summary``（含行号，天天变，错）；
#: 2 = 加入 ``host``；3 = ``summary`` → ``stable_token``（v1.2，位置不再进身份）。
#:
#: 判断"要不要清库"只看这一个数：库里记的版本与本常量不一致，就必须丢掉旧指纹，
#: 否则第一次升级会把"算法变了"读成"问题都还在、只是没通知过"。
FINGERPRINT_ALGO_VERSION = 3


def _normalize_path(path: str) -> str:
    """路径归一化：反斜杠转正斜杠，压缩重复分隔符。

    **故意不动大小写**：Linux 上 `/etc/A.conf` 与 `/etc/a.conf` 是两个文件，
    统一小写会把它们合成一个指纹 → 漏报。Windows 的大小写差异属已知局限，
    宁可多报一条也不合并两条。
    """
    text = path.replace(chr(92), "/")
    text = re.sub(r"/{2,}", "/", text)
    return text.strip()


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

    #: 命中行**总数**（可能远大于 ``len(raw_lines)``）。
    #:
    #: ``None`` 与 ``0`` **不等价**：``0`` 是断言"一条都没命中"，``None`` 是"这轮没统计"。
    #: 报告侧只允许把 ``None`` 渲染成"总数未统计"，**绝不允许拿 ``len(raw_lines)`` 冒充分母**
    #: —— 那个分母恒等于分子，写出来是 5/5，比不写更误导。
    raw_lines_total: int | None = None
    #: ``raw_lines`` 实际保留的条数。``None`` 表示没填，报告侧可用 ``len(raw_lines)`` 补显示数
    #: （**只补分子，不补分母**）。
    raw_lines_shown: int | None = None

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

    def stable_token(self) -> str:
        """**身份**摘要：只保留稳定、能区分对象的部分，用于指纹。

        与 :meth:`summary` 的区别（这是去重能不能生效的关键）：

        - ``summary`` 面向人看，含行号与哈希值 —— 这些**每天都会变**
        - ``stable_token`` 面向判重，剔除一切易变项：
          行号（``/var/log/auth.log:1221`` → ``/var/log/auth.log``）、
          ``hash_diff``（文件再被改一次就变）、``raw_lines``（含时间戳与具体报文）

        为什么不能像"只留 rule_id + subject"那样把证据全丢掉：有些 checker 的
        ``subject`` 是主机或服务名（例如 ``ssh_root_login`` 的 subject 可能是主机名），
        全丢证据会让"root 从 IP A 登录"和"root 从 IP B 登录"撞成同一条指纹 → 漏报。
        保留"去行号后的文件路径 + 配置项路径"既稳定又不丢区分度。

        三个容易漏的细节（都是实测踩出来的）：

        1. **排序**：``locations`` 的顺序取决于命中顺序（日志追加、并发巡检都会变），
           顺序不同不等于问题不同
        2. **不截断**：早期只取前 3 条，第 4 个文件的差异会被忽略 → 不同问题撞指纹
        3. **分隔符归一**：``C:////a.log`` 与 ``C:/a.log`` 必须算同一个（大小写**不**归一，
           Linux 上大小写不同就是两个文件）

        另外 ``raw_lines_total`` / ``raw_lines_shown`` **不进摘要**：它们随命中行数变化，
        进了指纹就等于每次日志增长都换一个指纹，去重与冷静期库全部失效。
        """
        paths = {
            _normalize_path(_LOCATOR_LINE_SUFFIX.sub("", location.strip()))
            for location in self.locations
        }
        paths.discard("")
        ordered = sorted(paths)
        if len(ordered) <= _MAX_TOKEN_PATHS:
            parts = ordered
        else:
            digest = hashlib.sha256("|".join(ordered).encode("utf-8")).hexdigest()[:16]
            parts = [f"#{len(ordered)}:{digest}"]
        if self.config_ref:
            parts.append(self.config_ref.strip())
        return "|".join(parts)


#: 指纹算法版本号（契约 §二）。**给引擎状态库用**，不是报告层/告警层的前置依赖。
#:
#: 改算法必须 +1：引擎的 `hash_progress` 那类库里存着旧算法的指纹，版本号不变就分不清
#: "指纹变了"和"问题变了"。升级首轮会把已抑制的告警全部重报一遍。
#:
#: **谁在用**（2026-11-13 核过）：C 侧去重库**不读**这个常量 —— 它用
#: `Evidence.stable_token()` 算指纹，`alert_state.json` 里也不存算法版本号。
#: 所以补这个常量对 C 侧零影响，不要把它当成"清库开关"。
#:
#: 版本史：
#:   1 → ``sha256(rule_id | subject | evidence.summary())``（含行号与哈希值，不稳定）
#:   2 → ``sha256(rule_id | subject | stable_token())``（去掉行号/哈希）
#:   3 → ``sha256(rule_id | host | subject | stable_token())``（补 host，多主机不互相吞）
FINGERPRINT_ALGO = 3


@dataclass
class Finding:
    """巡检发现 / 告警。

    ``host`` 是受检对象归属的主机（契约 v1.1 新增，默认 ``localhost``）。
    它进了指纹：多主机归集时，同一规则同一 subject 在两台机上就是两个独立问题，
    否则去重会把另一台机的问题吞掉。单机场景下它是常量，不改变任何行为。
    """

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
        """去重指纹 = ``sha256(rule_id | host | subject | 稳定身份摘要)[:16]``。

        **位置是证据，不是身份。** 早期实现把 ``evidence.summary()``（含行号与哈希值）
        算进指纹，结果是：日志每天增长、行号从 1221 变 1450，同一个问题第二天就成了
        "新问题"，去重与冷静期全部失效；文件被改两次（hash_diff 变）同理。
        详见 ``Evidence.stable_token()``。

        ``host`` 也在身份里：去重是库内行为，但库里可能归集多台主机的结论。

        输入串的定义在 :data:`FINGERPRINT_SCHEME` 里，改这里必须同步改它并给
        :data:`FINGERPRINT_ALGO_VERSION` 加一 —— 指纹变了而版本号没变，消费方
        （C 的 ``alert_state.json``）会继续拿旧指纹比对，等于把现有问题当"已通知"。
        """
        payload = f"{self.rule_id}|{self.host}|{self.subject}|{self.evidence.stable_token()}"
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
                # 契约 v1.3：两个可选的计数。落库后读回来必须仍是原值 ——
                # 否则报告里的「显示 5/37 行」会在一次增量巡检后变回「总数未统计」。
                "raw_lines_total": self.evidence.raw_lines_total,
                "raw_lines_shown": self.evidence.raw_lines_shown,
            },
        }


# --------------------------------------------------------------- 未判定的判据
#
# 这一段放在**契约层**而不是告警层，是因为引擎和告警层都要用同一个判据。
#
# 起因（M6 集成，2026-11-18）：同一轮巡检跑两轮之后，
#   inspect run    说「冷静期拦截 16 条」
#   inspect report 说「告警 0 条 / 抑制 14 条 / 未判定 2 项」
# 16 = 14 + 2。两个数各自都对，但差在引擎层用的是 ``len(suppressed)``（含 INFO 级的
# 未判定条目），告警层只算真有结论的告警。读者看到两个数只会认为其中一个错了 ——
# 而"两个入口对不上"恰恰是评审最容易抓的点。判据只允许有一份。
#
# 判定用**语义锚点**而不是 rule_id：同一条规则既可能出真结论、也可能出未判定条目
# （``file_integrity`` 的「内容未变仅 mtime 变化」是**真结论**，不能一起收走），
# 按规则名一刀切会把真结论误标成"没查"。
UNDETERMINED_CONFIG_REFS = frozenset({"reader.mode"})
UNDETERMINED_TITLE_MARKS: tuple[str, ...] = ("无法判定", "子检查未执行")
UNDETERMINED_DETAIL_MARKS: tuple[str, ...] = ("本项结论不完整",)


def undetermined_reason(finding: Finding) -> str | None:
    """这条 Finding 是否属于「本轮没做出结论」。返回原因，否则 ``None``。"""
    if finding.level is not Severity.INFO:
        return None
    config_ref = str(finding.evidence.config_ref or "")
    if config_ref in UNDETERMINED_CONFIG_REFS or "无法判定权限位" in finding.title:
        return "权限位不可信（回放旧清单或当前平台无 POSIX 权限位），这些路径本轮未判定"
    if any(mark in finding.title for mark in UNDETERMINED_TITLE_MARKS):
        return f"子检查未执行：{finding.title}"
    if any(mark in (finding.detail or "") for mark in UNDETERMINED_DETAIL_MARKS):
        return finding.detail
    return None


@dataclass
class Snapshot:
    """巡检快照。用于时间点回放与两次快照差异对比。"""

    id: str
    created_at: datetime
    inputs: dict[str, Any] = field(default_factory=dict)
    config_digest: str = ""
    tool_version: str = ""
