"""时间戳归一化（FR-2.4）。

内网日志里同时存在 6 种时间写法，全部要归到 **UTC aware datetime**，否则跨源关联
（"同一个 IP 先爆破后登录"）会因为时区/精度错位而永远关联不上。

| 形态 | 样例 | 坑 |
|---|---|---|
| ISO8601 带偏移 | `2026-11-08T13:21:02.401221+08:00` | 无 |
| RFC3339 纳秒 | `2026-11-08T05:09:48.123456789Z` | 3.10 的 `fromisoformat` 不认 `Z`、也不认 9 位小数 |
| CLF / nginx | `08/Nov/2026:13:19:12 +0800` | 月份是英文缩写，`%z` 是 `+0800` 无冒号 |
| RFC3164 syslog | `Nov  8 13:21:02` | **没有年份**、**没有时区**、日期是空格补位 |
| auditd epoch | `audit(1794113388.412:1201)` | 秒.毫秒 + 序列号 |
| W3C（IIS） | `2026-11-08 05:09:48` | 是 UTC 但**没有任何标记**，不能当本地时间 |

关于"没有年份"的补全规则（最容易在跨年时炸）：先按当前年补，若补出来的时间比
``now`` 晚 30 天以上，说明它其实是去年的记录，年份减 1。这个规则写错的后果是
12 月做的测试到 1 月就全红。
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

UTC = timezone.utc

#: 年份回退阈值：补出来的时间比 now 晚超过这个量，就认为跨年了。
_YEAR_ROLLBACK = timedelta(days=30)

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}

_RFC3164_RE = re.compile(
    r"^(?P<month>[A-Za-z]{3})\s+(?P<day>\d{1,2})\s+(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})$"
)
_CLF_RE = re.compile(
    r"^(?P<day>\d{2})/(?P<month>[A-Za-z]{3})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+(?P<tz>[+-]\d{4})$"
)
_W3C_RE = re.compile(
    r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})(?:\.(?P<frac>\d+))?$"
)
_EPOCH_RE = re.compile(r"^audit\((?P<sec>\d+)\.(?P<msec>\d+):(?P<seq>\d+)\)$")


def to_utc(dt: datetime) -> datetime:
    """统一成 UTC aware。naive 时间按 UTC 处理（不做本地时区猜测，避免测试环境依赖）。"""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _truncate_fraction(text: str, digits: int = 6) -> str:
    """把小数位截到 ``digits`` 位：3.10 的 fromisoformat 只吃 3 或 6 位。

    **不用正则**：这是每行都会走的路径（10 万行就是 10 万次），
    而它要做的只是"找到小数点、数到第 digits 位、切一刀"。
    实测这一步原来是 `parse_iso8601` 里最贵的部分之一（每次一次 `re.search`）。
    """
    dot = text.find(".")
    if dot < 0:
        return text
    end = dot + 1
    size = len(text)
    while end < size and text[end].isdigit():
        end += 1
    if end - dot - 1 <= digits:
        return text
    # 保留前 digits 位小数 + 原样的后缀（时区 / `Z` 已在调用方处理过）
    return text[: dot + 1 + digits] + text[end:]


def parse_iso8601(text: str) -> datetime | None:
    """ISO8601 / RFC3339，含 `Z` 后缀与纳秒小数。"""
    value = text.strip()
    if value.endswith(("Z", "z")):
        value = value[:-1] + "+00:00"
    value = _truncate_fraction(value)
    try:
        return to_utc(datetime.fromisoformat(value))
    except ValueError:
        return None


def infer_year(
    month: int,
    day: int,
    hour: int,
    minute: int,
    second: int,
    *,
    now: datetime | None = None,
) -> datetime:
    """给 RFC3164 这种没年份的时间戳补年份，并处理跨年回退。"""
    now = now or datetime.now(UTC)
    try:
        candidate = datetime(now.year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:
        # 2 月 29 日在平年会抛错 —— 退到 3 月 1 日，别让整条日志丢掉
        candidate = datetime(now.year, month, 1, hour, minute, second, tzinfo=UTC)
    if candidate - now > _YEAR_ROLLBACK:
        try:
            candidate = candidate.replace(year=candidate.year - 1)
        except ValueError:
            candidate = candidate.replace(year=candidate.year - 1, day=28)
    return candidate


def parse_rfc3164(text: str, *, now: datetime | None = None) -> datetime | None:
    """`Nov  8 13:21:02`：无年份、无时区，按 UTC 解释并补年份。"""
    match = _RFC3164_RE.match(text.strip())
    if not match:
        return None
    month = _MONTHS.get(match.group("month").lower())
    if month is None:
        return None
    return infer_year(
        month,
        int(match.group("day")),
        int(match.group("hour")),
        int(match.group("minute")),
        int(match.group("second")),
        now=now,
    )


def parse_clf(text: str) -> datetime | None:
    """`08/Nov/2026:13:19:12 +0800`：self-contained，直接带偏移转 UTC。"""
    match = _CLF_RE.match(text.strip())
    if not match:
        return None
    month = _MONTHS.get(match.group("month").lower())
    if month is None:
        return None
    raw_tz = match.group("tz")
    offset = timedelta(hours=int(raw_tz[1:3]), minutes=int(raw_tz[3:5]))
    if raw_tz[0] == "-":
        offset = -offset
    dt = datetime(
        int(match.group("year")),
        month,
        int(match.group("day")),
        int(match.group("hour")),
        int(match.group("minute")),
        int(match.group("second")),
        tzinfo=timezone(offset),
    )
    return dt.astimezone(UTC)


def parse_w3c(text: str) -> datetime | None:
    """IIS W3C 的 `2026-11-08 05:09:48`：**本身就是 UTC**，不要再套本地时区。"""
    match = _W3C_RE.match(text.strip())
    if not match:
        return None
    frac = match.group("frac") or ""
    micro = int((frac + "000000")[:6])
    return datetime(
        int(match.group("year")),
        int(match.group("month")),
        int(match.group("day")),
        int(match.group("hour")),
        int(match.group("minute")),
        int(match.group("second")),
        micro,
        tzinfo=UTC,
    )


def parse_epoch_text(text: str) -> datetime | None:
    """auditd 的 `audit(1794113388.412:1201)`，返回秒.毫秒对应的 UTC。"""
    match = _EPOCH_RE.match(text.strip())
    if not match:
        return None
    return epoch_to_utc(int(match.group("sec")), int(match.group("msec")))


def epoch_to_utc(seconds: int, millis: int = 0) -> datetime:
    return datetime.fromtimestamp(seconds, tz=UTC).replace(microsecond=millis * 1000)


def parse_timestamp(text: str, *, now: datetime | None = None) -> datetime | None:
    """依次尝试各形态。识别不了返回 ``None``（调用方决定是继承上一条还是丢弃）。"""
    for parser in (parse_iso8601, parse_clf, parse_w3c, parse_rfc3164):
        if parser is parse_rfc3164:
            result = parser(text, now=now)
        else:
            result = parser(text)
        if result is not None:
            return result
    return None
