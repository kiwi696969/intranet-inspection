"""6 类日志格式解析器（FR-2.2 / FR-2.5）。

设计原则：**解析器只认格式，不认路径**。同一个 syslog 解析器既能吃
`/var/log/auth.log`（Debian），也能吃 `/var/log/secure`（RHEL）—— 路径差异由
`reader/sources.py` 的候选探测解决，格式差异才由这里解决。

每个解析器产出 :class:`Parsed`（时间 + 主机 + 合规的 ``fields``），
字段键名一律走 :func:`intranet_inspection.preprocess.fields.build_fields`，
不允许自己拼 dict（见 `docs/event-fields.md`）。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from .fields import FieldError, build_fields
from .timestamps import (
    epoch_to_utc,
    parse_clf as parse_clf_timestamp,
    parse_iso8601,
    parse_rfc3164,
    parse_timestamp,
    parse_w3c as parse_w3c_timestamp,
)


@dataclass
class Parsed:
    """解析结果。``ts`` 为 ``None`` 表示该行没有可用时间戳（续行/无头部格式）。"""

    ts: datetime | None
    host: str | None = None
    fields: dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------- 通用分类


_SUDO_CMD_RE = re.compile(
    r"^(?P<user>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*PWD=[^;]*;\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$"
)
_SUDO_FAIL_CENTOS_RE = re.compile(r"^(?P<user>\S+)\s*:\s*(?P<n>\d+)\s+incorrect password attempts?")
_SUDO_FAIL_PAM_RE = re.compile(r"pam_unix\(sudo:auth\): authentication failure.*?(?:user=(?P<user>\S+))?$")
_SSH_FAIL_RE = re.compile(
    r"^Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_OK_RE = re.compile(r"^Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_SSH_INVALID_RE = re.compile(r"^Invalid user (?P<user>\S+) from (?P<ip>\S+)")
_CRON_USER_RE = re.compile(r"session (?:opened|closed) for user (?P<user>[A-Za-z0-9_.-]+)")
_AUTH_FAIL_APP_RE = re.compile(r"(?i)(?:authentication|login)\s+failed\s+for\s+user\s+(?P<user>\S+)")
_UPLOAD_NAME_RE = re.compile(r"(?i)uploaded\s+file\s+name:\s*(?P<path>\S+)")


def classify_message(message: str, *, unit: str | None = None) -> dict[str, Any]:
    """从正文里认出「动作 + 账号 + 来源」，返回可传给 ``build_fields`` 的 kwargs。

    这是把"成功/失败"判断收敛到一处的地方：所有基于文本的格式（syslog / 数据库文本 /
    JSON 的 message 字段）都走这一支，checker 不再各自写正则去猜。
    """
    text = message.strip()

    match = _SSH_FAIL_RE.search(text)
    if match:
        return {
            "action": "auth_failure",
            "user": match.group("user"),
            "user_valid": "invalid user" not in text,
            "src_ip": match.group("ip"),
            "port": match.group("port"),
        }
    match = _SSH_OK_RE.search(text)
    if match:
        return {
            "action": "auth_success",
            "user": match.group("user"),
            "user_valid": True,
            "src_ip": match.group("ip"),
            "port": match.group("port"),
        }
    match = _SSH_INVALID_RE.search(text)
    if match:
        return {
            "action": "auth_failure",
            "user": match.group("user"),
            "user_valid": False,
            "src_ip": match.group("ip"),
        }

    if unit == "sudo" or "sudo:" in text:
        match = _SUDO_CMD_RE.search(text)
        if match:
            return {"action": "sudo_command", "user": match.group("user"), "path": match.group("cmd")}
        match = _SUDO_FAIL_CENTOS_RE.search(text)
        if match:
            return {"action": "sudo_failure", "user": match.group("user")}
        match = _SUDO_FAIL_PAM_RE.search(text)
        if match and (match.groupdict().get("user") or "authentication failure" in text):
            return {"action": "sudo_failure", "user": match.groupdict().get("user")}

    match = _CRON_USER_RE.search(text)
    if match:
        return {"action": "other", "user": match.group("user")}

    match = _AUTH_FAIL_APP_RE.search(text)
    if match:
        return {"action": "auth_failure", "user": match.group("user")}

    match = _UPLOAD_NAME_RE.search(text)
    if match:
        # 上传的文件名本身就是证据（`../../../etc/cron.d/backdoor.sh`），不要过滤掉
        return {"action": "other", "path": match.group("path")}

    return {"action": "other"}


# ------------------------------------------------------------------ 1) syslog


_SYSLOG_RE = re.compile(
    r"^(?P<ts>(?:\d{4}-\d{2}-\d{2}T\S+)|(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))"
    r"\s+(?P<host>\S+)"
    r"\s+(?P<tag>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:"
    r"\s?(?P<msg>.*)$"
)


def parse_syslog(text: str, *, now: datetime | None = None, default_unit: str = "syslog") -> Parsed | None:
    """RFC3164 / RFC5424 简化形态：``<ts> <host> <tag>[pid]: <msg>``。

    同时兼容 Ubuntu 24.04 的 ISO8601 高精度时间戳与 CentOS 7 的传统格式
    （见调研表 §6 与 `tests/fixtures/README.md`）。
    """
    match = _SYSLOG_RE.match(text)
    if not match:
        return None
    raw_ts = match.group("ts")
    ts = parse_iso8601(raw_ts) if raw_ts[:4].isdigit() else parse_rfc3164(raw_ts, now=now)
    unit = match.group("tag")
    message = (match.group("msg") or "").strip()
    kwargs = classify_message(message, unit=unit)
    kwargs.setdefault("unit", unit or default_unit)
    try:
        fields = build_fields(message=message, **kwargs)
    except FieldError:
        fields = build_fields(message=message, action="other", unit=unit)
    return Parsed(ts=ts, host=match.group("host"), fields=fields)


# ------------------------------------------------- 2) CLF / combined（Web 访问）


_CLF_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+(?P<proto>[^"]*))?"\s+'
    r'(?P<status>\d{3}|-)\s+(?P<size>\S+)'
    r'(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


def parse_clf(text: str, *, default_unit: str = "nginx", **_: Any) -> Parsed | None:
    """nginx combined / Apache CLF。路径保留原文（`%27` 不解码，注入特征要留着）。"""
    match = _CLF_RE.match(text)
    if not match:
        return None
    fields = build_fields(
        message=f"{match.group('method')} {match.group('path')}",
        action="http_request",
        user=match.group("user"),
        src_ip=match.group("ip"),
        method=match.group("method"),
        path=match.group("path"),
        status=match.group("status"),
        ua=match.group("ua"),
        unit=default_unit,
    )
    return Parsed(ts=parse_clf_timestamp(match.group("ts")), host=None, fields=fields)


# --------------------------------------------------- 3) key=value（auditd / sudo）


_AUDIT_RE = re.compile(
    r"^type=(?P<type>\w+)\s+msg=audit\((?P<sec>\d+)\.(?P<msec>\d+):(?P<seq>\d+)\):\s*(?P<rest>.*)$"
)
_KV_RE = re.compile(r"(?P<key>\w+)=(?P<value>\"[^\"]*\"|'[^']*'|[^\s]*)")

_AUDIT_ACTION = {
    "USER_AUTH": ("auth_failure", "auth_success"),
    "USER_LOGIN": ("auth_failure", "auth_success"),
    "USER_ACCT": ("auth_failure", "auth_success"),
    "USER_START": ("other", "other"),
    "USER_END": ("other", "other"),
}


def _parse_kv(text: str) -> dict[str, str]:
    """解析 ``k=v``，同名键**后者覆盖前者**（auditd 的外层 msg 与内层 msg 同名）。"""
    result: dict[str, str] = {}
    for match in _KV_RE.finditer(text):
        value = match.group("value").strip("\"'")
        result[match.group("key")] = value
    return result


def parse_auditd(text: str, *, default_unit: str = "audit", **_: Any) -> Parsed | None:
    """auditd：``type=… msg=audit(秒.毫秒:序列): k=v …``，时间是 epoch。"""
    match = _AUDIT_RE.match(text)
    if not match:
        return None
    record_type = match.group("type")
    ts = epoch_to_utc(int(match.group("sec")), int(match.group("msec")))

    outer = _parse_kv(match.group("rest"))
    inner = _parse_kv(outer.get("msg", ""))
    merged = {**outer, **inner}

    if record_type == "EXECVE":
        action = "exec"
    elif record_type == "AVC":
        action = "other"
    else:
        action = _AUDIT_ACTION.get(record_type, ("other", "other"))[1 if merged.get("res") == "success" else 0]

    user = merged.get("acct") or merged.get("auid") or merged.get("uid")
    kwargs: dict[str, Any] = {
        "action": action,
        "user": user,
        "src_ip": merged.get("addr") or merged.get("hostname"),
        "path": merged.get("name") or merged.get("exe"),
        "unit": default_unit,
    }
    message = outer.get("msg") or match.group("rest")
    fields = build_fields(message=message, **kwargs)
    return Parsed(ts=ts, host=None, fields=fields)


# --------------------------------------------------------------- 4) JSON 行


_JSON_TS_KEYS = ("time", "ts", "timestamp", "@timestamp", "datetime")
_JSON_MSG_KEYS = ("message", "msg", "log", "text", "event")
_JSON_USER_KEYS = ("user", "username", "acct", "account")
_JSON_IP_KEYS = ("src_ip", "client_ip", "remote_addr", "ip", "source_ip")


def parse_json_line(text: str, *, default_unit: str = "app", now: datetime | None = None, **_: Any) -> Parsed | None:
    """一行一个 JSON 对象。Docker 的 ``{"log","stream","time"}`` 也走这里。"""
    stripped = text.strip()
    if not stripped.startswith("{"):
        return None
    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    ts: datetime | None = None
    for key in _JSON_TS_KEYS:
        if isinstance(obj.get(key), str):
            ts = parse_timestamp(obj[key], now=now)
            if ts:
                break

    message = ""
    for key in _JSON_MSG_KEYS:
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            message = value.strip()
            break

    user = next((obj[k] for k in _JSON_USER_KEYS if isinstance(obj.get(k), str)), None)
    src_ip = next((obj[k] for k in _JSON_IP_KEYS if isinstance(obj.get(k), str)), None)

    declared = obj.get("action")
    if isinstance(declared, str) and declared:
        kwargs: dict[str, Any] = {"action": declared}
        kwargs.setdefault("user", user)
        kwargs.setdefault("src_ip", src_ip)
    else:
        kwargs = classify_message(message)
        if user and not kwargs.get("user"):
            kwargs["user"] = user
        if src_ip and not kwargs.get("src_ip"):
            kwargs["src_ip"] = src_ip
    kwargs.setdefault("unit", obj.get("unit") if isinstance(obj.get("unit"), str) else default_unit)
    if "status" in obj and isinstance(obj["status"], (int, str)):
        kwargs.setdefault("status", obj["status"])
    if "port" in obj and isinstance(obj["port"], (int, str)):
        kwargs.setdefault("port", obj["port"])

    try:
        fields = build_fields(message=message or stripped, **kwargs)
    except FieldError:
        fields = build_fields(message=message or stripped, action="other", unit=default_unit)
    return Parsed(ts=ts, host=obj.get("host") if isinstance(obj.get("host"), str) else None, fields=fields)


# -------------------------------------------------------- 5) 数据库文本日志


_MYSQL_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+)\s+(?P<tid>\d+)\s+\[(?P<level>\w+)\]\s*(?P<msg>.*)$"
)
_PG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+"
    r"(?P<tz>[A-Z]{2,5})\s+\[(?P<pid>\d+)\]\s+(?P<level>\w+):\s*(?P<msg>.*)$"
)


def parse_dbtext(text: str, *, default_unit: str = "db", now: datetime | None = None, **_: Any) -> Parsed | None:
    """MySQL error log 与 PostgreSQL 文本日志。

    局限：PostgreSQL 的时间戳带的是时区**缩写**（`CST`/`UTC`），缩写在不同地区含义不同，
    这里只认 ``UTC``/``GMT``，其余按 UTC 处理 —— 宁可偏，也不猜错。
    """
    match = _MYSQL_RE.match(text)
    if match:
        action = "auth_failure" if "access denied" in match.group("msg").lower() else "other"
        fields = build_fields(
            message=match.group("msg"),
            action=action,
            unit=f"{default_unit}:mysql",
        )
        return Parsed(ts=parse_iso8601(match.group("ts")), host=None, fields=fields)

    match = _PG_RE.match(text)
    if match:
        fields = build_fields(
            message=match.group("msg"),
            action="other",
            unit=f"{default_unit}:postgres",
        )
        return Parsed(ts=parse_iso8601(match.group("ts")), host=None, fields=fields)
    return None


# ------------------------------------------------ 6) 应用文本日志（Java/Python）


_APP_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\S+)\s+"
    r"(?P<level>ERROR|WARN|WARNING|INFO|DEBUG|TRACE|FATAL)\s+"
    r"(?:\[(?P<thread>[^\]]+)\]\s+)?"
    r"(?P<logger>[\w.$]+)\s+[-:]\s+"
    r"(?P<msg>.*)$"
)


def parse_apptext(text: str, *, default_unit: str = "app", now: datetime | None = None, **_: Any) -> Parsed | None:
    """应用文本日志：``<ts> LEVEL [thread] logger - message``。

    log4j / logback / loguru 的默认布局都长这样；堆栈续行由 ``multiline`` 处理，
    这里只管每个事件的**起始行**。
    """
    match = _APP_RE.match(text)
    if not match:
        return None
    message = match.group("msg").strip()
    kwargs = classify_message(message)
    kwargs.setdefault("unit", match.group("logger") or default_unit)
    try:
        fields = build_fields(message=message, **kwargs)
    except FieldError:
        fields = build_fields(message=message, action="other", unit=match.group("logger"))
    return Parsed(ts=parse_iso8601(match.group("ts")), host=None, fields=fields)


# ------------------------------------------------- 7) W3C 扩展（IIS 访问日志）


class W3CParser:
    """IIS W3C 日志：先读 ``#Fields:`` 头确定列顺序，再按列解析。

    有状态是没办法的事 —— W3C 的列顺序由服务端配置决定，不复用头发就等于瞎猜。
    """

    def __init__(self, default_unit: str = "iis") -> None:
        self.default_unit = default_unit
        self.columns: list[str] = []

    def feed(self, text: str, *, now: datetime | None = None) -> Parsed | None:
        if text.startswith("#"):
            if text.lower().startswith("#fields:"):
                self.columns = text.split(":", 1)[1].split()
            return None
        if not self.columns:
            return None
        values = text.split()
        if len(values) < len(self.columns):
            return None
        row = dict(zip(self.columns, values))

        ts = None
        if row.get("date") and row.get("time"):
            ts = parse_w3c_timestamp(f"{row['date']} {row['time']}")

        message = f"{row.get('cs-method', '')} {row.get('cs-uri-stem', '')}".strip() or text
        fields = build_fields(
            message=message,
            action="http_request",
            user=row.get("cs-username"),
            src_ip=row.get("c-ip"),
            method=row.get("cs-method"),
            path=row.get("cs-uri-stem"),
            status=row.get("sc-status"),
            ua=row.get("cs(User-Agent)"),
            unit=self.default_unit,
        )
        return Parsed(ts=ts, host=row.get("s-computername"), fields=fields)


# ------------------------------------------------------------------- 注册表


PARSERS: dict[str, Callable[..., Parsed | None]] = {
    "syslog": parse_syslog,
    "auth": parse_syslog,
    "secure": parse_syslog,
    "clf": parse_clf,
    "combined": parse_clf,
    "nginx": parse_clf,
    "apache": parse_clf,
    "auditd": parse_auditd,
    "keyvalue": parse_auditd,
    "json": parse_json_line,
    "jsonl": parse_json_line,
    "dbtext": parse_dbtext,
    "mysql": parse_dbtext,
    "postgres": parse_dbtext,
    "pgsql": parse_dbtext,
    "app": parse_apptext,
    "text": parse_apptext,
    "java": parse_apptext,
    "python": parse_apptext,
    "log": parse_apptext,
}

#: 行首带时间戳、需要做多行合并的格式。Web 访问日志一行一请求，**不能**合并，
#: 否则整个文件会被并成一条事件（IP 开头不是时间戳，会被误判成续行）。
MULTILINE_FORMATS: frozenset[str] = frozenset({"syslog", "auth", "secure", "app", "text", "java", "python", "log"})


def wants_multiline(fmt: str) -> bool:
    return (fmt or "").strip().lower() in MULTILINE_FORMATS


def get_parser(fmt: str) -> Callable[..., Parsed | None]:
    """按配置里的 ``format`` 取解析器。未知格式抛可读错误，不要静默降级成 syslog。"""
    key = (fmt or "syslog").strip().lower()
    try:
        return PARSERS[key]
    except KeyError as exc:
        raise KeyError(
            f"未知日志格式：{fmt!r}；已支持 {sorted(PARSERS)}（新增格式需同时补 docs/event-fields.md 的映射）"
        ) from exc


def is_w3c(fmt: str) -> bool:
    return (fmt or "").strip().lower() in {"w3c", "iis"}
