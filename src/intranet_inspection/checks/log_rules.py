"""日志类检查项：通用正则规则 + SSH 暴力破解（对齐 `rules/builtin.yaml`）。

两个 checker，覆盖 `builtin.yaml` 里的三条日志规则：

| 规则 id | checker | 说明 |
|---|---|---|
| `ssh_brute_force` | `SshBruteForce` | 按来源 IP 聚合失败次数，支持"失败后成功"升级 |
| `ssh_root_login` | `LogPattern` | 正则命中 + `group_by: ip` |
| `sudo_failure` | `LogPattern` | 正则命中 + 阈值 + 窗口 |

**`rule_id` 来自配置，不来自 checker**：契约要求 `Finding.rule_id` 与 `rules[].id` 对应，
而一个 checker 可以被多条规则复用（三条 `log_pattern` 规则共用一个类）。
所以 params 里带 `rule_id`，没带才回落到 checker 自己的 id。
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Sequence

from ..models import Event, Finding, Severity
from ..registry import register
from ._common import evidence_from_events, load_events


@dataclass
class LogPatternParams:
    """对应 `rules[].params`（字段名与 builtin.yaml 一致，便于引擎直接注入）。"""

    rule_id: str = ""
    source: str = "auth"
    pattern: str = ""
    group_by: str = ""
    threshold: int = 1
    window_minutes: int = 0
    level: str = "medium"


@dataclass
class SshBruteForceParams:
    rule_id: str = ""
    source: str = "auth"
    failed_attempts: int = 10
    window_minutes: int = 5
    success_after_fail: bool = True
    ignore_users: Sequence[str] = field(default_factory=list)
    level: str = "high"


def _severity(name: str) -> Severity:
    try:
        return Severity(name)
    except ValueError:
        return Severity.MEDIUM


#: ``rules[].params.group_by`` 里可能写的键 → ``Event.fields`` 里的真实键。
#:
#: 必须做这层映射：``builtin.yaml`` 的 ``ssh_root_login`` 写的是 ``group_by: ip``，
#: 而字段字典（`docs/event-fields.md`）定的键是 ``src_ip`` —— 直接 ``fields["ip"]``
#: 取不到值，subject 会静默回落到主机名。后果很严重：**同一台机器上来自不同 IP 的
#: 两次 root 登录会合成一条 Finding**，第二次直接被去重吞掉（漏报），而且报告里
#: 的"对象"是不可行动的机器名而不是来源 IP。
_GROUP_ALIASES: dict[str, str] = {
    "ip": "src_ip",
    "src": "src_ip",
    "source_ip": "src_ip",
    "dst": "dst_ip",
    "dest_ip": "dst_ip",
    "account": "user",
    "username": "user",
    "uri": "path",
    "url": "path",
    "code": "status",
}


def _field_of(event: Event, name: str) -> str:
    """按名字取字段值，兼容 ``group_by`` 的别名写法。取不到返回空串。"""
    if not name:
        return ""
    value = event.fields.get(name)
    if value in (None, ""):
        value = event.fields.get(_GROUP_ALIASES.get(name, ""))
    return "" if value in (None, "") else str(value)


def _group_events(events: Sequence[Event], group_by: str) -> dict[str, list[Event]]:
    """分组。``group_by`` 为空时归成一个桶（"只按阈值统计、不区分维度"是合法配置）。"""
    if not group_by:
        return {ALL_GROUPS: list(events)}

    grouped: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        key = _field_of(event, group_by) or event.fields.get("src_ip") or event.host
        grouped[str(key)].append(event)
    return grouped


#: ``group_by`` 为空时的分组标签
ALL_GROUPS = "（全部）"


def _within_window(events: Sequence[Event], window_minutes: int) -> list[Event]:
    """窗口过滤：按最近一条事件回看 N 分钟，避免把一整天的失败都算成一次爆发。"""
    if window_minutes <= 0 or not events:
        return list(events)
    ordered = sorted(events, key=lambda e: e.ts)
    latest = ordered[-1].ts
    cutoff = latest - timedelta(minutes=window_minutes)
    return [e for e in ordered if e.ts >= cutoff]


def _grep_reproduce(pattern: str, events: Sequence[Event]) -> str:
    path = events[0].locator.rsplit(":", 1)[0] if events else "<日志路径>"
    escaped = pattern.replace("'", "'\"'\"'")
    return f"grep -nE '{escaped}' {path}"


@register
class LogPattern:
    """通用日志正则规则：命中即报，或按阈值 + 窗口聚合。"""

    id = "log_pattern"
    requires = ["log:auth"]

    def __init__(self, params: LogPatternParams | None = None) -> None:
        self.params = params or LogPatternParams()

    def run(self, ctx) -> list[Finding]:
        p = self.params
        if not p.pattern:
            return []
        try:
            regex = re.compile(p.pattern)
        except re.error:
            return []  # 配置写错不该让整轮巡检崩；配置校验会在 A 的 schema 层拦住

        events = load_events(ctx, p.source)
        hits = [e for e in events if regex.search(e.fields.get("message") or e.raw)]
        if not hits:
            return []

        rule_id = p.rule_id or self.id
        level = _severity(p.level)
        reproduce = _grep_reproduce(p.pattern, hits)

        # 聚合条件：**配了 group_by 或配了阈值，任一成立就不是"命中即报"**。
        #
        # 早期实现写的是 `if not group_by or threshold <= 1: 命中即报`，于是
        # `sudo_failure`（只有 threshold: 5、没有 group_by）永远走不到阈值判断 ——
        # 3 次失败照样报，阈值形同虚设。C 的样例报告里就是这么暴露出来的。
        aggregate = bool(p.group_by) or p.threshold > 1
        if not aggregate:
            hit = hits[0]
            subject = _field_of(hit, p.group_by) or hit.fields.get("src_ip") or hit.host
            return [
                Finding(
                    rule_id=rule_id,
                    level=level,
                    title=f"命中规则 {rule_id}（{len(hits)} 条）",
                    subject=subject,
                    evidence=evidence_from_events(hits, reproduce=reproduce),
                    detail=f"共 {len(hits)} 条命中",
                )
            ]

        min_count = max(p.threshold, 1)
        findings: list[Finding] = []
        for key, group in _group_events(hits, p.group_by).items():
            windowed = _within_window(group, p.window_minutes)
            if len(windowed) < min_count:
                continue

            if p.group_by:
                subject = key
                scope = f"在 {p.window_minutes} 分钟内" if p.window_minutes > 0 else ""
                title = f"{rule_id}：{key} {scope}命中 {len(windowed)} 次".replace("  ", " ")
            else:
                # 不分组 = 只看"窗口内总共发生多少次"，对象就是这台机器
                subject = windowed[0].host
                scope = f"在 {p.window_minutes} 分钟内" if p.window_minutes > 0 else ""
                title = f"{rule_id}：{scope}命中 {len(windowed)} 次".replace("  ", " ")

            findings.append(
                Finding(
                    rule_id=rule_id,
                    level=level,
                    title=title.strip(),
                    subject=subject,
                    evidence=evidence_from_events(windowed, reproduce=reproduce),
                    detail=(
                        f"阈值 {min_count} 次"
                        + (f" / 窗口 {p.window_minutes} 分钟" if p.window_minutes > 0 else "")
                        + f"；分组维度 {p.group_by or '不分组'}；实际命中 {len(windowed)} 条"
                    ),
                )
            )
        return findings


@register
class SshBruteForce:
    """SSH 暴力破解：按来源 IP 聚合 `auth_failure`，失败后出现成功则升级提示。

    为什么按 IP 聚合而不是逐条报：13 次失败是**一次攻击**，不是 13 个问题。
    逐条报会让报告被同一件事刷屏，运维第二天就把规则关了。
    """

    id = "ssh_brute_force"
    requires = ["log:auth"]

    def __init__(self, params: SshBruteForceParams | None = None) -> None:
        self.params = params or SshBruteForceParams()

    def run(self, ctx) -> list[Finding]:
        p = self.params
        events = load_events(ctx, p.source)
        if not events:
            return []

        ignore = {u for u in p.ignore_users if u}
        failures: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if event.fields.get("action") != "auth_failure":
                continue
            user = event.fields.get("user")
            if user and user in ignore:
                continue
            ip = event.fields.get("src_ip")
            if ip:
                failures[str(ip)].append(event)

        if not failures:
            return []

        # 成功登录按 IP 归档，用于"失败后成功"升级
        successes: dict[str, list[Event]] = defaultdict(list)
        for event in events:
            if event.fields.get("action") == "auth_success" and event.fields.get("src_ip"):
                successes[str(event.fields["src_ip"])].append(event)

        rule_id = p.rule_id or self.id
        findings: list[Finding] = []
        for ip, group in sorted(failures.items()):
            windowed = _within_window(group, p.window_minutes)
            if len(windowed) < p.failed_attempts:
                continue

            users = sorted({str(e.fields.get("user")) for e in windowed if e.fields.get("user")})
            # 只有"失败之后"出现的成功才算升级：先成功再失败的顺序说明是正常登录后
            # 被人拿错误密码试探，性质不同，不该升级
            first_fail = min(e.ts for e in windowed)
            later_success = [e for e in successes.get(ip, []) if e.ts >= first_fail]
            upgraded = bool(later_success) and p.success_after_fail
            success_note = ""
            evidence_events = list(windowed)
            if upgraded:
                success_note = "；**且随后出现成功登录**，疑似已爆破成功"
                evidence_events.extend(later_success[:1])

            findings.append(
                Finding(
                    rule_id=rule_id,
                    level=_severity(p.level),
                    title=(
                        f"SSH 暴力破解：{ip} 在 {p.window_minutes} 分钟内失败 {len(windowed)} 次"
                        + ("（失败后成功登录）" if upgraded else "")
                    ),
                    subject=ip,
                    evidence=evidence_from_events(
                        evidence_events,
                        reproduce=f"grep -nE 'Failed password.*from {ip}' "
                        f"{windowed[0].locator.rsplit(':', 1)[0]}",
                    ),
                    detail=(
                        f"阈值 {p.failed_attempts} 次／{p.window_minutes} 分钟；"
                        f"涉及账号 {', '.join(users) or '（未解析出）'}{success_note}"
                    ),
                )
            )
        return findings
