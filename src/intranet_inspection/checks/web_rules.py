"""Web 类检查项：扫描器识别、注入特征、登录爆破（FR-2.5 的下游消费者）。

这三条规则是 A 在 `测试样本说明` 里点明"归 B"的，样本也已就位：

| 规则 | 判据 | 样本表现 |
|---|---|---|
| `web_scan_detect` | 扫描器 UA（Nikto/sqlmap/nmap…）或探测敏感路径 | `192.168.96.129` 5 条 Nikto 请求 |
| `web_injection` | 路径里出现 SQL 注入特征或注入工具 UA | 2 条 sqlmap + `%27 OR %271%27=%271` + `SLEEP(5)` |
| `web_login_bruteforce` | 同一 IP 对登录路径连续 401，随后 200 | `192.168.96.1` 3×401 → 200 |

这三条都只看 `http_request` 事件的字段（`src_ip` / `path` / `status` / `ua`），
**不再回头读原始行** —— 字段抽取的正确性在 M3 已经被逐条验证过。
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Sequence

from ..models import Event, Finding, Severity
from ..registry import register
from ._common import evidence_from_events, load_events

#: 常见扫描器 / 注入工具的 UA 特征（不区分大小写）
SCANNER_UA_RE = re.compile(
    r"(nikto|sqlmap|nmap|masscan|dirbuster|gobuster|wpscan|acunetix|nessus|openvas|zap|burp)",
    re.IGNORECASE,
)

#: 目录/文件探测的典型目标
SENSITIVE_PATH_RE = re.compile(
    r"(\.git/|\.svn/|\.env|/backup\.(zip|tar\.gz|sql)|/phpmyadmin|/admin\.php|/shell\.php"
    r"|/wp-admin|/wp-login\.php|/config\.php|/server-status|/actuator)",
    re.IGNORECASE,
)

#: SQL 注入特征（注意 URL 编码后的形式）
INJECTION_RE = re.compile(
    r"(%27|'|\"|--\s|/\*|union\s+select|select\s+.*\s+from|sleep\s*\(|benchmark\s*\("
    r"|information_schema|or\s+1\s*=\s*1|and\s+1\s*=\s*1|%20or%20|%20and%20)",
    re.IGNORECASE,
)

#: 登录接口路径特征
LOGIN_PATH_RE = re.compile(r"(login|signin|auth|session|logon)", re.IGNORECASE)


def _severity(name: str) -> Severity:
    try:
        return Severity(name)
    except ValueError:
        return Severity.MEDIUM


def _http_events(ctx, source: str) -> list[Event]:
    return [
        e for e in load_events(ctx, source)
        if e.fields.get("action") == "http_request" and e.fields.get("path")
    ]


@dataclass
class WebScanParams:
    rule_id: str = ""
    source: str = "nginx_access"
    level: str = "high"
    min_hits: int = 3
    ua_patterns: Sequence[str] = field(default_factory=list)
    path_patterns: Sequence[str] = field(default_factory=list)


@register
class WebScanDetect:
    """Web 目录扫描 / 漏洞探测：扫描器 UA 或敏感路径命中，按来源 IP 聚合。"""

    id = "web_scan_detect"
    requires = ["log:web"]

    def __init__(self, params: WebScanParams | None = None) -> None:
        self.params = params or WebScanParams()

    def run(self, ctx) -> list[Finding]:
        p = self.params
        ua_re = (
            re.compile("|".join(p.ua_patterns), re.IGNORECASE) if p.ua_patterns else SCANNER_UA_RE
        )
        path_re = (
            re.compile("|".join(p.path_patterns), re.IGNORECASE) if p.path_patterns else SENSITIVE_PATH_RE
        )

        hits: dict[str, list[Event]] = defaultdict(list)
        for event in _http_events(ctx, p.source):
            ua = str(event.fields.get("ua") or "")
            path = str(event.fields.get("path") or "")
            if ua_re.search(ua) or path_re.search(path):
                hits[str(event.fields.get("src_ip") or "unknown")].append(event)

        findings: list[Finding] = []
        for ip, group in sorted(hits.items()):
            if len(group) < max(1, p.min_hits):
                continue
            tools = sorted({str(e.fields.get("ua")) for e in group if e.fields.get("ua")})
            paths = sorted({str(e.fields.get("path")) for e in group})
            findings.append(
                Finding(
                    rule_id=p.rule_id or self.id,
                    level=_severity(p.level),
                    title=f"Web 扫描探测：{ip} 命中 {len(group)} 个可疑请求",
                    subject=ip,
                    evidence=evidence_from_events(
                        group,
                        reproduce=f"grep -nE '({ '|'.join(tools) or 'Nikto' })' "
                        f"{group[0].locator.rsplit(':', 1)[0]}",
                    ),
                    detail=(
                        f"工具特征：{', '.join(tools) or '无'}；"
                        f"探测路径：{', '.join(paths[:8])}"
                    ),
                )
            )
        return findings


@dataclass
class WebInjectionParams:
    rule_id: str = ""
    source: str = "nginx_access"
    level: str = "high"
    min_hits: int = 1


@register
class WebInjection:
    """SQL 注入痕迹：路径含注入特征，或请求来自注入工具。"""

    id = "web_injection"
    requires = ["log:web"]

    def __init__(self, params: WebInjectionParams | None = None) -> None:
        self.params = params or WebInjectionParams()

    def run(self, ctx) -> list[Finding]:
        p = self.params
        hits: dict[str, list[Event]] = defaultdict(list)
        for event in _http_events(ctx, p.source):
            path = str(event.fields.get("path") or "")
            ua = str(event.fields.get("ua") or "")
            if INJECTION_RE.search(path) or re.search(r"sqlmap", ua, re.IGNORECASE):
                hits[str(event.fields.get("src_ip") or "unknown")].append(event)

        findings: list[Finding] = []
        for ip, group in sorted(hits.items()):
            if len(group) < max(1, p.min_hits):
                continue
            findings.append(
                Finding(
                    rule_id=p.rule_id or self.id,
                    level=_severity(p.level),
                    title=f"SQL 注入痕迹：{ip} 发起 {len(group)} 个含注入特征的请求",
                    subject=ip,
                    evidence=evidence_from_events(
                        group,
                        reproduce=f"grep -nE '(union|sleep\\(|%27|OR)' "
                        f"{group[0].locator.rsplit(':', 1)[0]}",
                    ),
                    detail=f"命中路径：{', '.join(str(e.fields.get('path')) for e in group[:5])}",
                )
            )
        return findings


@dataclass
class WebLoginBruteforceParams:
    rule_id: str = ""
    source: str = "nginx_access"
    level: str = "high"
    failed_threshold: int = 3
    window_minutes: int = 10
    success_statuses: Sequence[int] = field(default_factory=lambda: (200, 302))


@register
class WebLoginBruteforce:
    """登录爆破：同一 IP 对登录路径连续失败（401/403），随后出现成功。

    只报"失败后又成功"的组合，是因为纯失败很可能是用户输错密码；
    失败多次后突然成功，才是爆破成功的信号。
    """

    id = "web_login_bruteforce"
    requires = ["log:web"]

    def __init__(self, params: WebLoginBruteforceParams | None = None) -> None:
        self.params = params or WebLoginBruteforceParams()

    def run(self, ctx) -> list[Finding]:
        p = self.params
        success_statuses = {int(s) for s in p.success_statuses}
        failures: dict[str, list[Event]] = defaultdict(list)
        successes: dict[str, list[Event]] = defaultdict(list)

        for event in _http_events(ctx, p.source):
            path = str(event.fields.get("path") or "")
            if not LOGIN_PATH_RE.search(path):
                continue
            status = event.fields.get("status")
            ip = str(event.fields.get("src_ip") or "unknown")
            if status in (401, 403):
                failures[ip].append(event)
            elif status in success_statuses:
                successes[ip].append(event)

        findings: list[Finding] = []
        for ip, fails in sorted(failures.items()):
            latest = max(e.ts for e in fails)
            windowed = [
                e for e in fails
                if latest - timedelta(minutes=p.window_minutes) <= e.ts <= latest
            ]
            if len(windowed) < p.failed_threshold:
                continue

            # 失败之后（按时间）出现的成功登录才算爆破成功
            first_fail = min(e.ts for e in windowed)
            later_success = [e for e in successes.get(ip, []) if e.ts >= first_fail]
            evidence = list(windowed) + later_success[:1]
            findings.append(
                Finding(
                    rule_id=p.rule_id or self.id,
                    level=_severity(p.level),
                    title=(
                        f"登录爆破：{ip} 在 {p.window_minutes} 分钟内失败 {len(windowed)} 次"
                        + ("，随后登录成功" if later_success else "")
                    ),
                    subject=ip,
                    evidence=evidence_from_events(
                        evidence,
                        reproduce=f"grep -nE 'POST /login.*(401|200)' "
                        f"{windowed[0].locator.rsplit(':', 1)[0]}",
                    ),
                    detail=(
                        f"阈值 {p.failed_threshold} 次；"
                        f"失败后成功登录 {len(later_success)} 次"
                        if later_success else f"阈值 {p.failed_threshold} 次；暂无成功登录"
                    ),
                )
            )
        return findings
