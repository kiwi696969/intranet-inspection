"""Web 类检查项测试（扫描 / 注入 / 登录爆破）。

样本答案在 `tests/fixtures/README.md`：
- `192.168.96.129` 5 条 Nikto 请求（`/admin.php`、`/.git/config`、`/backup.zip`、`/shell.php`）→ 扫描
- 2 条 sqlmap + `%27%20OR%20%271%27%3D%271` 与 `SLEEP(5)` → 注入
- `192.168.96.1` 对 `/login` 3×401 后 1×200 → 登录爆破
"""

from __future__ import annotations

from pathlib import Path

import pytest

from intranet_inspection.checks.web_rules import (
    WebInjection,
    WebInjectionParams,
    WebLoginBruteforce,
    WebLoginBruteforceParams,
    WebScanDetect,
    WebScanParams,
)
from intranet_inspection.context import Context
from intranet_inspection.preprocess import Preprocessor
from intranet_inspection.reader import FileReader, LogSource

FIXTURES = Path(__file__).parent / "fixtures" / "logs"


@pytest.fixture(scope="module")
def web_ctx():
    source = LogSource(name="nginx_access", candidates=(str(FIXTURES / "nginx_access.log"),), fmt="nginx")
    events = list(Preprocessor().iter_events(FileReader(), source))
    return Context(reader=FileReader(), extras={"events": events})


def test_scan_detect_hits_nikto_source(web_ctx):
    findings = WebScanDetect(WebScanParams()).run(web_ctx)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.subject == "192.168.96.129"
    assert "Nikto" in finding.detail
    assert "/.git/config" in finding.detail


def test_scan_detect_ignores_plain_browsing(web_ctx):
    """普通浏览（首页、favicon、登录）不能被当成扫描 —— 误报是这类规则的头号死因。"""
    findings = WebScanDetect(WebScanParams()).run(web_ctx)
    assert all(f.subject != "192.168.96.1" for f in findings)


def test_scan_detect_threshold(web_ctx):
    """`min_hits` 调高到 99 → 不触发（阈值可配，不是写死）。"""
    assert WebScanDetect(WebScanParams(min_hits=99)).run(web_ctx) == []


def test_injection_detect_sqlmap(web_ctx):
    findings = WebInjection(WebInjectionParams()).run(web_ctx)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.subject == "192.168.96.129"
    assert "注入特征" in finding.title
    joined = " ".join(str(e) for e in finding.evidence.raw_lines)
    assert "SLEEP(5)" in joined or "%27" in joined


def test_injection_not_triggered_by_normal_path(web_ctx):
    findings = WebInjection().run(web_ctx)
    assert all(f.subject != "192.168.96.1" for f in findings)


def test_login_bruteforce_hits(web_ctx):
    findings = WebLoginBruteforce(WebLoginBruteforceParams()).run(web_ctx)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.subject == "192.168.96.1"
    assert "3" in finding.title
    assert "登录成功" in finding.title  # 3×401 后又出现 200


def test_login_bruteforce_threshold_high(web_ctx):
    assert WebLoginBruteforce(WebLoginBruteforceParams(failed_threshold=10)).run(web_ctx) == []


@pytest.mark.parametrize("checker", [WebScanDetect(), WebInjection(), WebLoginBruteforce()])
def test_web_findings_have_evidence(checker, web_ctx):
    """铁律 2：证据必须可复现（原始行 + locator + grep 命令）。"""
    findings = checker.run(web_ctx)
    assert findings
    for finding in findings:
        assert finding.evidence.raw_lines and finding.evidence.locations
        assert finding.evidence.reproduce.startswith("grep")
        assert finding.evidence.is_complete()


def test_no_events_yields_no_findings():
    empty = Context(reader=FileReader(), extras={"events": []})
    assert WebScanDetect().run(empty) == []
    assert WebInjection().run(empty) == []
    assert WebLoginBruteforce().run(empty) == []


def test_rule_id_comes_from_params():
    """一个 checker 可被多条规则复用，`rule_id` 由配置注入。"""
    source = LogSource(name="nginx_access", candidates=(str(FIXTURES / "nginx_access.log"),), fmt="nginx")
    events = list(Preprocessor().iter_events(FileReader(), source))
    ctx = Context(reader=FileReader(), extras={"events": events})
    findings = WebScanDetect(WebScanParams(rule_id="web_scan_custom")).run(ctx)
    assert findings[0].rule_id == "web_scan_custom"


def test_registry_contains_new_checkers():
    from intranet_inspection import registry

    ids = set(registry.ids())
    assert {"ssh_brute_force", "log_pattern", "web_scan_detect", "web_injection", "web_login_bruteforce"} <= ids
