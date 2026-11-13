"""config_audit：sshd 危险配置。

这组用例的核心是 **first obtained value wins**：sshd_config 里同名指令
第一次取到的值生效，后面的被忽略。按"后者覆盖前者"的直觉写会出方向性错误 ——
发行版默认配置 + 运维追加行恰好就是这种形态。
"""

from __future__ import annotations

from intranet_inspection.context import Context
from intranet_inspection.checks.config_audit import (
    ConfigAudit,
    ConfigAuditParams,
    effective_values,
    parse_sshd_config,
)


def _run(make_reader, text, **kwargs):
    reader = make_reader({"/etc/ssh/sshd_config": text})
    checker = ConfigAudit(ConfigAuditParams(**kwargs))
    return checker, checker.run(Context(reader=reader, dry_run=True))


# ------------------------------------------------------------------ 解析语义


def test_first_value_wins():
    """第一次出现的生效 —— 后面那行 yes 是被忽略的。"""
    text = "PermitRootLogin no\nPermitRootLogin yes\n"
    effective = effective_values(parse_sshd_config(text))
    assert effective["permitrootlogin"].value == "no"
    assert effective["permitrootlogin"].lineno == 1


def test_match_block_lines_are_marked():
    text = "PermitRootLogin no\nMatch User backup\n    PermitRootLogin yes\n"
    directives = parse_sshd_config(text)
    assert [d.in_match for d in directives] == [False, True, True]


def test_comments_and_blank_lines_ignored():
    text = "# PermitRootLogin yes\n\n   \nPermitRootLogin no\n"
    directives = parse_sshd_config(text)
    assert len(directives) == 1


def test_equals_form_is_parsed():
    text = "PermitRootLogin=yes\n"
    assert parse_sshd_config(text)[0].value == "yes"


def test_inline_comment_stripped():
    text = "PermitRootLogin yes  # 不该这么配\n"
    assert parse_sshd_config(text)[0].value == "yes"


# ------------------------------------------------------------------ 判定


def _by_subject(findings, subject):
    return [f for f in findings if f.subject == subject]


def test_permit_root_login_yes_is_high(make_reader):
    # 配置里显式写了 PasswordAuthentication no，避免"未显式配置"那条干扰断言
    checker, findings = _run(make_reader, "PermitRootLogin yes\nPasswordAuthentication no\n")
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "sshd_weak_config"
    assert f.level.value == "high"
    assert f.subject == "PermitRootLogin"
    assert f.evidence.is_complete()
    assert f.evidence.locations == ["/etc/ssh/sshd_config:1"]


def test_permit_root_login_no_passes(make_reader):
    _, findings = _run(make_reader, "PermitRootLogin no\nPasswordAuthentication no\n")
    assert findings == []


def test_first_wins_suppresses_later_yes(make_reader):
    """先写 no、后面跟一行 yes：实际生效的是 no，不能报。"""
    _, findings = _run(
        make_reader, "PermitRootLogin no\nPermitRootLogin yes\nPasswordAuthentication no\n"
    )
    assert findings == []


def test_password_authentication_yes_is_medium(make_reader):
    _, findings = _run(make_reader, "PasswordAuthentication yes\n")
    assert [f.level.value for f in findings] == ["medium"]
    assert "不够严格" in findings[0].title


def test_password_authentication_no_passes(make_reader):
    _, findings = _run(make_reader, "PasswordAuthentication no\n")
    assert findings == []


def test_password_authentication_missing_is_reported(make_reader):
    """``deny: []`` 的语义是"必须显式写 no"；不写等于交给发行版默认值。"""
    _, findings = _run(make_reader, "Port 22\n")
    missing = _by_subject(findings, "PasswordAuthentication")
    assert len(missing) == 1
    assert "未显式配置" in missing[0].title
    assert missing[0].level.value == "medium"


def test_permit_empty_passwords_absent_is_not_reported(make_reader):
    """``deny: ["yes"]`` 的语义是"命中值才报"，缺省不报 —— 与空列表不同。"""
    _, findings = _run(make_reader, "Port 22\n")
    assert _by_subject(findings, "PermitEmptyPasswords") == []


def test_permit_empty_passwords_yes_is_high(make_reader):
    _, findings = _run(make_reader, "PermitEmptyPasswords yes\nPasswordAuthentication no\n")
    assert [f.level.value for f in findings] == ["high"]
    assert findings[0].subject == "PermitEmptyPasswords"


# ------------------------------------------------------------------ Match / Include


def test_match_block_does_not_trigger(make_reader):
    text = (
        "PermitRootLogin no\nPasswordAuthentication no\n"
        "Match User backup\n    PermitRootLogin yes\n"
    )
    checker, findings = _run(make_reader, text)
    assert findings == []
    assert checker.match_blocks_skipped == 1


def test_match_scope_is_noted_in_detail(make_reader):
    text = "PasswordAuthentication yes\nMatch Address 10.0.0.0/8\n    PasswordAuthentication no\n"
    _, findings = _run(make_reader, text)
    assert findings  # 全局那条 yes 要报
    assert "Match 块内" in findings[0].detail


def test_include_is_counted(make_reader):
    checker, _ = _run(make_reader, "Include /etc/ssh/sshd_config.d/*.conf\n")
    assert checker.include_directives == 1


def test_include_is_mentioned_in_detail(make_reader):
    text = "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
    _, findings = _run(make_reader, text)
    assert "Include" in findings[0].detail


# ------------------------------------------------------------------ 边界


def test_missing_config_file_yields_info(make_reader):
    checker = ConfigAudit()
    findings = checker.run(Context(reader=make_reader({}), dry_run=True))
    assert [f.level.value for f in findings] == ["info"]
    assert "未执行" in findings[0].title


def test_empty_config_reports_missing_password_authentication(make_reader):
    """空文件 = 全部按键缺省处理；只报"必须显式 no"的那一项。"""
    _, findings = _run(make_reader, "\n")
    assert [f.subject for f in findings] == ["PasswordAuthentication"]


def test_custom_deny_policy(make_reader):
    text = "MaxAuthTries 10\n"
    _, findings = _run(make_reader, text, deny={"MaxAuthTries": ["10"]})
    assert [f.subject for f in findings] == ["MaxAuthTries"]
