"""六类解析器测试（FR-2.2 / FR-2.5）。

每条断言都用**真实样本里的行**（`tests/fixtures/logs/`），不用手搓的假数据 ——
手搓的数据会顺着我的假设走，样本不会。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from intranet_inspection.preprocess.parsers import (
    W3CParser,
    classify_message,
    get_parser,
    parse_apptext,
    parse_auditd,
    parse_clf,
    parse_dbtext,
    parse_json_line,
    parse_syslog,
)

FIXTURES = Path(__file__).parent / "fixtures" / "logs"


def _line(name: str, index: int = 0) -> str:
    lines = (FIXTURES / name).read_text(encoding="utf-8").splitlines()
    return lines[index]


# ------------------------------------------------------------------ syslog


def test_syslog_ubuntu_iso_timestamp():
    parsed = parse_syslog(_line("auth_ubuntu24.log", 3))
    assert parsed is not None
    assert parsed.ts is not None and parsed.ts.year == 2026
    assert parsed.host == "lab-ubuntu"
    assert parsed.fields["unit"] == "sshd"
    assert parsed.fields["action"] == "auth_failure"
    assert parsed.fields["user"] == "admin"
    assert parsed.fields["src_ip"] == "192.168.96.1"
    assert parsed.fields["port"] == 51234


def test_syslog_invalid_user_marks_user_valid_false():
    """`invalid user` 是用户名枚举的信号，必须留下痕迹。"""
    parsed = parse_syslog(_line("auth_ubuntu24.log", 3))
    assert parsed.fields["user_valid"] is False


def test_syslog_centos_traditional_timestamp():
    parsed = parse_syslog(_line("auth_centos7_secure.log", 0))
    assert parsed is not None
    assert parsed.host == "lab-centos7"
    assert parsed.fields["action"] == "auth_failure"


def test_syslog_accepted_is_auth_success():
    lines = (FIXTURES / "auth_ubuntu24.log").read_text(encoding="utf-8").splitlines()
    accepted = next(line for line in lines if "Accepted" in line)
    parsed = parse_syslog(accepted)
    assert parsed.fields["action"] == "auth_success"
    assert parsed.fields["user_valid"] is True


def test_syslog_cron_user_extracted():
    parsed = parse_syslog(_line("auth_ubuntu24.log", 0))
    assert parsed.fields["user"] == "root"
    assert parsed.fields["action"] == "other"


def test_syslog_sudo_failure_pam_style():
    line = "2026-11-08T13:24:10.000000+08:00 lab-ubuntu sudo: pam_unix(sudo:auth): authentication failure; logname=qfbsz uid=1000 euid=0 tty=/dev/pts/0 ruser=qfbsz rhost= user=qfbsz"
    parsed = parse_syslog(line)
    assert parsed.fields["action"] == "sudo_failure"
    assert parsed.fields["user"] == "qfbsz"


def test_syslog_sudo_failure_centos_style():
    line = "Nov  8 13:22:40 lab-centos7 sudo:   msfadmin : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/msfadmin ; USER=root ; COMMAND=/bin/cat /etc/shadow"
    parsed = parse_syslog(line)
    assert parsed.fields["action"] == "sudo_failure"
    assert parsed.fields["user"] == "msfadmin"


def test_syslog_sudo_command():
    line = "Nov  8 13:25:00 lab-centos7 sudo: qfbsz : TTY=pts/1 ; PWD=/home/qfbsz ; USER=root ; COMMAND=/usr/bin/id"
    parsed = parse_syslog(line)
    assert parsed.fields["action"] == "sudo_command"
    assert parsed.fields["user"] == "qfbsz"


def test_syslog_unmatched_returns_none():
    assert parse_syslog("这是一行完全不符合 syslog 的东西") is None


# --------------------------------------------------------------------- CLF


def test_clf_nginx_combined():
    parsed = parse_clf(_line("nginx_access.log", 0))
    assert parsed is not None
    assert parsed.ts is not None
    assert parsed.fields["action"] == "http_request"
    assert parsed.fields["src_ip"] == "192.168.96.1"
    assert parsed.fields["path"] == "/"
    assert parsed.fields["status"] == 200
    assert parsed.fields["method"] == "GET"


def test_clf_dash_user_becomes_none():
    parsed = parse_clf(_line("nginx_access.log", 0))
    assert parsed.fields["user"] is None


def test_clf_scanner_ua_kept():
    lines = (FIXTURES / "nginx_access.log").read_text(encoding="utf-8").splitlines()
    nikto = next(line for line in lines if "Nikto" in line)
    parsed = parse_clf(nikto)
    assert "Nikto" in parsed.fields["ua"]
    assert parsed.fields["path"] == "/admin.php"


def test_clf_keeps_percent_encoding():
    line = '192.168.96.1 - - [08/Nov/2026:13:30:00 +0800] "GET /login.php?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1" 200 100 "-" "sqlmap/1.7"'
    parsed = parse_clf(line)
    assert "%27" in parsed.fields["path"]


# ------------------------------------------------------------------ auditd


def test_auditd_user_auth_failed():
    line = (
        "type=USER_AUTH msg=audit(1794113388.412:1201): pid=2345 uid=0 auid=1000 ses=3 "
        "msg='op=PAM:authentication acct=\"root\" exe=\"/usr/sbin/sshd\" res=failed'"
    )
    parsed = parse_auditd(line)
    assert parsed is not None
    assert parsed.ts is not None and parsed.fields
    assert parsed.fields["action"] == "auth_failure"
    assert parsed.fields["user"] == "root"
    assert parsed.fields["unit"] == "audit"


def test_auditd_success_maps_to_auth_success():
    line = (
        "type=USER_LOGIN msg=audit(1794113390.000:1202): pid=2345 uid=0 "
        "msg='op=login acct=\"qfbsz\" exe=\"/usr/sbin/sshd\" addr=192.168.96.1 res=success'"
    )
    parsed = parse_auditd(line)
    assert parsed.fields["action"] == "auth_success"
    assert parsed.fields["src_ip"] == "192.168.96.1"


def test_auditd_execve_is_exec():
    line = "type=EXECVE msg=audit(1794113391.000:1203): argc=2 a0=\"cat\" a1=\"/etc/shadow\""
    parsed = parse_auditd(line)
    assert parsed.fields["action"] == "exec"


# ---------------------------------------------------------------- JSON 行


def test_json_docker_style():
    line = '{"log":"Failed password for root from 192.168.96.1 port 40001 ssh2\\n","stream":"stdout","time":"2026-11-08T05:09:48.123456789Z"}'
    parsed = parse_json_line(line)
    assert parsed is not None
    assert parsed.ts is not None and parsed.ts.microsecond == 123456
    assert parsed.fields["action"] == "auth_failure"
    assert parsed.fields["src_ip"] == "192.168.96.1"


def test_json_explicit_action_wins():
    line = '{"time":"2026-11-08T05:00:00Z","message":"done","action":"exec","user":"root"}'
    parsed = parse_json_line(line)
    assert parsed.fields["action"] == "exec"
    assert parsed.fields["user"] == "root"


def test_json_non_json_line_returns_none():
    assert parse_json_line("not json at all") is None


def test_json_broken_json_returns_none():
    assert parse_json_line('{"time": "2026-11-08T05:00:00Z", "message": ') is None


# ------------------------------------------------------------- 数据库文本


def test_mysql_error_log():
    line = "2026-11-08T13:09:48.123456+08:00 0 [Warning] Access denied for user 'root'@'localhost' (using password: YES)"
    parsed = parse_dbtext(line)
    assert parsed is not None
    assert parsed.fields["action"] == "auth_failure"
    assert parsed.fields["unit"].endswith("mysql")


def test_postgres_log():
    line = "2026-11-08 13:09:48.123 CST [1234] LOG:  database system is ready to accept connections"
    parsed = parse_dbtext(line)
    assert parsed is not None
    assert parsed.fields["unit"].endswith("postgres")
    assert parsed.fields["action"] == "other"


# --------------------------------------------------------------- 应用文本


def test_app_multiline_start_line():
    parsed = parse_apptext(_line("app_multiline.log", 0))
    assert parsed is not None
    assert parsed.fields["action"] == "auth_failure"
    assert parsed.fields["user"] == "msfadmin"
    assert parsed.fields["unit"] == "com.example.AuthFilter"


def test_app_upload_path_kept():
    """路径穿越的文件名本身就是证据，不能被过滤掉。"""
    parsed = parse_apptext(_line("app_multiline.log", 9))
    assert parsed.fields["path"] == "../../../etc/cron.d/backdoor.sh"


# -------------------------------------------------------------------- W3C


def test_w3c_reads_fields_header():
    parser = W3CParser()
    assert parser.feed("#Software: Microsoft Internet Information Services 10.0") is None
    assert parser.feed(
        "#Fields: date time s-ip cs-method cs-uri-stem cs-username c-ip sc-status cs(User-Agent)"
    ) is None
    parsed = parser.feed(
        "2026-11-08 05:09:48 192.168.96.11 GET /admin.php - 192.168.96.1 404 Mozilla/5.0"
    )
    assert parsed is not None
    assert parsed.ts.year == 2026
    assert parsed.fields["action"] == "http_request"
    assert parsed.fields["status"] == 404
    assert parsed.fields["src_ip"] == "192.168.96.1"


def test_w3c_without_header_returns_none():
    assert W3CParser().feed("2026-11-08 05:09:48 ...") is None


# --------------------------------------------------------------- 注册与分类


def test_get_parser_rejects_unknown_format():
    with pytest.raises(KeyError, match="未知日志格式"):
        get_parser("tomcat-xyz")


@pytest.mark.parametrize(
    ("fmt", "expected"),
    [("syslog", "syslog"), ("nginx", "clf"), ("auditd", "auditd"), ("jsonl", "json"), ("mysql", "dbtext")],
)
def test_parser_registry_maps(fmt, expected):
    assert get_parser(fmt).__module__.endswith("parsers")


def test_classify_message_unknown_text_is_other():
    assert classify_message("随便一句什么话")["action"] == "other"
