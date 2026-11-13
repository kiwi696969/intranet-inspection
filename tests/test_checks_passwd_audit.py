"""passwd_audit：UID 0 账号、空口令、可登录的系统账号。

最关键的一条是：**读不到 /etc/shadow 不等于"没有空口令"**。
巡检账号一般不是 root，这类"没做成"必须以 INFO 露出，否则报告里的
"无空口令"是假的。
"""

from __future__ import annotations

from intranet_inspection.context import Context
from intranet_inspection.checks.account_audit import (
    PasswdAudit,
    PasswdAuditParams,
    parse_passwd,
    parse_shadow_empty,
)

PASSWD_OK = """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
dev:x:1001:1001::/home/dev:/bin/bash
"""

SHADOW_OK = """\
root:$6$abc:19000:0:99999:7:::
daemon:!:19000:0:99999:7:::
sync:*:19000:0:99999:7:::
www-data:!:19000:0:99999:7:::
dev:$6$def:19000:0:99999:7:::
"""


class ShadowDeniedReader:
    """对指定路径抛 PermissionError，模拟非 root 巡检账号。"""

    def __init__(self, files, denied=()):
        self.files = dict(files)
        self.denied = set(denied)

    def exists(self, path):
        return path in self.files

    def stat(self, path):
        from intranet_inspection.context import FileStat

        if path not in self.files:
            raise FileNotFoundError(path)
        return FileStat(path=path, size=len(self.files[path]), mtime=0.0, inode=1)

    def read_text(self, path, encoding=None):
        if path in self.denied:
            raise PermissionError(path)
        return self.files[path]

    def read_bytes(self, path):
        return self.read_text(path).encode()

    def iter_lines(self, path):
        for i, line in enumerate(self.files[path].splitlines(), start=1):
            yield i, line

    def glob(self, pattern):
        return []


def _ctx(reader):
    return Context(reader=reader, dry_run=True)


# ------------------------------------------------------------------ 解析函数


def test_parse_passwd_counts_malformed():
    entries, malformed = parse_passwd("root:x:0:0:root:/root:/bin/bash\nbroken:line\n# 注释\n\n")
    assert len(entries) == 1
    assert malformed == 1


def test_parse_passwd_rejects_non_numeric_uid():
    _, malformed = parse_passwd("x:x:abc:0::/:/bin/sh\n")
    assert malformed == 1


def test_parse_shadow_empty_only_matches_truly_empty():
    text = "a::1::::::\nb:!:1::::::\nc:*:1::::::\n"
    assert [name for name, _ in parse_shadow_empty(text)] == ["a"]


# ------------------------------------------------------------------ UID 0


def test_second_uid_zero_account_is_high(make_reader):
    reader = make_reader(
        {"/etc/passwd": PASSWD_OK + "backdoor:x:0:0::/root:/bin/bash\n", "/etc/shadow": SHADOW_OK}
    )
    findings = PasswdAudit().run(_ctx(reader))

    uid0 = [f for f in findings if "UID 0" in f.title]
    assert len(uid0) == 1
    assert uid0[0].subject == "backdoor"
    assert uid0[0].level.value == "high"
    assert uid0[0].evidence.is_complete()
    assert "backdoor:x:0:0::/root:/bin/bash" in uid0[0].evidence.raw_lines


def test_root_is_allowed(make_reader):
    reader = make_reader({"/etc/passwd": PASSWD_OK, "/etc/shadow": SHADOW_OK})
    assert [f for f in PasswdAudit().run(_ctx(reader)) if "UID 0" in f.title] == []


def test_allow_list_can_include_other_names(make_reader):
    reader = make_reader(
        {"/etc/passwd": PASSWD_OK + "ansible:x:0:0::/root:/bin/bash\n", "/etc/shadow": SHADOW_OK}
    )
    params = PasswdAuditParams(allow=["root", "ansible"])
    assert [f for f in PasswdAudit(params).run(_ctx(reader)) if "UID 0" in f.title] == []


# ------------------------------------------------------------------ 空口令


def test_empty_shadow_password_is_high(make_reader):
    shadow = SHADOW_OK.replace("dev:$6$def:19000", "dev::19000")
    reader = make_reader({"/etc/passwd": PASSWD_OK, "/etc/shadow": shadow})
    findings = [f for f in PasswdAudit().run(_ctx(reader)) if "无口令" in f.title]
    assert [f.subject for f in findings] == ["dev"]
    assert findings[0].level.value == "high"


def test_locked_markers_are_not_empty_passwords(make_reader):
    """``!`` / ``*`` 是锁定，不是空口令；混起来会把系统账号全量误报。"""
    reader = make_reader({"/etc/passwd": PASSWD_OK, "/etc/shadow": SHADOW_OK})
    assert [f for f in PasswdAudit().run(_ctx(reader)) if "无口令" in f.title] == []


def test_unreadable_shadow_produces_info(make_reader):
    reader = ShadowDeniedReader({"/etc/passwd": PASSWD_OK, "/etc/shadow": SHADOW_OK}, denied={"/etc/shadow"})
    findings = PasswdAudit().run(_ctx(reader))

    notes = [f for f in findings if f.level.value == "info"]
    assert len(notes) == 1
    assert "不可读" in notes[0].detail
    assert "结论不完整" in notes[0].detail


def test_missing_shadow_produces_info(make_reader):
    reader = make_reader({"/etc/passwd": PASSWD_OK})
    notes = [f for f in PasswdAudit().run(_ctx(reader)) if f.level.value == "info"]
    assert len(notes) == 1
    assert "不存在" in notes[0].detail


def test_empty_password_in_passwd_file(make_reader):
    reader = make_reader(
        {"/etc/passwd": PASSWD_OK + "legacy::1002:1002::/home/legacy:/bin/bash\n", "/etc/shadow": SHADOW_OK}
    )
    findings = [f for f in PasswdAudit().run(_ctx(reader)) if "无口令" in f.title]
    assert [f.subject for f in findings] == ["legacy"]


# ------------------------------------------------------------ 可登录系统账号


def test_loginable_system_account_is_medium(make_reader):
    passwd = PASSWD_OK + "jenkins:x:997:997::/var/lib/jenkins:/bin/bash\n"
    reader = make_reader({"/etc/passwd": passwd, "/etc/shadow": SHADOW_OK})
    findings = [f for f in PasswdAudit().run(_ctx(reader)) if "可登录" in f.title]
    assert [f.subject for f in findings] == ["jenkins"]
    assert findings[0].level.value == "medium"


def test_nologin_shells_pass(make_reader):
    reader = make_reader({"/etc/passwd": PASSWD_OK, "/etc/shadow": SHADOW_OK})
    assert [f for f in PasswdAudit().run(_ctx(reader)) if "可登录" in f.title] == []


def test_normal_user_shell_is_ignored(make_reader):
    """UID >= 1000 是普通账号，用 /bin/bash 天经地义。"""
    reader = make_reader({"/etc/passwd": PASSWD_OK, "/etc/shadow": SHADOW_OK})
    assert [f for f in PasswdAudit().run(_ctx(reader)) if f.subject == "dev"] == []


def test_nonlogin_shell_check_can_be_disabled(make_reader):
    passwd = PASSWD_OK + "jenkins:x:997:997::/var/lib/jenkins:/bin/bash\n"
    reader = make_reader({"/etc/passwd": passwd, "/etc/shadow": SHADOW_OK})
    params = PasswdAuditParams(check_nonlogin_shell=False)
    assert [f for f in PasswdAudit(params).run(_ctx(reader)) if "可登录" in f.title] == []


# ------------------------------------------------------------------ 边界


def test_missing_passwd_returns_nothing_and_records_skip(make_reader):
    checker = PasswdAudit()
    assert checker.run(_ctx(make_reader({}))) == []
    assert checker.skipped_checks == ["/etc/passwd 不存在"]


def test_malformed_lines_are_counted_not_raised(make_reader):
    reader = make_reader({"/etc/passwd": PASSWD_OK + "broken\n", "/etc/shadow": SHADOW_OK})
    checker = PasswdAudit()
    checker.run(_ctx(reader))
    assert checker.malformed_lines == 1


def test_fingerprint_stable_across_rounds(make_reader):
    reader = make_reader({"/etc/passwd": PASSWD_OK + "backdoor:x:0:0::/root:/bin/bash\n", "/etc/shadow": SHADOW_OK})
    a = [f for f in PasswdAudit().run(_ctx(reader)) if "UID 0" in f.title][0]
    b = [f for f in PasswdAudit().run(_ctx(reader)) if "UID 0" in f.title][0]
    # 行号相同，但指纹本来就不含行号；这里额外验证位置变化也不影响
    assert a.fingerprint == b.fingerprint


def test_fingerprint_ignores_line_shift(make_reader):
    """在 UID 0 账号前面插几行（模拟日志/文件增长），指纹不能变。"""
    base = {"/etc/passwd": PASSWD_OK + "backdoor:x:0:0::/root:/bin/bash\n", "/etc/shadow": SHADOW_OK}
    shifted = dict(base)
    shifted["/etc/passwd"] = "# 新加的注释\n" * 3 + base["/etc/passwd"]

    a = [f for f in PasswdAudit().run(_ctx(make_reader(base))) if "UID 0" in f.title][0]
    b = [f for f in PasswdAudit().run(_ctx(make_reader(shifted))) if "UID 0" in f.title][0]
    assert a.evidence.locations != b.evidence.locations  # 位置确实变了
    assert a.fingerprint == b.fingerprint  # 身份没变
