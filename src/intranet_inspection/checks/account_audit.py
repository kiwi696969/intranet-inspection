"""账号审计：非 root 的 UID 0 账号、空口令、可登录的系统账号。

对应 ``rules/builtin.yaml`` → ``uid_zero_account``（checker: ``passwd_audit``）。

## 三个容易做错的地方

1. **``/etc/shadow`` 读不到不是"没问题"**
   巡检账号通常不是 root。读不到 shadow 时"空口令检查"等于没做，
   必须单独出一条 INFO 说明，否则报告上的"无空口令"是假的。

2. **系统账号的可登录 shell 名单要跟着发行版走**
   Ubuntu 有 ``/usr/sbin/nologin``，有些系统是 ``/bin/false``；``sync`` 这类
   内置账号的 shell 是 ``/bin/sync``，能执行命令但不可交互 —— 应当排除，
   否则每台机器每次巡检都刷十几条噪声。

3. **锁定标记不是空口令**
   ``/etc/shadow`` 的 ``!`` / ``*`` / ``!!`` 是"已锁定"，不是"无口令"。
   把两者混起来，整台机器的系统账号会被全量误报。

字段解析按 ``/etc/passwd`` 的 7 段格式；行数不足直接跳过并计入 ``malformed``，
不抛异常 —— 巡检不该因为一行脏数据整体失败。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

from ..models import Evidence, Finding, Severity
from ..registry import register
from ._common import READ_ERRORS, resolve_levels

def _fwd(path: str) -> str:
    """证据链里的路径统一正斜杠（配置可能是 Windows 写法）。"""
    return path.replace("\\", "/")


#: 不可交互的 shell，出现在系统账号上是正常的
DEFAULT_SHELL_ALLOWLIST: tuple[str, ...] = (
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/bin/false",
    "/usr/bin/false",
    "/bin/sync",
    "/sbin/shutdown",
    "/sbin/halt",
    "/usr/sbin/halt",
    "/bin/true",
)


@dataclass(frozen=True)
class PasswdEntry:
    name: str
    password: str
    uid: int
    gid: int
    gecos: str
    home: str
    shell: str
    lineno: int


@dataclass
class PasswdAuditParams:
    """``rules/builtin.yaml`` → ``uid_zero_account``。字段名与 YAML 一致。"""

    rule_id: str = "uid_zero_account"
    passwd_path: str = "/etc/passwd"
    shadow_path: str = "/etc/shadow"
    allow: Sequence[str] = field(default_factory=lambda: ["root"])
    #: 规则级等级（引擎注入）。只覆盖主等级（UID 0 / 空口令），
    #: 「系统账号可登录」这条由主等级降一档推导。
    level: str | None = None
    check_empty_password: bool = True
    check_nonlogin_shell: bool = True
    #: 小于该 UID 视为系统账号（Debian/Ubuntu 与 RHEL 的 UID_MIN 都是 1000）
    system_uid_max: int = 1000
    shell_allowlist: Sequence[str] = field(default_factory=lambda: list(DEFAULT_SHELL_ALLOWLIST))


def parse_passwd(text: str) -> tuple[list[PasswdEntry], int]:
    """解析 ``/etc/passwd``。返回 ``(条目, 格式错误行数)``。"""
    entries: list[PasswdEntry] = []
    malformed = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            malformed += 1
            continue
        name, pwd, uid, gid, gecos, home, shell = parts[:7]
        try:
            uid_num = int(uid)
            gid_num = int(gid)
        except ValueError:
            malformed += 1
            continue
        entries.append(
            PasswdEntry(
                name=name,
                password=pwd,
                uid=uid_num,
                gid=gid_num,
                gecos=gecos,
                home=home,
                shell=shell,
                lineno=lineno,
            )
        )
    return entries, malformed


def parse_shadow_empty(text: str) -> list[tuple[str, int]]:
    """返回 ``[(账号, 行号)]``，只包含口令字段**确实为空**的行。

    ``!`` / ``*`` 是锁定标记，不是空口令 —— 把它们当空口令会把整台机器的
    系统账号全报一遍。
    """
    return [(name, lineno) for name, _, lineno in parse_shadow_empty_with_line(text)]


def parse_shadow_empty_with_line(text: str) -> list[tuple[str, str, int]]:
    """同 :func:`parse_shadow_empty`，但把原始行一起带出来。

    空口令这条证据**必须能看出查的是 shadow、不是 passwd** —— 两个文件的前两段
    长得一样（``name:pwd``），只给 ``名字 + 行号`` 时，报告里无法自证来源。
    """
    out: list[tuple[str, str, int]] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 2:
            continue
        name, pwd = parts[0], parts[1]
        if pwd == "":
            out.append((name, line, lineno))
    return out


@register
class PasswdAudit:
    id = "passwd_audit"
    requires = ["files:accounts"]

    def __init__(self, params: PasswdAuditParams | None = None) -> None:
        self.params = params or PasswdAuditParams()
        #: 展示用路径（正斜杠）；读写仍用 params 里的原值
        self.passwd = _fwd(self.params.passwd_path)
        self.shadow = _fwd(self.params.shadow_path)
        self.malformed_lines = 0
        #: 因权限/缺失而没能执行的子检查，供报告层注明口径
        self.skipped_checks: list[str] = []
        #: 当前子检查读取的文件的非空行数，用于 `raw_lines_total`
        self.total_lines: int | None = None

    @property
    def rule_id(self) -> str:
        return self.params.rule_id or self.id

    # ------------------------------------------------------------------ 主流程

    def run(self, ctx) -> list[Finding]:
        p = self.params
        self._main_level, self._secondary_level = resolve_levels(
            p.level, main=Severity.HIGH, secondary=Severity.MEDIUM
        )
        findings: list[Finding] = []
        self.malformed_lines = 0
        self.skipped_checks = []
        self.total_lines = None

        if not ctx.reader.exists(p.passwd_path):
            self.skipped_checks.append(f"{p.passwd_path} 不存在")
            return findings
        try:
            text = ctx.reader.read_text(p.passwd_path)
        except READ_ERRORS:
            self.skipped_checks.append(f"{p.passwd_path} 不可读")
            return findings

        self.total_lines = sum(1 for line in text.splitlines() if line.strip())
        entries, malformed = parse_passwd(text)
        self.malformed_lines = malformed
        allow = {name.strip() for name in p.allow}
        shell_allow = set(p.shell_allowlist)

        for entry in entries:
            if entry.uid == 0 and entry.name not in allow:
                findings.append(self._uid_zero(entry))
            if entry.password == "":
                # /etc/passwd 口令字段为空 = 无口令登录（老环境才这样，现代系统是 x）
                findings.append(self._empty_password(entry.name, self.passwd, entry.lineno, "passwd"))
            if (
                p.check_nonlogin_shell
                # UID 0 是 root 本身：超级用户有交互 shell 是定义决定的，不是缺陷。
                # 把它算进来会让每台机器每轮都刷一条"root 可登录"的噪声。
                and entry.uid != 0
                and entry.uid < p.system_uid_max
                and entry.shell
                and entry.shell not in shell_allow
            ):
                findings.append(self._loginable_system_account(entry))

        if p.check_empty_password:
            findings.extend(self._check_shadow(ctx))

        return findings

    # -------------------------------------------------------------- 子检查实现

    def _check_shadow(self, ctx) -> list[Finding]:
        p = self.params
        if not ctx.reader.exists(p.shadow_path):
            self.skipped_checks.append(f"{p.shadow_path} 不存在，空口令检查未执行")
            return self._note(f"{self.shadow} 不存在，空口令检查未执行", subject=self.shadow)
        try:
            text = ctx.reader.read_text(p.shadow_path)
        except READ_ERRORS:
            self.skipped_checks.append(f"{p.shadow_path} 不可读（需 root），空口令检查未执行")
            return self._note(f"{self.shadow} 不可读（需 root），空口令检查未执行", subject=self.shadow)
        self.total_lines = sum(1 for line in text.splitlines() if line.strip())
        return [
            Finding(
                rule_id=self.rule_id,
                level=self._main_level,
                title=f"账号无口令：{name}",
                subject=name,
                evidence=Evidence(
                    raw_lines=[raw],
                    locations=[f"{self.shadow}:{lineno}"],
                    config_ref=f"{self.shadow} 第 {lineno} 行口令字段为空",
                    reproduce=f"awk -F: '$2==\"\"' {self.shadow}",
                    raw_lines_total=self.total_lines,
                    raw_lines_shown=1,
                ),
                detail="该账号口令字段为空，可无密码登录；若不是刻意的维护账号，应立即锁定。",
            )
            for name, raw, lineno in parse_shadow_empty_with_line(text)
        ]

    def _uid_zero(self, entry: PasswdEntry) -> Finding:
        p = self.params
        return Finding(
            rule_id=self.rule_id,
            level=self._main_level,
            title=f"发现非授权 UID 0 账号：{entry.name}",
            subject=entry.name,
            evidence=Evidence(
                raw_lines=[self._raw_line(entry)],
                locations=[f"{self.passwd}:{entry.lineno}"],
                config_ref=f"uid=0, allow={sorted(p.allow)}",
                reproduce=f"awk -F: '$3==0 {{print}}' {self.passwd}",
                raw_lines_total=self.total_lines,
                raw_lines_shown=1,
            ),
            detail=(
                f"账号 {entry.name} 的 UID 为 0（等同 root），但不在允许名单内。"
                "常见于入侵后留的后门账号，或软件安装时误建。"
            ),
        )

    def _empty_password(self, name: str, path: str, lineno: int, kind: str) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            level=self._main_level,
            title=f"账号无口令：{name}",
            subject=name,
            evidence=Evidence(
                locations=[f"{path}:{lineno}"],
                config_ref=f"{path} 第 {lineno} 行口令字段为空",
                reproduce=f"awk -F: '$2==\"\"' {path}",
            ),
            detail=f"{kind} 中的口令字段为空，该账号可无密码登录。",
        )

    def _loginable_system_account(self, entry: PasswdEntry) -> Finding:
        p = self.params
        return Finding(
            rule_id=self.rule_id,
            level=self._secondary_level,
            title=f"系统账号可登录：{entry.name}（shell={entry.shell}）",
            subject=entry.name,
            evidence=Evidence(
                raw_lines=[self._raw_line(entry)],
                locations=[f"{self.passwd}:{entry.lineno}"],
                config_ref=f"uid={entry.uid} shell={entry.shell}",
                reproduce=f"getent passwd {entry.name}",
                raw_lines_total=self.total_lines,
                raw_lines_shown=1,
            ),
            detail=(
                f"UID {entry.uid} 属系统账号区间，但 shell 为 {entry.shell}（可交互）。"
                "服务账号应设为 nologin；若确需登录，把 shell 加进 params.shell_allowlist 说明原因。"
            ),
        )

    def _note(self, message: str, *, subject: str) -> list[Finding]:
        """把"没做成"的事变成一条可见的 INFO，别让报告出现假的『无问题』。"""
        return [
            Finding(
                rule_id=self.rule_id,
                level=Severity.INFO,
                title="子检查未执行",
                subject=subject,
                evidence=Evidence(
                    locations=[subject],
                    config_ref="passwd_audit 子检查",
                    reproduce=f"ls -l {subject}",
                ),
                detail=message + "；本项结论不完整，报告口径需注明。",
            )
        ]

    @staticmethod
    def _raw_line(entry: PasswdEntry) -> str:
        return ":".join(
            [entry.name, entry.password, str(entry.uid), str(entry.gid), entry.gecos, entry.home, entry.shell]
        )


__all__ = [
    "PasswdAudit",
    "PasswdAuditParams",
    "parse_passwd",
    "parse_shadow_empty",
    "parse_shadow_empty_with_line",
    "PasswdEntry",
]
