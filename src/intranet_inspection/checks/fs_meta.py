"""文件系统元数据类检查项：SUID/SGID 扫描与敏感路径权限扫描。

两个 checker 共享同一套"取文件 + 判权限位"的逻辑，所以放在一个模块里。

## 为什么单独处理「mode 未知」

``FileStat.mode`` 的默认值是 ``0``。有权取到真实 ``st_mode`` 的 Reader（``FileReader``）
没问题，但**快照回放**早期实现里 ``stat()`` 硬编码返回 ``0o644`` —— 于是
``suid_scan`` 在回放时一个 SUID 都扫不到、``perm_scan`` 一个可写路径都扫不到，
输出"全部合规"。这属于最坏的一类缺陷：**假阴性，而且看起来像通过**。

现在两处都改了：

- ``SnapshotReader`` 把 ``mode`` 存进清单并按真实值返回；老清单没有这个字段 → 读到 0
- 两个 checker 把 ``mode == 0`` 一律当作**未知**：不产生"合规"结论，而是跳过并
  单独产出一条 INFO 级 Finding 说明"有 N 个路径无法判定权限"

宁可多一条"判不了"的提示，也不要一条假的"没问题"。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator, Sequence

from ..context import FileStat
from ..models import Evidence, Finding, Severity
from ..reader import ReaderError
from ..registry import register
from ._common import posix_path, resolve_levels

#: 取文件元数据时"可预期"的失败：不存在 / 无权限 / 快照里没采。
#: ``ReaderError`` 不是 ``OSError`` 的子类，漏掉它会让一个缺失的扫描根
#: （最小化安装常常没有 ``/usr/local/bin``）把整轮巡检打断。
_READ_ERRORS = (ReaderError, OSError)

#: ``mode == 0`` 视为"Reader 没提供权限位"，而不是"权限为 000"
_MODE_UNKNOWN = 0

_GLOB_CHARS = frozenset("*?[")

#: 这些目录下出现任何 SUID/SGID 都直接报 —— 正常发行版不会往这里放
DEFAULT_HOT_DIRS: tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm")


def _has_glob(text: str) -> bool:
    return any(ch in text for ch in _GLOB_CHARS)


def iter_entries(
    reader,
    roots: Sequence[str],
    *,
    recursive: bool = False,
    include_root: bool = True,
) -> Iterator[tuple[str, FileStat]]:
    """按配置路径产出 ``(逻辑路径, FileStat)``。

    三种写法都支持：

    - 文件（``/etc/passwd``）→ 就它自己
    - 目录（``/bin``）→ 目录本身（``include_root``）+ 其下文件
    - 通配（``/usr/lib/*.so``）→ 展开结果

    ``recursive=False`` 是**故意**的默认：``/usr`` 递归 stat 要几十万次系统调用，
    而 SUID 程序与配置目录的关键文件都在浅层。需要深扫时显式打开。

    注意 ``Reader.glob`` 只返回**文件**（目录被过滤掉），所以目录的子目录不会出现在
    结果里；规则里该扫的目录都是显式列出的（见 ``rules/builtin.yaml``）。
    """
    seen: set[str] = set()
    for root in roots:
        if not root:
            continue

        if _has_glob(root):
            patterns = [root]
        else:
            # 目录本身先尽力取一次 stat（它也可能是被审计对象，例如 /etc 的权限）。
            # **不用 exists() 当闸门**：目录路径在某些 Reader（含内存夹具）里
            # 不可 stat，但子文件照样列得出来，卡在 exists 会把整棵树都跳过。
            if include_root:
                try:
                    st = reader.stat(root)
                except _READ_ERRORS:
                    st = None
            if st is not None and root not in seen:
                seen.add(root)
                # 配置里的路径可能是 Windows 写法，证据链里统一正斜杠：
                # 否则同一份报告里会出现 `var\demo\x:2` 和 `var/demo/y` 两种风格，
                # 复制到 Linux 上复现直接失败。
                yield _norm(root), st
            patterns = [f"{root}/**/*" if recursive else f"{root}/*"]

        for pattern in patterns:
            try:
                matched = reader.glob(pattern)
            except _READ_ERRORS:
                continue
            for path in matched:
                if path in seen:
                    continue
                try:
                    st = reader.stat(path)
                except _READ_ERRORS:
                    continue
                seen.add(path)
                yield path, st


def _unknown_mode_finding(
    rule_id: str,
    unknown: list[str],
    *,
    subject: str,
    hint: str,
) -> Finding | None:
    """权限位缺失时的统一提示。返回 None 表示无需提示。"""
    if not unknown:
        return None
    sample = unknown[:5]
    return Finding(
        rule_id=rule_id,
        level=Severity.INFO,
        title=f"有 {len(unknown)} 个路径无法判定权限位，已跳过",
        subject=subject,
        evidence=Evidence(
            locations=sample,
            config_ref="reader.mode",
            reproduce="stat -c '%a %n' " + " ".join(sample),
        ),
        detail=(
            "Reader 未提供**可信的**文件权限位（mode=0）。两种常见原因："
            "① 回放的是旧快照清单（v1 没有 mode 字段）；"
            "② 当前平台没有 POSIX 权限位（Windows 的 st_mode 是合成值，"
            "每个可写文件都报 0o666、目录报 0o777 —— 当真值用会把整台机器判成『全部可写』）。"
            f"这些路径本轮**没有**参与判定，不要把本轮的『无告警』当成合规结论。{hint}"
        ),
    )


# --------------------------------------------------------------------------- SUID


@dataclass
class SuidScanParams:
    """``rules/builtin.yaml`` → ``suid_unexpected``。"""

    rule_id: str = "suid_unexpected"
    roots: Sequence[str] = field(default_factory=list)
    #: 基线清单：每行一个绝对路径。``None`` 表示没有基线（此时只报 hot_dirs 里的）
    baseline_file: str | None = None
    ignore_paths: Sequence[str] = field(default_factory=list)
    include_sgid: bool = True
    hot_dirs: Sequence[str] = field(default_factory=lambda: list(DEFAULT_HOT_DIRS))
    recursive: bool = False
    #: 规则级等级（引擎注入）。**只覆盖主等级**（SUID），SGID 由主等级降一档相对推导 ——
    #: 加一个字段就把"主等级"和"降级依据"压成同一个值，内部梯度会丢。
    level: str | None = None


@register
class SuidScan:
    id = "suid_scan"
    requires = ["files:mode"]

    def __init__(self, params: SuidScanParams | None = None) -> None:
        self.params = params or SuidScanParams()
        #: 上一轮被判为"权限位未知"的路径，供报告层核对
        self.unknown_mode_paths: list[str] = []

    @property
    def rule_id(self) -> str:
        return self.params.rule_id or self.id

    # ------------------------------------------------------------------ 基线

    def _load_baseline(self, ctx) -> set[str] | None:
        """基线来源：``ctx.extras["suid_baseline"]`` → ``baseline_file`` → 无基线。"""
        extras = getattr(ctx, "extras", {}) or {}
        preset = extras.get("suid_baseline")
        if preset is not None:
            return {str(p).strip() for p in preset if str(p).strip()}
        path = self.params.baseline_file
        if not path:
            return None
        if not ctx.reader.exists(path):
            return None
        text = ctx.reader.read_text(path)
        lines = {ln.strip() for ln in text.splitlines()}
        return {ln for ln in lines if ln and not ln.startswith("#")}

    # ------------------------------------------------------------------ 主流程

    def run(self, ctx) -> list[Finding]:
        p = self.params
        ignore = {_norm(x) for x in p.ignore_paths}
        hot = {_norm(x) for x in p.hot_dirs}
        baseline = self._load_baseline(ctx)
        # 主等级默认 high（SUID / 高危目录），次要等级默认 medium（SGID）；
        # 规则里配了 level 就只覆盖主等级，SGID 跟着降一档
        self._main_level, self._secondary_level = resolve_levels(
            p.level, main=Severity.HIGH, secondary=Severity.MEDIUM
        )

        findings: list[Finding] = []
        self.unknown_mode_paths = []

        for path, st in iter_entries(ctx.reader, p.roots, recursive=p.recursive):
            key = _norm(path)
            if key in ignore:
                continue
            if st.mode == _MODE_UNKNOWN:
                self.unknown_mode_paths.append(path)
                continue
            if st.mode & 0o4000:
                if baseline is not None and key in baseline:
                    continue
                findings.append(self._finding(path, st, setuid=True, hot=_in_dirs(key, hot)))
            elif p.include_sgid and st.mode & 0o2000:
                if baseline is not None and key in baseline:
                    continue
                findings.append(self._finding(path, st, setuid=False, hot=_in_dirs(key, hot)))

        hint = _unknown_mode_finding(
            self.rule_id,
            self.unknown_mode_paths,
            subject=f"suid_scan:{len(p.roots)} 个扫描根",
            hint="快照请用 v2 以上清单（含 mode 字段）。",
        )
        if hint is not None:
            findings.append(hint)
        return findings

    def _finding(self, path: str, st: FileStat, *, setuid: bool, hot: bool) -> Finding:
        bit = 0o4000 if setuid else 0o2000
        kind = "SUID" if setuid else "SGID"
        # 高敏目录里的 SUID 比 /usr/bin 里的更可疑：/usr/bin 有几百个合规 SUID，
        # /tmp 下出现的任何 SUID 都只可能是落地的 payload。
        # 主等级（SUID / 高危目录）可被规则覆盖；SGID 由主等级降一档推导，保持梯度。
        level = self._main_level if (setuid or hot) else self._secondary_level
        reason = "高危目录" if hot else ("无基线可比对" if setuid else "SGID 位")
        path = posix_path(path)  # subject 进指纹，真机与回放必须同形（见 _common）
        return Finding(
            rule_id=self.rule_id,
            level=level,
            title=f"发现{kind}文件：{path}",
            subject=path,
            evidence=Evidence(
                raw_lines=[],
                locations=[path],
                config_ref=f"mode={oct(st.mode & 0o7777)}",
                reproduce=f"find {path} -perm -{bit:o} -type f",
            ),
            detail=(
                f"{kind} 位置位（{oct(st.mode & 0o7777)}），{reason}。"
                "确认是否为软件包自带；用 `dpkg -S` / `rpm -qf` 溯源，非包管理器安装的一律人工核。"
            ),
        )


def _norm(path: str) -> str:
    return path.replace("\\", "/").rstrip("/") or "/"


def coerce_mode(value: object) -> int:
    """把配置里的权限值统一成 int。

    **这个坑很实在**：``rules/builtin.yaml`` 里写 ``max_mode: 0o755``，
    而 PyYAML 走的是 YAML 1.1，``0o755`` 不是数字、是**字符串** ``"0o755"``
    —— 于是 ``& 0o777`` 直接抛 ``TypeError``。

    处理策略：

    - 字符串：``0o755`` / ``0755`` / ``755`` 一律按八进制解析
    - 整数 ≤ ``0o777``：就是权限位本身（499 = ``0o763``…），原样用
    - 整数在 ``0o777`` 与 ``0o7777`` 之间且不含 8/9：**有歧义**（``755`` 到底是
      十进制 755 还是八进制 0o755？）。这种情况直接报错要求写清楚，
      不猜 —— 猜错的结果是权限策略静默变宽松或变严格，比崩溃更难发现
    """
    if isinstance(value, bool):
        raise ValueError(f"权限值不能是布尔：{value!r}")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"权限值不能为负：{value}")
        if value <= 0o777:
            return value
        if value > 0o7777:
            raise ValueError(f"权限值超出范围：{value}（合法范围 0o0–0o7777）")
        raise ValueError(
            f"权限值 {value} 有歧义：若指八进制请写成字符串 \"0o{value}\"（= {int(str(value), 8)}），"
            f"或直接用整数 {int(str(value), 8)}"
        )

    text = str(value).strip().lower()
    if not text:
        raise ValueError("权限值为空")
    try:
        if text.startswith("0x"):
            return int(text, 16)
        if text.startswith("0o"):
            return int(text, 8)
        return int(text, 8)
    except ValueError as exc:
        raise ValueError(f"无法解析权限值：{value!r}（支持 \"0o755\" / \"0755\" / \"755\" / 493）") from exc



def _in_dirs(path: str, dirs: set[str]) -> bool:
    return any(path == d or path.startswith(d.rstrip("/") + "/") for d in dirs)


# --------------------------------------------------------------------------- 权限


@dataclass
class PermScanParams:
    """``rules/builtin.yaml`` → ``world_writable_sensitive``。"""

    rule_id: str = "world_writable_sensitive"
    paths: Sequence[str] = field(default_factory=list)
    #: 允许的最大权限。只比较 ``0o777`` 段 —— 粘滞位（``/tmp`` 的 0o1000）不参与，
    #: 否则 /tmp 会被误判成"超出 755"。
    max_mode: int = 0o755
    #: 规则级等级（引擎注入）。只覆盖主等级（全局可写），同组可写由主等级降一档推导。
    level: str | None = None


@register
class PermScan:
    id = "perm_scan"
    requires = ["files:mode"]

    def __init__(self, params: PermScanParams | None = None) -> None:
        self.params = params or PermScanParams()
        self.unknown_mode_paths: list[str] = []

    @property
    def rule_id(self) -> str:
        return self.params.rule_id or self.id

    def run(self, ctx) -> list[Finding]:
        p = self.params
        allowed = coerce_mode(p.max_mode) & 0o777
        # 主等级默认 high（全局可写），次要 medium（同组可写）
        self._main_level, self._secondary_level = resolve_levels(
            p.level, main=Severity.HIGH, secondary=Severity.MEDIUM
        )
        findings: list[Finding] = []
        self.unknown_mode_paths = []

        seen: set[str] = set()
        for path, st in iter_entries(ctx.reader, p.paths, include_root=True):
            key = _norm(path)
            if key in seen:
                continue
            seen.add(key)
            if st.mode == _MODE_UNKNOWN:
                self.unknown_mode_paths.append(path)
                continue
            bits = st.mode & 0o777
            excess = bits & ~allowed
            if not excess:
                continue
            findings.append(self._finding(path, st, bits=bits, excess=excess, allowed=allowed))

        hint = _unknown_mode_finding(
            self.rule_id,
            self.unknown_mode_paths,
            subject=f"perm_scan:{len(p.paths)} 个目标路径",
            hint="权限位缺失时本项无法判定，报告口径需注明。",
        )
        if hint is not None:
            findings.append(hint)
        return findings

    def _finding(self, path: str, st: FileStat, *, bits: int, excess: int, allowed: int) -> Finding:
        world_writable = bool(bits & 0o002)
        group_writable = bool(bits & 0o020)
        who = "所有用户" if world_writable else ("同组用户" if group_writable else "超出策略")
        # 同 fs_meta 的 SUID 口径：主等级可覆盖，次要等级相对推导
        level = self._main_level if world_writable else self._secondary_level
        path = posix_path(path)  # 同 SUID：subject 进指纹
        return Finding(
            rule_id=self.rule_id,
            level=level,
            title=f"敏感路径权限过宽：{path}（{oct(bits)}）",
            subject=path,
            evidence=Evidence(
                locations=[path],
                config_ref=f"mode={oct(bits)} > max_mode={oct(allowed)}",
                reproduce=f"stat -c '%a %U:%G %n' {path}",
            ),
            detail=(
                f"当前 {oct(bits)} 对{who}开放写权限（超出 {oct(allowed)} 的部分 {oct(excess)}）。"
                "配置目录或凭据文件被非特权账号改写，等价于提权前置条件。"
            ),
        )


__all__ = ["SuidScan", "SuidScanParams", "PermScan", "PermScanParams", "iter_entries"]
