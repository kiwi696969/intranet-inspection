"""工具自身的完整性：配置与规则文件的哈希基线（FR-3.5，P2）。

## 为什么巡检工具要检查"自己"

整套工具的可信度建立在一个前提上：**规则和阈值是当初评审过的那份**。可是它们就是磁盘上的
几个 YAML —— 谁都能改。把 `ssh_brute_force` 的 `failed_attempts` 从 10 调成 1000，或者把某条
规则 `enabled: false`，巡检照常跑、报告照常出、测试照常绿，**唯一的变化是漏报**。

这类改动和"攻击者改了日志"在报告上完全同形：都是"这轮没命中"。所以它必须能被单独看见。

## 边界（说清楚，别过度承诺）

- 只覆盖**工具自身**的文件：`rules/*.yaml`、`config/*.yaml`、`*.j2` 模板、`pyproject.toml`。
- **不做签名**：这是"防误改 / 防悄悄改"的台账，不是防篡改系统。能改文件的人也能改台账 ——
  真要抗攻击者，台账本身得放到只读介质或远端，这超出本期范围。
- **不阻断**：`verify` 返回差异由调用方决定怎么办（CI 里 exit 2，人工跑就打印）。
  引擎链路里不挂它 —— 一条"规则文件变了"不该让整轮巡检作废。

## 与 `inspect selfcheck` 的分工

`selfcheck` 回答"装对了没有"（一次性、装机时）；`trust` 回答"现在还是不是当初那份"（长期、可反复）。
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Mapping, Sequence

MANIFEST_VERSION = 1
#: 台账的默认相对位置（相对安装根）。放 `var/` 下与状态库同级，便于整体备份/清理。
DEFAULT_MANIFEST_RELPATH = "var/trust/tool-manifest.json"

#: 默认纳入台账的路径（相对安装根）。顺序即报告里的展示顺序。
DEFAULT_SCOPES: tuple[str, ...] = (
    "rules",
    "config",
    "pyproject.toml",
)
#: 只追踪这些后缀 —— 规则/配置/模板才是"会影响结论"的东西；
#: 日志与 `.pyc` 进台账会让每次运行都报"变了"。
TRACKED_SUFFIXES = frozenset({".yaml", ".yml", ".toml", ".j2", ".json", ".md", ".py"})
#: 交付面（文档 + 脚本）。**单独一份台账**，不和代码面混：
#: 文档改得比代码勤，混在一起就只能二选一 —— 要么天天红，要么关掉整条检查。
DELIVERY_SCOPES: tuple[str, ...] = ("docs", "scripts", "README.md")
#: 交付台账的默认文件名（与代码面台账同目录）。
DELIVERY_MANIFEST_NAME = "delivery-manifest.json"

#: 明确排除：本模块自己写出来的东西，否则"accept 之后 verify 立刻自报变更"。
EXCLUDED_NAMES = frozenset({"tool-manifest.json", "delivery-manifest.json"})


def _sha256(path: Path) -> str:
    """sha256；文本类文件先把 CRLF 归一成 LF，再算字节。

    为什么归一：`.gitattributes` 锁了 `eol=lf`，但 Windows 上 `Path.write_text`
    默认把 `\n` 写成 `\r\n`。git 认为内容没变（工作区干净），raw 字节哈希却变了 ——
    台账在 Windows 签、在 Linux CI 验就会误报「修改」（2026-12-26 实测
    `docs/doc-sections.json`、`scripts/soak.py` 正是 CRLF，blob 是 LF）。
    只对进台账的文本后缀归一；二进制形态的对象（zip/db）不在此列。
    """
    raw = path.read_bytes()
    if path.suffix.lower() in TRACKED_SUFFIXES:
        raw = raw.replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def _iter_files(root: Path, scopes: Iterable[str]) -> Iterable[tuple[str, Path]]:
    """展开 scopes → ``(相对路径, 绝对路径)``。相对路径统一正斜杠。"""
    for scope in scopes:
        start = root / scope
        if start.is_file():
            # 显式指定单个文件时也要过同一套过滤：否则把台账自身写进 scope 就会
            # "accept 完立刻自报变更"（2026-11-20 实测踩到，测试用例才第一次红）。
            if start.name in EXCLUDED_NAMES:
                continue
            yield scope.replace("\\", "/"), start
            continue
        if not start.is_dir():
            continue
        for path in sorted(start.rglob("*")):
            if not path.is_file():
                continue
            if path.suffix.lower() not in TRACKED_SUFFIXES:
                continue
            if path.name in EXCLUDED_NAMES or "__pycache__" in path.parts:
                continue
            yield path.relative_to(root).as_posix(), path


@dataclass
class TrustManifest:
    """台账：相对路径 → sha256。只存哈希，不存内容（内容进台账等于把配置抄一份）。"""

    entries: dict[str, str] = field(default_factory=dict)
    algorithm: str = "sha256"
    version: int = MANIFEST_VERSION
    created_at: str = ""
    root: str = ""

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "algorithm": self.algorithm,
            "created_at": self.created_at,
            "root": self.root,
            "entries": dict(sorted(self.entries.items())),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "TrustManifest":
        raw = data.get("entries") or {}
        entries = {str(k): str(v) for k, v in dict(raw).items()} if isinstance(raw, Mapping) else {}
        return cls(
            entries=entries,
            algorithm=str(data.get("algorithm") or "sha256"),
            version=int(data.get("version") or MANIFEST_VERSION),
            created_at=str(data.get("created_at") or ""),
            root=str(data.get("root") or ""),
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )

    @classmethod
    def load(cls, path: Path) -> "TrustManifest":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))


@dataclass
class TrustDiff:
    """台账 vs 现状。三类差异各自独立，**不合并成一个"有变化"**。"""

    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    #: 台账根与当前根不一致时的提示（换机器、挪目录都会触发）
    root_note: str = ""

    @property
    def clean(self) -> bool:
        return not (self.added or self.removed or self.modified)

    @property
    def counts(self) -> dict[str, int]:
        return {"added": len(self.added), "removed": len(self.removed), "modified": len(self.modified)}

    def describe(self) -> str:
        if self.clean:
            return "工具自身文件与台账一致"
        parts = []
        if self.modified:
            parts.append(f"修改 {len(self.modified)}")
        if self.added:
            parts.append(f"新增 {len(self.added)}")
        if self.removed:
            parts.append(f"缺失 {len(self.removed)}")
        return "工具自身文件已变更：" + "、".join(parts)


def build_manifest(
    root: Path,
    *,
    scopes: Sequence[str] | None = None,
    now: datetime | None = None,
) -> TrustManifest:
    """采集台账。``root`` 是安装根（源码树里就是仓库根）。"""
    root = Path(root).resolve()
    used = tuple(scopes) if scopes else DEFAULT_SCOPES
    entries = {rel: _sha256(path) for rel, path in _iter_files(root, used)}
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
    return TrustManifest(entries=entries, created_at=stamp, root=root.as_posix())


def verify_manifest(
    manifest: TrustManifest,
    root: Path,
    *,
    scopes: Sequence[str] | None = None,
) -> TrustDiff:
    """逐文件比对。**缺失与新增分开报** —— 规则文件被删和被加是完全不同的两件事。"""
    root = Path(root).resolve()
    diff = TrustDiff()

    if manifest.root and os.path.normcase(manifest.root) != os.path.normcase(root.as_posix()):
        diff.root_note = (
            f"台账记录的根是 {manifest.root!r}，当前是 {root.as_posix()!r}；"
            "换机器/挪目录后需要重新 accept"
        )

    used = tuple(scopes) if scopes else DEFAULT_SCOPES
    current = {rel: _sha256(path) for rel, path in _iter_files(root, used)}

    for rel, digest in sorted(current.items()):
        old = manifest.entries.get(rel)
        if old is None:
            diff.added.append(rel)
        elif old != digest:
            diff.modified.append(rel)
    for rel in sorted(manifest.entries):
        if rel not in current:
            diff.removed.append(rel)
    return diff


def manifest_path(root: Path, override: str | os.PathLike[str] | None = None) -> Path:
    """台账文件位置。默认 ``<root>/var/trust/tool-manifest.json``。"""
    if override:
        return Path(override).expanduser()
    return Path(root) / DEFAULT_MANIFEST_RELPATH
