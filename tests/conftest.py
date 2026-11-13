"""共享测试夹具。

FakeReader 让所有模块无需触碰真实文件即可测试 —— 这是铁律 1
（checker 只依赖 ctx.reader）带来的直接好处，也是 B 做快照回放
和 A 做增量巡检时的回归测试基础。
"""

from __future__ import annotations

import fnmatch
import textwrap
from pathlib import Path

import pytest

from intranet_inspection.context import Context, FileStat

#: 仓库根目录。测试里引用真实配置文件时用它，避免依赖 CWD。
REPO_ROOT = Path(__file__).resolve().parents[1]


class FakeReader:
    """内存文件系统，实现 Reader 协议。"""

    def __init__(self, files: dict[str, str], modes: dict[str, int] | None = None):
        self.files = dict(files)
        #: 路径 → 权限位。Windows 上 chmod 改不动 setuid 位，权限类 checker
        #: （suid_scan / perm_scan）只能靠夹具给定权限位来测。默认 0 = 未知，
        #: 与"Reader 没提供权限位"的语义一致 —— 要判定的用例必须显式传 mode。
        self.modes = dict(modes or {})
        self._counter = 0
        #: ``track_source`` 累积的覆盖情况（与 FileReader.coverage 对齐）
        self.coverage: list = []

    def exists(self, path: str) -> bool:
        if path in self.files:
            return True
        # 目录本身不在 files 里、但有子文件 → 视作存在（与真实文件系统一致）。
        # 否则 /etc/cron.d 这类"只作为容器出现"的目录会被判成不存在，
        # 目录类检查项一个文件都扫不到。
        prefix = path.rstrip("/") + "/"
        return any(p.startswith(prefix) for p in self.files)

    def stat(self, path: str) -> FileStat:
        """**稳定**的文件状态：同一个 path + 同一份内容，每次调用结果相同。

        早期实现每次 stat 都自增（mtime/inode 一直变），真实文件系统不会这样。
        增量巡检的签名就是 ``inode/size/mtime``，若测试替身每次都在变，
        "内容没变就复用上轮结论"这条逻辑在测试里永远走不通 —— 只能测出"没复用"。
        """
        if path not in self.files:
            raise FileNotFoundError(path)
        text = self.files[path]
        fingerprint = sum((index + 1) * ord(char) for index, char in enumerate(path))
        return FileStat(
            path=path,
            size=len(text.encode("utf-8")),
            mtime=float(fingerprint % 10_000),
            inode=fingerprint % 10_000,
            mode=self.modes.get(path, 0),
        )

    def read_text(self, path: str, encoding: str | None = None) -> str:
        return self.files[path]

    def read_bytes(self, path: str) -> bytes:
        """契约 v1.1 新增。FakeReader 只有文本，按 UTF-8 还原为字节。

        真实 FileReader 的 read_bytes 保持原始字节、不做换行归一化；
        这里没有编码层可模拟，所以直接用 UTF-8，够哈希类测试用。
        """
        return self.files[path].encode("utf-8")

    def iter_lines(self, path: str):
        for lineno, line in enumerate(self.files[path].splitlines(), start=1):
            yield lineno, line

    def glob(self, pattern: str) -> list[str]:
        return sorted(p for p in self.files if fnmatch.fnmatch(p, pattern))

    # -------------------------------------------------- 协议之外的实用方法
    def resolve_source(self, source):
        """按 candidates 顺序探测（契约 §5.3）。

        这两个方法不在 ``Reader`` 协议里，但 ``Preprocessor.iter_events`` 会调用
        ``reader.track_source()`` —— 这是 M4 接引擎时才暴露出来的隐性依赖：
        任何新 Reader 实现（含测试替身）都必须补上，否则预处理直接 AttributeError。
        已在 ``docs/a-delivery-m4.md`` 记为契约缺口，待 B 确认是否正式写进协议。
        """
        from intranet_inspection.reader.sources import (
            STATUS_MISSING,
            STATUS_OK,
            SourceCoverage,
            resolve_candidates,
        )

        path = resolve_candidates(source.candidates, self.exists)
        if path is None:
            return SourceCoverage(
                name=source.name, path=None, status=STATUS_MISSING, reason="候选路径均不存在"
            )
        return SourceCoverage(name=source.name, path=path, status=STATUS_OK)

    def track_source(self, source):
        coverage = self.resolve_source(source)
        self.coverage.append(coverage)
        return coverage


@pytest.fixture
def make_reader():
    return lambda files, modes=None: FakeReader(files, modes)


@pytest.fixture
def ctx(make_reader):
    return Context(reader=make_reader({}), dry_run=True)


@pytest.fixture
def config_factory(tmp_path):
    """在临时目录里造配置文件，返回其路径。

    配置层的测试不能复用仓库里的 ``config/example.yaml``：一边断言"第 26 行"
    一边让文件内容随开发变化，测试第二天就挂。这里每个用例自带一份最小配置。
    """

    def _make(text: str, *, name: str = "config.yaml", subdir: str = "") -> Path:
        path = tmp_path / subdir / name if subdir else tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
        return path

    return _make


# ---------------------------------------------------------------- 引擎测试构造器
def make_rule(
    rule_id: str,
    checker: str,
    *,
    level: str = "medium",
    params: dict | None = None,
    compliance: tuple[str, ...] = (),
    enabled: bool = True,
    level_declared: bool = False,
):
    """造一条规则定义。引擎测试不读 YAML：只验证引擎行为，不验证配置解析。"""
    from intranet_inspection.config.rules import RuleDef

    return RuleDef(
        id=rule_id,
        name=rule_id,
        level=level,
        checker=checker,
        params=dict(params or {}),
        enabled=enabled,
        compliance=compliance,
        level_declared=level_declared,
    )


def build_loaded(
    tmp_path: Path,
    *,
    log_sources: list[dict] | None = None,
    rules: list | None = None,
    digest: str = "testdigest",
    **engine_kwargs,
):
    """造一份已校验的配置（``LoadedConfig``）。

    直接构造 ``AppConfig`` 而不走 YAML：``candidates`` 必须是 POSIX 绝对路径
    （schema 校验），Windows 上的 ``tmp_path`` 是 ``C:\\...``，写进 YAML 会被拒。
    这也让引擎测试与配置解析解耦 —— 那边有 5 个专门的测试文件。
    """
    from intranet_inspection.config.loader import LoadedConfig
    from intranet_inspection.config.rules import RuleSet
    from intranet_inspection.config.schema import AppConfig

    engine = {"max_workers": 4, "task_timeout": 10, "incremental": True}
    engine.update(engine_kwargs.pop("engine", {}))
    alert = {"dedup_window_minutes": 60, "channels": []}
    alert.update(engine_kwargs.pop("alert", {}))

    raw = {
        "engine": engine,
        "targets": {"log_sources": log_sources or []},
        "alert": alert,
        "rules": {"files": [], "enabled": [], "disabled": [], "overrides": {}},
        "tool": {"dry_run": engine_kwargs.pop("dry_run", True)},
        "cache": {"db_path": str(tmp_path / "inspect.db")},
    }
    raw.update(engine_kwargs)
    app = AppConfig.model_validate(raw)
    rule_set = RuleSet(rules={rule.id: rule for rule in (rules or [])})
    return LoadedConfig(
        app=app,
        path=tmp_path / "config.yaml",
        base_dir=tmp_path,
        digest=digest,
        rules=rule_set,
    )


@pytest.fixture
def auth_log_text():
    """Ubuntu 24 的真实格式样本（ISO8601 高精度时间戳）。"""
    return (REPO_ROOT / "tests/fixtures/logs/auth_ubuntu24.log").read_text(encoding="utf-8")
