"""引擎侧的**注入**：`Finding.host` 与 `extras["baseline_path"]`。

这两项是"契约定好了、引擎一直没接"的典型：字段在，消费侧也在等，
中间那一根线没人拉。它们的共同后果是**沉默**，而不是报错：

| 缺什么 | 现象 | 为什么危险 |
|---|---|---|
| `Finding.host` 不注入 | 每条结论都是 `localhost` | 邮件主题、syslog 报文、报告主机列全印它；host 还进指纹，多主机归集时**同一问题会互相吞**（漏报） |
| `extras["baseline_path"]` 不注入 | `file_integrity` 恒 0 条 | `0` 与"文件都没变"外观完全相同，等保 8.1.4.7 只能标"无法判定" |

本文件只用**引擎**测这两件事：checker 换成 spy，断言它收到的 ctx 与产出的 Finding。
这样测的是"注入这一根线"，不掺 checker 的判定逻辑 —— 那些有各自的文件。
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest

from tests.conftest import build_loaded, make_rule
from intranet_inspection.engine import InspectionEngine, StateStore
from intranet_inspection.models import Evidence, Finding, Severity


@dataclasses.dataclass
class _SpyParams:
    rule_id: str = "spy_rule"
    level: str | None = None
    subject: str = "同一条问题"


class _Spy:
    """记录引擎发来的 ctx.extras，并原样产出一条结论。"""

    id = "spy_rule"
    seen: list[dict[str, Any]] = []

    def __init__(self, params: _SpyParams | None = None) -> None:
        self.params = params or _SpyParams()

    def run(self, ctx) -> list[Finding]:
        type(self).seen.append(dict(ctx.extras))
        return [
            Finding(
                rule_id=self.params.rule_id,
                level=Severity.HIGH,
                title="spy",
                subject=self.params.subject,
                # 刻意**不填 host**：契约 §二 规定它由引擎注入，checker 自填属于越界
                evidence=Evidence(
                    locations=["/etc/passwd:1"],
                    raw_lines=["root:x:0:0"],
                    reproduce="echo spy",
                ),
            )
        ]


def _engine(tmp_path, host: str | None = None, *, baseline_paths: list[str] | None = None):
    targets: dict[str, Any] = {}
    if host is not None:
        targets["host"] = host
    if baseline_paths:
        targets["baseline_paths"] = baseline_paths

    loaded = build_loaded(
        tmp_path,
        rules=[make_rule("spy_rule", "spy_rule", level="high")],
        targets=targets,
    )
    _Spy.seen = []
    return InspectionEngine(
        loaded, reader=_NullReader(), state=StateStore(":memory:"), resolver=lambda _id: _Spy
    )


class _NullReader:
    """只有 §三 五个方法的 Reader：本文件不测读取，只要引擎跑得起来。"""

    is_replay = False

    def exists(self, path: str) -> bool:
        return False

    def stat(self, path: str):
        raise FileNotFoundError(path)

    def read_text(self, path: str, encoding: str | None = None) -> str:
        raise FileNotFoundError(path)

    def read_bytes(self, path: str) -> bytes:
        raise FileNotFoundError(path)

    def iter_lines(self, path: str):
        raise FileNotFoundError(path)

    def glob(self, pattern: str) -> list[str]:
        return []


# ---------------------------------------------------------------- host


def test_host_from_config_lands_on_findings(tmp_path):
    """`targets.host` 必须出现在每一条结论上 —— 这是报告的"受检主机"列。"""
    result = _engine(tmp_path, host="web-01").run()

    assert result.findings, "spy 应当产出一条结论"
    assert {f.host for f in result.findings} == {"web-01"}


def test_default_host_stays_localhost_when_unset(tmp_path):
    """没配 `targets.host` 时保持 `localhost`，不编一个主机名出来。"""
    result = _engine(tmp_path, host=None).run()

    assert {f.host for f in result.findings} == {"localhost"}


def test_same_problem_on_two_hosts_gets_two_fingerprints(tmp_path):
    """**多主机不互相吞**：同 rule / subject / 证据，只有 host 不同 → 指纹必须不同。

    这条是 host 进指纹的全部意义。反例很好构造：把 host 从 payload 里去掉，
    两台机器上的同一个问题指纹完全相同，第二轮起第二台被当成重复静默掉 ——
    而报告上"没有新增告警"看起来一切正常。
    """
    one = _engine(tmp_path, host="web-01").run().findings[0]
    two = _engine(tmp_path, host="web-02").run().findings[0]

    assert one.fingerprint != two.fingerprint
    # 除 host 之外完全相同，才能说明"差异只来自 host"这一维
    assert (one.rule_id, one.subject) == (two.rule_id, two.subject)


# ---------------------------------------------------------------- baseline_path


def test_baseline_path_is_injected_when_file_exists(tmp_path):
    """`var/baseline/baseline.json` 存在时必须注入 —— 否则 `file_integrity` 只能自比。"""
    stored = tmp_path / "var" / "baseline" / "baseline.json"
    stored.parent.mkdir(parents=True)
    stored.write_text(json.dumps({"entries": [], "algorithm": "sha256"}), encoding="utf-8")

    _engine(tmp_path, baseline_paths=[str(tmp_path / "etc")]).run()

    assert _Spy.seen, "spy 必须被调用过，否则这条用例什么也没证明"
    assert _Spy.seen[0]["baseline_path"] == str(stored)


def test_baseline_path_is_injected_from_parent_var_dir(tmp_path):
    """示例配置的布局是 `var/` 在配置目录的**上一级**（`db_path: ../var/...`）。

    两种布局都得认，否则"仓库自带配置 + `inspect baseline accept` 建出来的基线"
    在 `run` 里读不到 —— 而 accept 与 run 的默认路径明明是同一个常量。
    """
    base = tmp_path / "config"
    base.mkdir()
    stored = tmp_path / "var" / "baseline" / "baseline.json"
    stored.parent.mkdir(parents=True)
    stored.write_text(json.dumps({"entries": [], "algorithm": "sha256"}), encoding="utf-8")

    loaded = build_loaded(
        base,
        rules=[make_rule("spy_rule", "spy_rule", level="high")],
        targets={"baseline_paths": [str(tmp_path / "etc")]},
    )
    _Spy.seen = []
    InspectionEngine(
        loaded, reader=_NullReader(), state=StateStore(":memory:"), resolver=lambda _id: _Spy
    ).run()

    assert _Spy.seen[0]["baseline_path"] == str(stored)


def test_missing_baseline_is_announced_not_silent(tmp_path):
    """没有基线文件时**必须说出来**。

    这是本文件最重要的一条。不注入 baseline_path 的后果是 `file_integrity` 现场自比、
    恒 0 条；如果引擎连一句 warning 都不记，那一轮报告上"关键文件完整性：0 条"
    与"文件全都没被改过"完全同形 —— 正是契约 §5.4 要防的那类沉默。
    """
    result = _engine(tmp_path, baseline_paths=[str(tmp_path / "etc")]).run()

    assert any("基线" in line for line in result.warnings), result.warnings


def test_no_baseline_warning_when_no_baseline_paths_configured(tmp_path):
    """没配 `baseline_paths` 是"这台机器不做完整性检查"，不是缺陷，不该刷 warning。

    warning 的价值来自稀缺：什么都提醒，等于什么都不提醒。
    """
    result = _engine(tmp_path, baseline_paths=None).run()

    assert not any("基线" in line for line in result.warnings), result.warnings


def test_baseline_path_absent_from_extras_when_not_found(tmp_path):
    """找不到时注入 `None`，**不要编一个路径**让 checker 去撞 ``FileNotFoundError``。"""
    _engine(tmp_path, baseline_paths=[str(tmp_path / "etc")]).run()

    assert _Spy.seen[0]["baseline_path"] is None


@pytest.mark.parametrize("configured_host", ["web-01", ""])
def test_extras_always_carries_the_same_keys(tmp_path, configured_host):
    """`extras` 的键集合必须稳定 —— checker 用 `extras["x"]` 直接取。

    取不到时的 `KeyError` 会被引擎按"任务失败"处理，于是整条规则**静默变成 0 条**，
    而这与"没命中"同形。宁可值是 None，也不要键不存在。
    """
    _engine(tmp_path, host=configured_host or None).run()

    extras = _Spy.seen[0]
    for key in ("baseline_path", "baseline_paths", "whitelist", "events_by_source", "run_id"):
        assert key in extras, f"extras 缺 {key}"
