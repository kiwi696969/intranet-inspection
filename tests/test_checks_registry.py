"""注册表与包入口：自动发现、别名、规则装配一致性。

## 这组用例是补的一个真缺陷

契约 §四 承诺"加 ``@register`` 引擎自动发现"，但 ``checks/__init__.py`` 当时是空文件 ——
``inspect checkers`` 输出空列表、引擎按 ``rules[].checker`` 取类直接 ``KeyError``。
**原有 336 条用例全绿**，因为所有测试都写 ``from ...checks.log_rules import ...``，
显式导入绕过了包入口。所以这里第一条用例特意用**子进程**验证"冷启动"：
在本进程里 reload 是测不出来的（子模块已被缓存，``@register`` 不会重跑）。
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from intranet_inspection import registry
from intranet_inspection.checks import checker_ids, load_all

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_FILE = REPO_ROOT / "rules" / "builtin.yaml"

#: 契约 §六 归 B 的 5 个文件类检查项 + 已有的 6 个
EXPECTED_IDS = {
    "config_audit",
    "cron_scan",
    "file_integrity",
    "log_pattern",
    "passwd_audit",
    "perm_scan",
    "ssh_brute_force",
    "suid_scan",
    "web_injection",
    "web_login_bruteforce",
    "web_scan_detect",
}


def test_cold_start_in_subprocess_has_checkers():
    """新开一个解释器，只 import 包（不 import 任何子模块），registry 必须已非空。"""
    code = (
        "import intranet_inspection.checks\n"
        "from intranet_inspection import registry\n"
        "print(','.join(registry.ids()))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_subprocess_env(),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    found = set(result.stdout.strip().split(","))
    assert found == EXPECTED_IDS, f"冷启动注册到的 checker 不全：{sorted(EXPECTED_IDS - found)}"


def _subprocess_env() -> dict:
    """子进程环境：只留必需变量，并且**强制 UTF-8 输出**。

    Windows 控制台默认 GBK，``subprocess`` 按 UTF-8 解码会直接 UnicodeDecodeError ——
    和巡检本身无关，纯粹是抓输出时的编码坑，但会让这条用例变成假失败。
    """
    import os

    return {
        "PYTHONPATH": str(REPO_ROOT / "src"),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
    }


def test_load_all_is_idempotent():
    before = set(checker_ids())
    load_all()
    load_all()
    assert set(checker_ids()) == before


def test_expected_ids_present():
    assert set(checker_ids()) == EXPECTED_IDS


def test_every_checker_declares_id_requires_and_run():
    for cid in registry.ids():
        cls = registry.get(cid)
        assert cls.id == cid
        assert isinstance(cls.requires, list) and cls.requires, f"{cid} 缺 requires"
        assert callable(getattr(cls, "run", None)), f"{cid} 缺 run()"
        # 契约铁律：checker 只能通过 ctx.reader 取数，不能持有路径状态
        assert not hasattr(cls, "reader"), f"{cid} 不该自己保存 reader"


def test_alias_hash_check_resolves_to_file_integrity():
    """``rules/builtin.yaml`` 写的是 ``checker: hash_check``，实现类叫 file_integrity。"""
    assert registry.aliases() == {"hash_check": "file_integrity"}
    assert registry.get("hash_check") is registry.get("file_integrity")
    assert registry.has("hash_check")
    assert "hash_check" not in registry.ids()  # 别名不进清单，避免报告里出现两个名字


def test_select_accepts_alias():
    chosen = registry.select(enabled=["hash_check"])
    assert [c.id for c in chosen] == ["file_integrity"]
    # disabled 用别名也要真的把实现排除掉（否则配置里写 hash_check 停不掉它）
    rest = registry.select(disabled=["hash_check"])
    assert "file_integrity" not in {c.id for c in rest}
    assert len(rest) == len(EXPECTED_IDS) - 1


def test_register_rejects_duplicate_id():
    class Dup:
        id = "suid_scan"
        requires: list[str] = []

        def run(self, ctx):  # pragma: no cover - 不该被调用
            return []

    with pytest.raises(ValueError, match="重复"):
        registry.register(Dup)


def test_register_rejects_alias_collision():
    class Collide:
        id = "brand_new_checker"
        aliases = ("hash_check",)
        requires: list[str] = []

        def run(self, ctx):  # pragma: no cover
            return []

    with pytest.raises(ValueError, match="别名冲突"):
        registry.register(Collide)


def test_register_rejects_alias_equal_to_id():
    class SelfAlias:
        id = "self_alias_checker"
        aliases = ("self_alias_checker",)
        requires: list[str] = []

        def run(self, ctx):  # pragma: no cover
            return []

    with pytest.raises(ValueError, match="与 id 相同"):
        registry.register(SelfAlias)


# ---------------------------------------------------------------- 规则装配一致性


def _rules() -> list[dict]:
    data = yaml.safe_load(RULES_FILE.read_text(encoding="utf-8"))
    return data["rules"]


def test_every_rule_checker_is_resolvable():
    """规则里写的每个 ``checker:`` 都必须在注册表里 —— 这正是 hash_check 漏掉的那条。"""
    missing = sorted({r["checker"] for r in _rules() if not registry.has(r["checker"])})
    assert missing == [], f"规则引用了未注册的 checker：{missing}"


def test_rule_id_is_consistent_or_injected():
    """``rule_id`` 要么写在 yaml 里且与规则 id 一致，要么由引擎注入 —— 不能写错。

    契约演进过一轮：早期要求每条规则在 ``params.rule_id`` 里手抄一遍规则 id
    （容易漏、容易抄错），现在引擎在装配时强制注入（见 ``engine/params.py``：
    ``rule_id`` / ``level`` 属于 injected 键，不参与未知键校验）。
    两种都成立，但**写错必须失败** —— 写错会被下游静默丢弃，Finding 的身份就错了。
    """
    offenders = {}
    for rule in _rules():
        given = (rule.get("params") or {}).get("rule_id")
        if given is not None and given != rule["id"]:
            offenders[rule["id"]] = given
    assert offenders == {}, f"params.rule_id 与规则 id 不一致：{offenders}"


def test_engine_injects_rule_id_when_yaml_omits_it():
    """引擎注入那条路也要有人守：不能只有 yaml 侧一致、装配后却丢了身份。"""
    from intranet_inspection.config.rules import RuleDef  # noqa: F401  (类型对齐)
    from intranet_inspection.engine.params import instantiate

    for rule in _rules():
        if not rule.get("enabled", True):
            continue
        cls = registry.get(rule["checker"])
        params = _params_from_rule(rule, cls)
        if params is None:
            continue
        assert getattr(params, "rule_id", None) == rule["id"], (
            f"规则 {rule['id']} 装配后 params.rule_id 应为自身 id"
        )


def _params_from_rule(rule, cls):
    """借用引擎的装配入口；拿不到（如 checker 无 params）就跳过。"""
    from intranet_inspection.engine.params import instantiate

    from types import SimpleNamespace

    rule_def = SimpleNamespace(
        id=rule["id"],
        level=rule.get("level", "medium"),
        params=rule.get("params") or {},
        checker=rule["checker"],
    )
    try:
        return instantiate(rule_def, cls).params
    except Exception:  # pragma: no cover - 无 params 的 checker
        return None


def test_rule_id_is_accepted_by_params_dataclass():
    """引擎按 dataclass 字段注入，多写的键会被静默丢弃 —— 所以 dataclass 必须有 rule_id。"""
    import dataclasses

    for rule in _rules():
        cls = registry.get(rule["checker"])
        params_cls = _params_dataclass(cls)
        if params_cls is None:
            continue
        names = {f.name for f in dataclasses.fields(params_cls)}
        assert "rule_id" in names, f"{cls.__name__} 的 params 里没有 rule_id 字段（规则 {rule['id']} 会丢身份）"


def _params_dataclass(cls):
    """从 checker 的 ``__init__`` 签名反查 params 类型。

    注解普遍写成 ``XxxParams | None``，所以要先拆联合类型 —— 直接判断
    ``hasattr(注解, "__dataclass_fields__")`` 会永远为假，测试静默空转。
    """
    import dataclasses
    import inspect
    import typing

    try:
        hints = inspect.get_annotations(cls.__init__, eval_str=True)
    except Exception:  # pragma: no cover - 注解无法解析时跳过
        return None
    annotation = hints.get("params")
    for candidate in typing.get_args(annotation) or (annotation,):
        if dataclasses.is_dataclass(candidate):
            return candidate
    return None


def test_params_dataclass_lookup_actually_finds_classes():
    """先证明上面的反查不是空转：至少 5 个 checker 要被真的查到 params 类型。"""
    found = [registry.get(cid).__name__ for cid in registry.ids() if _params_dataclass(registry.get(cid))]
    assert len(found) >= 5, f"反查 params 类型失效，只找到 {found}"


def test_cli_checkers_lists_registered_checkers():
    """``inspect checkers`` 是引擎装配的入口，空列表等于整条链路没接上。"""
    code = "from intranet_inspection.cli import app\napp(['checkers'])\n"
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_subprocess_env(),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    out = result.stdout
    for cid in ("suid_scan", "perm_scan", "passwd_audit", "config_audit", "cron_scan"):
        assert cid in out, f"inspect checkers 没有输出 {cid}"
    assert "共 11 个检查项" in out


def test_no_rule_param_key_is_silently_dropped():
    """**每一条**规则的 params 键都必须是 checker 的 dataclass 字段。

    这类问题的隐蔽之处：引擎按 dataclass 字段注入，多写的键**不报错、直接丢**。
    于是配置看起来生效、实际用的是代码默认值。已经踩过两次：

    - `ignore_mtime`（file_integrity）—— A 的 verify_rules 抓到
    - `sudo_failure` 的 `threshold` 虽然字段存在，但被另一处 `if not group_by`
      短路掉，等于配置没生效（不是这次这条用例能覆盖的，见 log_rules 的回归用例）
    """
    import dataclasses

    offenders = {}
    for rule in _rules():
        cls = registry.get(rule["checker"])
        params_cls = _params_dataclass(cls)
        if params_cls is None:
            continue
        names = {f.name for f in dataclasses.fields(params_cls)}
        extra = sorted(set(rule.get("params") or {}) - names)
        if extra:
            offenders[rule["id"]] = extra

    assert offenders == {}, f"这些规则的 params 键会被静默丢弃：{offenders}"


def test_every_enabled_rule_points_at_a_callable_checker():
    """启用的规则必须真的能被实例化（不只是"注册表里有名字"）。"""
    for rule in _rules():
        if not rule.get("enabled", True):
            continue
        cls = registry.get(rule["checker"])
        instance = cls()  # 不带 params 也要能构造，默认值必须自洽
        assert callable(instance.run)


def test_compliance_yaml_covers_every_rule():
    """`rules/compliance.yaml` 必须覆盖全部规则、且条款标题齐全 —— **可执行闸门**。

    这条是 2026-11-13 那次事故的产物：主干里那份 `compliance.yaml` 从 M2 起一直是
    2311 B / 9 条映射 / `clauses` 只到 8.1.4.4 的旧副本，随 B 的包一次次被带回去，
    把 C 的 10046 B / 12 条 / 10 条款盖掉。症状只在 `check_compliance.py` 报缺时才可见，
    而那个工具当时没进 CI。

    归属：`builtin.yaml` 归 B、`compliance.yaml` 归 C（同目录、不同归属）。B 打包时
    **带 C 的正确版本**，而不是排除 —— 排除会让包跑不起来（CLI 与合规自检都要读它）。
    """
    import yaml

    compliance_file = REPO_ROOT / "rules" / "compliance.yaml"
    assert compliance_file.is_file(), "缺少 rules/compliance.yaml，包不完整"

    data = yaml.safe_load(compliance_file.read_text(encoding="utf-8"))
    clauses = data.get("clauses") or {}
    mapping = data.get("mapping") or {}

    rule_ids = {r["id"] for r in _rules()}
    missing = sorted(rule_ids - set(mapping))
    assert missing == [], f"这些规则没有等保映射（报告会落到「未映射」区）：{missing}"

    expected_clauses = {f"8.1.4.{i}" for i in range(1, 11)}
    missing_clauses = sorted(expected_clauses - set(clauses))
    assert missing_clauses == [], f"条款标题缺这些（矩阵里会显示 ? ）：{missing_clauses}"

    for cid, meta in clauses.items():
        assert (meta or {}).get("title"), f"条款 {cid} 缺 title"
