"""注册表契约测试 —— 对应 docs/contract.md 第四节。

注册表是"新增检查项不改框架"的实现基础，它一旦坏了，
B 和 C 加的检查项就会莫名其妙不生效，所以这层必须锁死。
"""

from __future__ import annotations

import pytest

from intranet_inspection import registry as reg
from intranet_inspection.models import Evidence, Finding, Severity


@pytest.fixture(autouse=True)
def clean_registry():
    """每个用例前后恢复注册表，避免用例互相污染。"""
    backup = dict(reg._REGISTRY)
    reg._REGISTRY.clear()
    yield
    reg._REGISTRY.clear()
    reg._REGISTRY.update(backup)


def define(cid: str):
    class _Demo:
        id = cid
        requires: list[str] = []

        def run(self, ctx):
            return []

    return _Demo


class TestRegister:
    def test_register_returns_class(self):
        cls = define("demo_a")
        assert reg.register(cls) is cls
        assert reg.get("demo_a") is cls

    def test_register_works_as_decorator(self):
        @reg.register
        class Demo:
            id = "demo_dec"
            requires: list[str] = []

            def run(self, ctx):
                return []

        assert "demo_dec" in reg.ids()

    def test_missing_id_rejected(self):
        class NoId:
            pass

        with pytest.raises(ValueError, match="id"):
            reg.register(NoId)

    def test_duplicate_id_rejected(self):
        reg.register(define("dup"))
        with pytest.raises(ValueError, match="重复"):
            reg.register(define("dup"))

    def test_reregister_same_class_is_idempotent(self):
        """模块被重复 import 时不应报错。"""
        cls = define("same")
        reg.register(cls)
        reg.register(cls)
        assert reg.ids() == ["same"]


class TestQuery:
    def test_get_unknown_raises_keyerror(self):
        with pytest.raises(KeyError):
            reg.get("nope")

    def test_ids_sorted(self):
        for cid in ["c_rule", "a_rule", "b_rule"]:
            reg.register(define(cid))
        assert reg.ids() == ["a_rule", "b_rule", "c_rule"]

    def test_select_all_by_default(self):
        for cid in ["r1", "r2"]:
            reg.register(define(cid))
        assert len(reg.select()) == 2

    def test_select_enabled_filters(self):
        for cid in ["r1", "r2", "r3"]:
            reg.register(define(cid))
        chosen = reg.select(enabled=["r1", "r3"])
        assert sorted(c.id for c in chosen) == ["r1", "r3"]

    def test_select_disabled_filters(self):
        for cid in ["r1", "r2", "r3"]:
            reg.register(define(cid))
        chosen = reg.select(disabled=["r2"])
        assert sorted(c.id for c in chosen) == ["r1", "r3"]

    def test_select_enabled_and_disabled_combined(self):
        for cid in ["r1", "r2", "r3"]:
            reg.register(define(cid))
        chosen = reg.select(enabled=["r1", "r2"], disabled=["r2"])
        assert [c.id for c in chosen] == ["r1"]

    def test_empty_registry(self):
        assert reg.ids() == []
        assert reg.all_checkers() == []


class TestCheckerProtocol:
    def test_demo_class_satisfies_protocol(self):
        cls = define("proto")
        assert isinstance(cls(), reg.Checker)

    def test_missing_run_fails_protocol(self):
        class NoRun:
            id = "no_run"
            requires: list[str] = []

        assert not isinstance(NoRun(), reg.Checker)
