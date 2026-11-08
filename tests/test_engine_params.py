"""规则参数注入（契约 §5.2）。

核心断言只有一句：**配置里写错的键必须炸，而不是被静默忽略。**
这一类 bug 的症状是"阈值怎么调都没用"，在现场能查一整天。
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from tests.conftest import make_rule
from intranet_inspection.engine.errors import ParamError
from intranet_inspection.engine.params import build_params, instantiate, params_type


@dataclass
class ThresholdParams:
    rule_id: str = ""
    level: str = "low"
    threshold: int = 3


class ThresholdChecker:
    id = "threshold"
    requires: list[str] = []

    def __init__(self, params: ThresholdParams | None = None) -> None:
        self.params = params or ThresholdParams()

    def run(self, ctx):  # pragma: no cover - 本文件不执行 checker
        return []


class BareChecker:
    """不吃参数的 checker（``__init__`` 用 object 的）。"""

    id = "bare"

    def run(self, ctx):  # pragma: no cover
        return []


@dataclass
class StrictParams:
    depth: int


class StrictChecker:
    id = "strict"

    def __init__(self, params: StrictParams) -> None:
        self.params = params


class UntypedChecker:
    id = "untyped"

    def __init__(self, params) -> None:  # noqa: ANN001 - 故意不写注解
        self.params = params


class DictParamsChecker:
    id = "dictparams"

    def __init__(self, params: dict | None = None) -> None:
        self.params = params


# ---------------------------------------------------------------- 正常路径
def test_rule_params_become_dataclass():
    rule = make_rule("r1", "threshold", level="high", params={"threshold": 9})
    params = build_params(rule, ThresholdChecker)
    assert isinstance(params, ThresholdParams)
    assert params.threshold == 9


def test_rule_id_and_level_are_injected():
    """rule_id 由引擎注入，不靠人在 params 里手抄。

    一个 checker 会被多条规则复用（三条 log_pattern 共用 LogPattern），
    手抄 rule_id 迟早出现"告警归属到别的规则"。
    """
    rule = make_rule("sudo_failure", "threshold", level="low")
    params = build_params(rule, ThresholdChecker)
    assert params.rule_id == "sudo_failure"
    assert params.level == "low"


def test_injected_level_overrides_stale_param():
    rule = make_rule("r", "threshold", level="high", params={"level": "low"})
    assert build_params(rule, ThresholdChecker).level == "high"


def test_defaults_survive_when_rule_omits_them():
    params = build_params(make_rule("r", "threshold"), ThresholdChecker)
    assert params.threshold == 3


def test_checker_without_params_gets_none():
    assert params_type(BareChecker) is None
    assert build_params(make_rule("r", "bare"), BareChecker) is None


def test_instantiate_returns_checker():
    checker = instantiate(make_rule("r", "threshold"), ThresholdChecker)
    assert isinstance(checker, ThresholdChecker)
    assert checker.params.rule_id == "r"


# ---------------------------------------------------------------- 必须报错
def test_unknown_param_key_is_rejected():
    """``failed_atempts`` 少一个 t —— 若不报错，症状是"阈值怎么调都没用"。"""
    rule = make_rule("r", "threshold", params={"threshhold": 5})
    with pytest.raises(ParamError) as excinfo:
        build_params(rule, ThresholdChecker)
    message = str(excinfo.value)
    assert "threshhold" in message
    assert "threshold" in message  # 把可选键列出来，别让人猜


def test_params_on_bare_checker_is_rejected():
    rule = make_rule("r", "bare", params={"x": 1})
    with pytest.raises(ParamError, match="不接受参数"):
        build_params(rule, BareChecker)


def test_missing_required_param_names_the_key():
    with pytest.raises(ParamError) as excinfo:
        build_params(make_rule("r", "strict"), StrictChecker)
    assert "depth" in str(excinfo.value)


def test_untyped_init_is_rejected():
    with pytest.raises(ParamError, match="缺少类型标注"):
        build_params(make_rule("r", "untyped"), UntypedChecker)


def test_non_dataclass_params_type_is_rejected():
    with pytest.raises(ParamError, match="dataclass"):
        build_params(make_rule("r", "dictparams"), DictParamsChecker)


def test_error_carries_rule_and_checker_ids():
    with pytest.raises(ParamError) as excinfo:
        build_params(make_rule("bad_rule", "threshold", params={"nope": 1}), ThresholdChecker)
    assert excinfo.value.rule_id == "bad_rule"
    assert excinfo.value.checker_id == "threshold"
