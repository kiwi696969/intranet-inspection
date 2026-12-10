"""验收自检脚本本身要可靠（M8）。

`scripts/acceptance.py` 是答辩时"当场跑一遍"的入口。它自己坏掉有两种表现：
**误报通过**（检查函数写错，永远 PASS）和**永远失败**（把"发现了高危"当成失败）。
两种都比没有脚本更糟，所以这里测的是**判定逻辑**，不是被测系统：

- 所有检查都 PASS → 退出码 0，输出里每行都是 PASS；
- 任何一项 FAIL → 退出码 1，并点名是哪一项；
- `--quick` 必须真的跳过 pytest（否则"快速模式"就没意义了）。
"""

from __future__ import annotations

import importlib.util
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load():
    import sys

    spec = importlib.util.spec_from_file_location("acceptance", ROOT / "scripts" / "acceptance.py")
    module = importlib.util.module_from_spec(spec)
    # 必须先登记进 sys.modules 再 exec：脚本里用了 @dataclass，
    # 而 dataclasses 会回头按 `cls.__module__` 去 sys.modules 里找模块。
    # 不登记的话执行到 @dataclass 就 AttributeError: 'NoneType' has no '__dict__'。
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _fake_result(code: int, stdout: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=code, stdout=stdout, stderr="")


def test_all_pass_exits_zero(monkeypatch, capsys):
    module = _load()
    monkeypatch.setattr(module, "check_rules", lambda: module.Check("规则", True, "12 条"))
    monkeypatch.setattr(module, "check_compliance", lambda: module.Check("等保", True, "12 映射"))
    monkeypatch.setattr(module, "check_end_to_end", lambda: module.Check("端到端", True, "11 条"))
    monkeypatch.setattr(module, "check_replay_parity", lambda: module.Check("回放", True, "一致"))
    monkeypatch.setattr(module, "check_snapshot_diff", lambda: module.Check("两轮差异", True, "不变 16"))
    monkeypatch.setattr(module, "check_package", lambda: module.Check("打包", True, "191 条目"))
    monkeypatch.setattr(module, "check_pytest", lambda: module.Check("用例", True, "1013 passed"))

    assert module.main([]) == 0
    out = capsys.readouterr().out
    assert "验收通过" in out
    assert "FAIL" not in out


def test_any_failure_exits_one_and_names_it(monkeypatch, capsys):
    module = _load()
    monkeypatch.setattr(module, "check_rules", lambda: module.Check("规则", True, "12 条"))
    monkeypatch.setattr(module, "check_compliance", lambda: module.Check("等保", True, "ok"))
    monkeypatch.setattr(module, "check_end_to_end", lambda: module.Check("端到端", False, "只出了 3 条"))
    monkeypatch.setattr(module, "check_replay_parity", lambda: module.Check("回放", True, "一致"))
    monkeypatch.setattr(module, "check_snapshot_diff", lambda: module.Check("两轮差异", True, "ok"))
    monkeypatch.setattr(module, "check_package", lambda: module.Check("打包", True, "ok"))
    monkeypatch.setattr(module, "check_pytest", lambda: module.Check("用例", True, "ok"))

    assert module.main([]) == 1
    out = capsys.readouterr().out
    assert "验收未通过" in out and "端到端" in out


def test_quick_mode_skips_pytest(monkeypatch):
    module = _load()
    called: list[str] = []

    def _mark(name, value=True):
        def _inner():
            called.append(name)
            return module.Check(name, value, "ok")

        return _inner

    for name in ("check_rules", "check_compliance", "check_end_to_end", "check_replay_parity",
                 "check_snapshot_diff", "check_package"):
        monkeypatch.setattr(module, name, _mark(name))
    monkeypatch.setattr(module, "check_pytest", _mark("pytest"))

    module.main(["--quick"])
    assert "pytest" not in called, "--quick 竟然跑了 pytest"


def test_pytest_check_reads_last_line(monkeypatch):
    """`check_pytest` 的详情取 pytest 输出的最后一行 —— 失败时要能看出红在哪。"""
    module = _load()
    monkeypatch.setattr(
        module,
        "_run",
        lambda *a, **k: _fake_result(1, "....F\n1 failed, 1012 passed in 3s\n"),
    )
    check = module.check_pytest()
    assert check.ok is False
    assert "1 failed" in check.detail


def test_rules_check_requires_twelve(monkeypatch):
    """12 条里少一条也要红 —— 只看退出码的话，"某条规则没注册上"会被漏掉。"""
    module = _load()
    monkeypatch.setattr(
        module, "_run", lambda *a, **k: _fake_result(0, "[ok] a\n[ok] b\n\n全部通过\n")
    )
    check = module.check_rules()
    assert check.ok is False and "2 条" in check.detail


def test_seventh_check_is_registered():
    """第 7 项必须在主流程里跑；只写函数不接进 `main()` 等于没加。

    2026-11-18 踩过一次：加了 `check_snapshot_diff` 却漏了打桩，交付包（无 `var/`）
    解包后这条用例才红 —— 本地有 `var/demo` 所以一直绿。
    """
    module = _load()
    assert hasattr(module, "check_snapshot_diff")

    called: list[str] = []

    def _stub(name):
        def _inner():
            called.append(name)
            return module.Check(name, True, "ok")

        return _inner

    import pytest as _pytest  # 局部导入：本文件其它用例用 monkeypatch，这里直接打桩

    original = {
        name: getattr(module, name)
        for name in ("check_pytest", "check_rules", "check_compliance",
                     "check_end_to_end", "check_replay_parity",
                     "check_snapshot_diff", "check_package")
    }
    try:
        for name in original:
            setattr(module, name, _stub(name))
        assert module.main([]) == 0
    finally:
        for name, func in original.items():
            setattr(module, name, func)

    assert "check_snapshot_diff" in called, "第 7 项没被 main() 调用"
