"""互检工具本身的行为：`scripts/cross_review.py` 的解析/对账，以及 `demo_site.py --tamper` 保留 state。

这些用例守两件在互检现场会翻车的事：

- `cross_review.py` 的数字对账必须**能报不一致**（全是恒真断言等于没有对账）；
- `demo_site.py --tamper` 必须保留 `state/` —— 它被 `rmtree` 清掉时 `diff` 会报
  「只有 1 份快照」，两轮对比演示当场断掉（2026-12-26 实测踩到，当天修）。
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def _load(name: str):
    modname = f"_script_{name}"
    spec = importlib.util.spec_from_file_location(modname, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[modname] = module  # dataclass 注解解析要求模块已登记
    spec.loader.exec_module(module)
    return module


def _fake_docs(root: Path, *, passed: int = 1375, entries: int = 368, docs: int = 20, sections: int = 576) -> None:
    (root / "docs").mkdir(parents=True)
    (root / "deliverables" / "B").mkdir(parents=True)
    (root / "README.md").write_text(f"> 当前状态：契约 **v1.7** · **{passed} 用例通过** · ...\n", encoding="utf-8")
    (root / "docs" / "b-final-delivery.md").write_text(
        f"> 全量 **{passed} passed / 1262 定义**（92 个测试文件）· 七项验收全 PASS\n"
        f"用例全绿      PASS   {passed} passed\n"
        f"打包复检      PASS   {entries} 条目、编译产物 0 个\n",
        encoding="utf-8",
    )
    (root / "deliverables" / "B" / "README.md").write_text(
        f"| 全量用例 | **{passed} passed / 1262 定义**（92 个测试文件） |\n"
        f"| 交付包 | 主干当前打包复检 {entries} 条目 |\n"
        f"| `doc-sections.json` | {docs} 份文档 / {sections} 节章节快照（`scripts/doc_sections.py` 的数据面） |\n",
        encoding="utf-8",
    )


def test_cross_review_parsers_read_documented_numbers():
    cr = _load("cross_review")

    assert cr.parse_readme_test_count("> 契约 **v1.7** · **1375 用例通过** · 三方") == 1375
    assert cr.parse_passed("1375 passed, 0 failed\n") == 1375
    assert cr.parse_collected("1375 tests collected in 2.75s") == 1375
    assert cr.parse_package_entries("打包复检      PASS   368 条目、编译产物 0 个") == 368
    final = cr.parse_final_delivery("全量 **1375 passed / 1262 定义**（92 个测试文件）· 七项验收全 PASS")
    assert final == {"passed": 1375, "entries": None}
    b = cr.parse_b_readme(
        "| 全量用例 | **1375 passed / 1262 定义**（92 个测试文件） |\n"
        "| 交付包 | 主干当前打包复检 368 条目 |\n"
        "| `doc-sections.json` | 20 份文档 / 576 节章节快照（`scripts/doc_sections.py` 的数据面） |\n"
    )
    assert b == {"passed": 1375, "entries": 368, "docs": 20, "sections": 576}


def test_cross_review_reconcile_passes_when_all_numbers_match(tmp_path):
    cr = _load("cross_review")
    _fake_docs(tmp_path)
    rows = cr.reconcile({"passed": 1375, "entries": 368, "docs": 20, "sections": 576}, root=tmp_path)
    assert rows and all(ok for _, ok, _ in rows)


def test_cross_review_reconcile_flags_stale_doc_number(tmp_path):
    cr = _load("cross_review")
    _fake_docs(tmp_path, passed=1375)
    rows = cr.reconcile({"passed": 1376, "entries": 368, "docs": 20, "sections": 576}, root=tmp_path)
    bad = [label for label, ok, _ in rows if not ok]
    assert bad == [
        "测试用例数 vs README",
        "测试用例数 vs b-final",
        "测试用例数 vs B/README",
    ]


def test_read_doc_snapshot_counts_docs_and_sections(tmp_path):
    cr = _load("cross_review")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "doc-sections.json").write_text(
        '{"docs/a.md": ["## 一", "## 二"], "docs/b.md": ["## 三"]}', encoding="utf-8"
    )
    assert cr.read_doc_snapshot(tmp_path) == (2, 3)
    assert cr.read_doc_snapshot(tmp_path / "missing") == (0, 0)


def test_demo_tamper_keeps_state_for_two_round_diff(tmp_path, capsys):
    demo = _load("demo_site")
    demo.DEMO = tmp_path / "demo"
    demo.TARGET = demo.DEMO / "target" / "etc"
    demo.LOGS = demo.DEMO / "logs"

    demo.build(tamper=False)
    state = demo.DEMO / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "inspect.db").write_bytes(b"first-round-snapshots")
    first_config = (demo.DEMO / "config.yaml").read_text(encoding="utf-8")

    demo.build(tamper=True)

    assert (state / "inspect.db").read_bytes() == b"first-round-snapshots"
    assert (demo.DEMO / "config.yaml").read_text(encoding="utf-8") == first_config
    assert (demo.TARGET / "cron.d" / "evil2").is_file()
    assert not (demo.TARGET / "crontab").exists()
    assert "AllowTcpForwarding yes" in (demo.TARGET / "ssh" / "sshd_config").read_text(encoding="utf-8")
    assert "已制造三处变更" in capsys.readouterr().out

    # 不带 --tamper 重新造站才清空整个 var/demo（上一轮的 state 一并清掉）
    demo.build(tamper=False)
    assert not state.exists()


def test_demo_tamper_still_rebuilds_baseline(tmp_path, capsys):
    demo = _load("demo_site")
    demo.DEMO = tmp_path / "demo"
    demo.TARGET = demo.DEMO / "target" / "etc"
    demo.LOGS = demo.DEMO / "logs"

    demo.build(tamper=False)
    baseline = demo.DEMO / "baseline" / "baseline.json"
    assert baseline.is_file()
    demo.build(tamper=True)
    assert baseline.is_file()
    assert "基线：" in capsys.readouterr().out


def test_adversarial_probes_registry_and_list(capsys):
    """对抗探针脚本：6 个探针注册齐全，--list 不碰仓库文件。"""
    mod = _load("adversarial_probes")
    assert len(mod.PROBES) == 6
    assert mod.main(["--list"]) == 0
    names = capsys.readouterr().out.split()
    assert "deleted_doc_section" in names
    assert "manifest_tampered" in names
