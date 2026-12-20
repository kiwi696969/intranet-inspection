"""打包脚本必须从结构上排除编译产物（A 于 11-08 反馈 zip 里带了 `__pycache__`）。

依赖"打包前记得删缓存"是不可靠的：这台机器上 `rm` 被包成了移入回收站，
`find -exec rm -rf` 看着成功、目录其实还在。所以改成按规则排除 + 打完复检。
"""

from __future__ import annotations

import importlib.util
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "package.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("package_script", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_tree(root: Path) -> None:
    (root / "src" / "pkg").mkdir(parents=True)
    (root / "src" / "pkg" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (root / "src" / "pkg" / "__pycache__").mkdir()
    (root / "src" / "pkg" / "__pycache__" / "mod.cpython-313.pyc").write_bytes(b"\x00")
    (root / ".pytest_cache" / "v").mkdir(parents=True)
    (root / ".pytest_cache" / "v" / "cache.json").write_text("{}", encoding="utf-8")
    (root / "var" / "baseline").mkdir(parents=True)
    (root / "var" / "baseline" / "baseline.json").write_text("{}", encoding="utf-8")
    (root / "tests" / "fixtures" / "logs" / "_generated").mkdir(parents=True)
    (root / "tests" / "fixtures" / "logs" / "_generated" / "huge.log").write_text("x\n", encoding="utf-8")
    (root / "tests" / "fixtures" / "logs" / "auth.log").write_text("line\n", encoding="utf-8")
    (root / "README.md").write_text("# r\n", encoding="utf-8")


def test_package_excludes_caches_and_runtime_artifacts(tmp_path):
    tree = tmp_path / "proj"
    _make_tree(tree)
    output = tmp_path / "out.zip"

    count, _size = _load_module().build_zip(tree, output)

    names = zipfile.ZipFile(output).namelist()
    assert "proj/src/pkg/mod.py" in names
    assert "proj/README.md" in names
    assert "proj/tests/fixtures/logs/auth.log" in names

    assert not any("__pycache__" in n for n in names)
    assert not any(".pytest_cache" in n for n in names)
    assert not any(n.endswith(".pyc") for n in names)
    # 运行期产物（含真实主机数据）绝不能进交付包
    assert not any(n.startswith("proj/var/") for n in names)
    assert not any("_generated" in n for n in names)
    assert count == len(names)


def test_package_reports_counts(tmp_path, capsys):
    tree = tmp_path / "proj"
    _make_tree(tree)
    exit_code = _load_module().main([str(tree), "-o", str(tmp_path / "o.zip")])
    assert exit_code == 0
    assert "无编译产物" in capsys.readouterr().out


def test_package_excludes_build_output(tmp_path):
    """`pip wheel` / `python -m build` 之后打包，不能把 `build/lib/**` 收进去。

    2026-11-14 实际踩过：验完 wheel 顺手打包，包内每个 `.py` 出现两次（`src/` 与 `build/lib/`），
    而 `build/lib/` 是生成那一刻的快照 —— 改完代码忘清 build，包里就是一份自相矛盾的副本。
    条目数从 173 涨到 249、体积从 573 KB 涨到 889 KB，肉眼完全看不出来。
    """
    tree = tmp_path / "proj"
    _make_tree(tree)
    (tree / "build" / "lib" / "pkg").mkdir(parents=True)
    (tree / "build" / "lib" / "pkg" / "mod.py").write_text("x = 0\n", encoding="utf-8")
    (tree / "dist").mkdir()
    (tree / "dist" / "proj-0.1.0.tar.gz").write_bytes(b"\x00")
    output = tmp_path / "out.zip"

    _load_module().build_zip(tree, output)

    names = zipfile.ZipFile(output).namelist()
    assert not any("/build/" in n for n in names)
    assert not any(n.startswith("proj/dist/") for n in names)
    assert "proj/src/pkg/mod.py" in names

