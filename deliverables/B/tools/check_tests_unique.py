"""检查 tests/ 下是否存在同名测试函数。

pytest 对同名函数**不报错**：后定义的覆盖前一个，前一个永不执行，而两个都「通过」。
本仓 v2.0 就踩到两次（`test_fingerprint_stability.py`、`test_checks_log_rules.py`
各有一整段被复制粘贴），表面上 336 条全绿，实际有 8 条用例从未运行。

用法：``python tools/check_tests_unique.py``，退出码 1 表示存在重复。
"""

from __future__ import annotations

import ast
import collections
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"


def collect(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_")
    ]


def main() -> int:
    problems: list[str] = []
    total = 0
    for path in sorted(TESTS.glob("test_*.py")):
        names = collect(path)
        total += len(names)
        dup = [name for name, count in collections.Counter(names).items() if count > 1]
        if dup:
            problems.append(f"{path.relative_to(ROOT)}：{dup}")

    print(f"扫描 {len(list(TESTS.glob('test_*.py')))} 个测试文件，{total} 个用例定义")
    if problems:
        print("\n发现同名测试函数（后者覆盖前者，前者永不执行）：")
        for item in problems:
            print(f"  - {item}")
        return 1
    print("无用例被同名覆盖。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
