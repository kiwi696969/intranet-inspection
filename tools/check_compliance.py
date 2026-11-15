#!/usr/bin/env python3
"""兼容壳：等保映射自检。**逻辑已移到** :mod:`intranet_inspection.cli_compliance`。

2026-11-13 起这里是薄壳，只做三件事：定位仓库根、把参数转给 ``run_check()``、按结果给退出码。
真正的校验规则、矩阵排版、错误文案都在包里 —— 因为它们要进 CI（``inspect compliance check``），
而 CI 跑的东西不能只存在于某人本地的 ``tools/`` 目录里。

用法（两种等价，第二种是 CI 用的）::

    python tools/check_compliance.py
    inspect compliance check

退出码：0 = 通过（可含 warning）；1 = 存在 error。
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def main(argv: list[str] | None = None) -> int:
    import argparse

    from intranet_inspection.cli_compliance import CLAUSE_COUNT, CLAUSE_PREFIX, run_check

    ap = argparse.ArgumentParser(description="等保映射自检（薄壳，逻辑在 cli_compliance）")
    ap.add_argument("--builtin", default=str(ROOT / "rules" / "builtin.yaml"))
    ap.add_argument("--compliance", default=str(ROOT / "rules" / "compliance.yaml"))
    ap.add_argument("--prefix", default=CLAUSE_PREFIX)
    ap.add_argument("--count", type=int, default=CLAUSE_COUNT)
    args = ap.parse_args(argv)

    result = run_check(
        Path(args.builtin), Path(args.compliance), prefix=args.prefix, count=args.count
    )

    if result.matrix_text:
        print()
        print(result.matrix_text)
        print(result.summary_line)
        if result.reserved_line:
            print(f"\n{result.reserved_line}")
        if result.uncovered:
            # 元组是 4 元 (条款号, 标题, 原因, 下一步) —— 与 `inspect compliance check` 的输出对齐。
            # 2026-11-14 修：这里原来按 3 元解包，`run_check()` 补了"下一步"字段之后，
            # 只要存在未覆盖控制点（本仓库常态是 6 个）就直接 ValueError 崩在薄壳里，
            # 而 CI 跑的是子命令那份、不经过这里，所以一直没被发现。
            print(f"\n本期未覆盖 {len(result.uncovered)} 个控制点（报告中逐条给出原因与下一步）：")
            for cid, title, reason, need in result.uncovered:
                print(f"  {cid} {title}")
                print(f"    原因：{reason}")
                print(f"    下一步：{need}")

    if result.warnings:
        print("\n[WARN]")
        for item in result.warnings:
            print("  -", item)
    if result.errors:
        print("\n[ERROR]")
        for item in result.errors:
            print("  -", item)
        print(f"\n自检未通过：{len(result.errors)} 个错误")
        return 1

    print("\n自检通过。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
