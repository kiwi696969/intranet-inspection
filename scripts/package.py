#!/usr/bin/env python
"""打包成 zip，**按目录规则排除**，而不是靠"先记得删缓存"。

为什么单独写一个脚本（A 在 11-08 反馈 zip 里带了 `__pycache__` / `.pytest_cache`）：

- 本地清缓存依赖"每次都没忘"，一次忘就会在合并时误提交编译产物；
- 更麻烦的是这台机器上 `rm` 被包成了"移入回收站"，`find -exec rm -rf` 看着成功、
  实际目录还在，打包时照样被收进去。

所以改成**白名单式的打包**：遍历时先按规则排除，打完再复检一遍，发现垃圾直接非零退出。
打包失败比打进去一堆 `.pyc` 要好得多。

用法：
    python scripts/package.py                     # 输出到上级目录
    python scripts/package.py -o dist/v1.8.zip
"""

from __future__ import annotations

import argparse
import fnmatch
import sys
import zipfile
from pathlib import Path

#: 目录名命中即整棵剪掉
EXCLUDE_DIRS = {
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "htmlcov",
    ".git",
    ".idea",
    ".vscode",
    # `pip wheel` / `python -m build` 的产物。2026-11-14 踩过：验证 wheel 之后直接打包，
    # `build/lib/intranet_inspection/**` 整棵被收进去 —— 每个 .py 在包里出现两次，
    # 而且 `build/` 那份是**生成时的快照**，改完代码忘了清 build 就会打出一份自相矛盾的包。
    "build",
    "dist",
}

#: 文件名模式命中即排除
EXCLUDE_GLOBS = (
    "*.pyc",
    "*.pyo",
    "*.pyd",
    ".coverage",
    ".DS_Store",
    "*.egg-info",
)

#: 运行期产物目录（可能含真实主机数据，绝不能进交付包）
EXCLUDE_PATHS = (
    "var",
    "reports",
    "alerts",
    "snapshots",
    "tests/fixtures/logs/_generated",
    # 注意：`rules/compliance.yaml` **不在这里**。它是 C 独占的数据文件，但包必须能独立跑
    # （`check_compliance` 与 4 条 CLI 用例都要读它），排除掉会得到一棵跑不起来的树。
    # 正确处理是"带正确的版本"：本仓库现在就是 C 的 10046 B 版本，
    # 并由 `tests/test_checks_registry.py` 里的映射完整性用例守着，退化成旧副本会红。
    # 归属规则见 docs/b-delivery.md 4.19。
)


def _is_excluded(rel: Path) -> bool:
    parts = rel.parts
    if any(part in EXCLUDE_DIRS for part in parts[:-1]):
        return True
    if rel.name in EXCLUDE_DIRS:
        return True
    if any(fnmatch.fnmatch(rel.name, pattern) for pattern in EXCLUDE_GLOBS):
        return True
    posix = rel.as_posix()
    return any(posix == p or posix.startswith(p + "/") for p in EXCLUDE_PATHS)


def collect_files(root: Path) -> list[Path]:
    return sorted(
        path for path in root.rglob("*") if path.is_file() and not _is_excluded(path.relative_to(root))
    )


def build_zip(root: Path, output: Path) -> tuple[int, int]:
    files = collect_files(root)
    if not files:
        raise SystemExit(f"[package] {root} 下没有可打包的文件")

    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, arcname=str(Path(root.name) / path.relative_to(root)))

    # 复检：宁可打包失败，也不能把编译产物塞进交付包
    with zipfile.ZipFile(output) as archive:
        names = archive.namelist()
    junk = [
        n for n in names
        if "__pycache__" in n
        or ".pytest_cache" in n
        or n.endswith((".pyc", ".pyo"))
        # 构建产物：包内出现 `build/lib/...` 说明打进了一份过期的 src 副本
        or "/build/lib/" in n
        or n.startswith(f"{root.name}/build/")
    ]
    if junk:
        output.unlink(missing_ok=True)
        raise SystemExit(f"[package] 复检失败，包内仍有 {len(junk)} 个编译产物：{junk[:5]}")
    return len(names), output.stat().st_size


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="按排除规则打包交付 zip")
    parser.add_argument(
        "root",
        nargs="?",
        default=".",
        help="要打包的目录（默认当前目录，即 intranet-inspection/）",
    )
    parser.add_argument("-o", "--output", help="输出 zip 路径（默认 <上级目录>/<目录名>.zip）")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    output = (
        Path(args.output).expanduser().resolve()
        if args.output
        else root.parent / f"{root.name}.zip"
    )
    count, size = build_zip(root, output)
    print(f"[package] {output}｜{count} 个条目｜{size / 1024:.0f} KB｜无编译产物")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
