# -*- coding: utf-8 -*-
"""打 C 侧交付包（结构与 v4 一致：顶层 intranet-inspection/，不含 var/ 运行时产物）"""
import os, sys, zipfile, hashlib
from pathlib import Path

ROOT = Path(r"E:\WorkBuddy1\2026-11-04-19-48-12\intranet-inspection-v3")
OUT = ROOT / "dist" / "intranet-inspection-C-M3M5-v7.zip"

SKIP_DIRS = {
    "__pycache__", ".pytest_cache", ".pytest-tmp", ".git", ".mypy_cache",
    "runtime", "var", "dist", "node_modules", ".venv",
}
SKIP_FILES = {".DS_Store", "Thumbs.db", "resp.txt", "put_resp.txt", "put_resp2.txt"}
SKIP_SUFFIX = {".pyc", ".pyo"}

count = 0
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if name in SKIP_FILES or Path(name).suffix in SKIP_SUFFIX:
                continue
            full = Path(dirpath) / name
            rel = full.relative_to(ROOT)
            z.write(full, Path("intranet-inspection") / rel)
            count += 1

size = OUT.stat().st_size
md5 = hashlib.md5(OUT.read_bytes()).hexdigest()
print(f"entries={count} size={size} md5={md5}")
print("out:", OUT)
