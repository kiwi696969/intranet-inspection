#!/usr/bin/env python3
"""跨组互检一键脚本：跑完 6 项检查，并把实测数字与文档对账。

## 为什么要有它

`scripts/acceptance.py` 是**内部**验收口径（打包、靶场、回放…），不跑
`doc_sections` / `trust verify` / `evaluate`，也不会拿实测数去比文档里写的数。
别的组来互检时，需要的是：一条命令、几分钟、一张能抄的 PASS/FAIL 表，
外加「文档里写的用例数、打包条目数、文档份数到底对不对」的机器结论。

## 跑法

```bash
python scripts/cross_review.py            # 全量：6 项 + 数字对账（含 pytest，约 1 分钟）
python scripts/cross_review.py --quick    # 跳过 pytest，测试数改用 --collect-only（约 20 秒）
```

退出码：0 = 全部 PASS；1 = 任一项 FAIL（失败项会附关键输出尾部，不用翻日志）。
只依赖标准库与仓库自身；不联网。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable


@dataclass
class Check:
    name: str
    ok: bool
    seconds: float
    detail: str


def _run(args: list[str], timeout: int = 600) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        args, cwd=ROOT, env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    )


def _tail(proc: subprocess.CompletedProcess, lines: int = 6) -> str:
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    kept = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return " | ".join(kept[-lines:])[:300]


# ------------------------------------------------------------------ 文本解析（单独测）

def parse_passed(text: str) -> int | None:
    match = re.search(r"(\d+) passed", text)
    return int(match.group(1)) if match else None


def parse_collected(text: str) -> int | None:
    match = re.search(r"(\d+) tests? collected", text)
    return int(match.group(1)) if match else None


def parse_package_entries(text: str) -> int | None:
    """从 acceptance 的输出里取「打包复检 PASS N 条目」。"""
    match = re.search(r"打包复检\s+PASS\s+(\d+)\s*条目", text)
    return int(match.group(1)) if match else None


def parse_readme_test_count(text: str) -> int | None:
    """README 顶部：`**N 用例通过**`。"""
    match = re.search(r"\*\*(\d+)\s*用例通过\*\*", text)
    return int(match.group(1)) if match else None


def parse_final_delivery(text: str) -> dict[str, int | None]:
    """`docs/b-final-delivery.md` 里的三处数字。"""
    passed = re.search(r"全量\s*\*\*(\d+)\s*passed", text)
    entries = re.search(r"打包复检\s+PASS\s+(\d+)\s*条目", text)
    return {
        "passed": int(passed.group(1)) if passed else None,
        "entries": int(entries.group(1)) if entries else None,
    }


def parse_b_readme(text: str) -> dict[str, int | None]:
    """`deliverables/B/README.md` 里的三处数字。"""
    passed = re.search(r"全量用例\s*\|\s*\*\*(\d+)\s*passed", text)
    entries = re.search(r"主干当前打包复检\s*(\d+)\s*条目", text)
    docs = re.search(r"`doc-sections\.json`\s*\|\s*(\d+)\s*份文档\s*/\s*(\d+)\s*节", text)
    return {
        "passed": int(passed.group(1)) if passed else None,
        "entries": int(entries.group(1)) if entries else None,
        "docs": int(docs.group(1)) if docs else None,
        "sections": int(docs.group(2)) if docs else None,
    }


def read_doc_snapshot(root: Path = ROOT) -> tuple[int, int]:
    """`docs/doc-sections.json` 的（文档数，章节数）；缺失返回 (0, 0)。"""
    path = root / "docs" / "doc-sections.json"
    if not path.is_file():
        return 0, 0
    data = json.loads(path.read_text(encoding="utf-8"))
    return len(data), sum(len(items) for items in data.values())


def reconcile(live: dict[str, int | None], root: Path = ROOT) -> list[tuple[str, bool, str]]:
    """把实测数字逐项与三份文档对照，返回 (项目, 是否一致, 说明)。"""
    readme = (root / "README.md").read_text(encoding="utf-8")
    final = (root / "docs" / "b-final-delivery.md").read_text(encoding="utf-8")
    b_readme = (root / "deliverables" / "B" / "README.md").read_text(encoding="utf-8")
    want_readme = parse_readme_test_count(readme)
    want_final = parse_final_delivery(final)
    want_b = parse_b_readme(b_readme)

    rows: list[tuple[str, bool, str]] = []

    def add(label: str, got: int | None, expect: int | None, where: str) -> None:
        ok = got is not None and expect is not None and got == expect
        rows.append((label, ok, f"实测 {got} / {where} {expect}"))

    add("测试用例数 vs README", live.get("passed"), want_readme, "README")
    add("测试用例数 vs b-final", live.get("passed"), want_final["passed"], "b-final")
    add("测试用例数 vs B/README", live.get("passed"), want_b["passed"], "B/README")
    add("打包条目 vs b-final", live.get("entries"), want_final["entries"], "b-final")
    add("打包条目 vs B/README", live.get("entries"), want_b["entries"], "B/README")
    add("文档份数 vs B/README", live.get("docs"), want_b["docs"], "B/README")
    add("章节数 vs B/README", live.get("sections"), want_b["sections"], "B/README")
    return rows


# ------------------------------------------------------------------ 六项检查

def _pytest(quick: bool) -> tuple[Check, int | None]:
    started = time.perf_counter()
    if quick:
        proc = _run([PY, "-m", "pytest", "--collect-only", "-q"], timeout=300)
        count = parse_collected(proc.stdout or "")
        return Check("pytest(collect)", proc.returncode == 0 and count is not None,
                     time.perf_counter() - started, f"{count} 条用例可收集"), count
    proc = _run([PY, "-m", "pytest", "-q"])
    passed = parse_passed(proc.stdout or "")
    ok = proc.returncode == 0 and passed is not None
    detail = f"{passed} passed" if ok else _tail(proc)
    return Check("pytest", ok, time.perf_counter() - started, detail), passed


def _doc_sections() -> Check:
    started = time.perf_counter()
    proc = _run([PY, "scripts/doc_sections.py"])
    docs, sections = read_doc_snapshot()
    ok = proc.returncode == 0
    detail = f"{docs} 份 / {sections} 节，章节只增不减" if ok else _tail(proc)
    return Check("doc_sections", ok, time.perf_counter() - started, detail)


def _acceptance() -> tuple[Check, int | None]:
    started = time.perf_counter()
    proc = _run([PY, "scripts/acceptance.py", "--quick"])
    entries = parse_package_entries(proc.stdout or "")
    ok = proc.returncode == 0 and "6 项全部 PASS" in (proc.stdout or "")
    detail = f"6/6 PASS；打包 {entries} 条目" if ok else _tail(proc)
    return Check("acceptance --quick", ok, time.perf_counter() - started, detail), entries


def _cli(args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return _run([PY, "-m", "intranet_inspection.cli", *args], timeout=timeout)


def _selfcheck() -> Check:
    started = time.perf_counter()
    proc = _cli(["selfcheck"])
    ok = proc.returncode == 0 and "自检通过" in (proc.stdout or "")
    return Check("selfcheck", ok, time.perf_counter() - started,
                 "6/6 PASS" if ok else _tail(proc))


def _trust() -> Check:
    started = time.perf_counter()
    proc = _cli(["trust", "verify", "--delivery"])
    ok = proc.returncode == 0
    detail = "工具自身文件与台账一致" if ok else _tail(proc, 8)
    return Check("trust verify --delivery", ok, time.perf_counter() - started, detail)


def _evaluate() -> Check:
    started = time.perf_counter()
    proc = _cli(["evaluate"])
    version = None
    try:
        version = json.loads(proc.stdout or "{}").get("version")
    except ValueError:
        version = None
    ok = proc.returncode == 0 and bool(version)
    return Check("evaluate", ok, time.perf_counter() - started,
                 f"{version}（合成样本，见 docs/review-guide.md 局限）" if ok else _tail(proc))


# ------------------------------------------------------------------ 入口

def run(quick: bool = False) -> tuple[list[Check], list[tuple[str, bool, str]]]:
    checks: list[Check] = []
    test_check, passed = _pytest(quick)
    checks.append(test_check)
    checks.append(_doc_sections())
    acc_check, entries = _acceptance()
    checks.append(acc_check)
    checks.append(_selfcheck())
    checks.append(_trust())
    checks.append(_evaluate())

    docs, sections = read_doc_snapshot()
    live = {"passed": passed, "entries": entries, "docs": docs, "sections": sections}
    rows = reconcile(live)
    all_ok = all(ok for _, ok, _ in rows)
    checks.append(Check("文档数字对账", all_ok, 0.0,
                        f"{sum(1 for _, ok, _ in rows if ok)}/{len(rows)} 项一致"))
    return checks, rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="跨组互检：6 项检查 + 文档数字对账")
    parser.add_argument("--quick", action="store_true", help="跳过 pytest（改用 --collect-only 计数）")
    args = parser.parse_args(argv)

    checks, rows = run(quick=args.quick)
    width = max(len(c.name) for c in checks) + 2
    print(f"\n{'检查项'.ljust(width)} 结果  耗时    关键输出")
    print("-" * 72)
    for c in checks:
        mark = "PASS" if c.ok else "FAIL"
        print(f"{c.name.ljust(width)} {mark}  {c.seconds:5.1f}s  {c.detail}")
    bad_rows = [r for r in rows if not r[1]]
    if bad_rows:
        print("\n数字对账不一致：")
        for label, _, detail in bad_rows:
            print(f"  - {label}：{detail}")
    failed = [c.name for c in checks if not c.ok]
    if failed:
        print(f"\n互检未通过：{len(failed)} 项失败（{'、'.join(failed)}）")
        return 1
    print("\n互检通过：6 项全部 PASS，文档数字一致")
    if args.quick:
        print("（--quick 模式未跑 pytest 本体；正式互检请去掉 --quick 跑全量）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
