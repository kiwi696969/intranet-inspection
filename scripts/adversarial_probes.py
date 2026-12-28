#!/usr/bin/env python3
"""对抗探针：验证「该红的时候真的会红」。

## 为什么要有它

一份全绿的验收表证明不了防线存在 —— 恒真的检查、被关掉的闸、失效的哈希，
在「跑通」时看起来一模一样。互检时真正有说服力的是：**故意破坏，看它报不报**。

六个探针（与 `docs/review-guide.md` 第 7 节一一对应）：

| 探针 | 故意做什么 | 期望 |
|---|---|---|
| 删文档小节 | 删 `docs/contract.md` 一个 `## ` 标题 | `doc_sections.py` 退出 1，列出被删章节 |
| 改交付文件 | 往 `README.md` 追加一行 | `inspect trust verify --delivery` 退出 2，报 modified |
| 规则名写错 | `inspect run --only no_such_rule` | 退出 2，「规则 ID 不存在」 |
| 盲测文件坏 | `inspect evaluate --dataset nope.json` | 退出 1，「无法读取标注样本」 |
| 篡改台账 | 把台账里一个哈希改成 64 个 0 | `trust verify --delivery` 退出 2，指出该文件 |
| 只读看板写处置 | 不开 `--review` 直接 POST `/api/reviews` | HTTP 403 |

所有改动都会在 `finally` 里**逐字节还原**；`var/demo` 若不存在会先跑
`scripts/demo_site.py`（`var/` 本就在 `.gitignore` 里）。

## 跑法

```bash
python scripts/adversarial_probes.py        # 跑全部，退出码 0=全部会红
python scripts/adversarial_probes.py --list # 只列探针
```
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable


@dataclass
class ProbeResult:
    name: str
    ok: bool
    detail: str
    skipped: bool = False


def _run(args: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        args, cwd=ROOT, env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    )


def _cli(*args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    return _run([PY, "-m", "intranet_inspection.cli", *args], timeout=timeout)


def _out(proc: subprocess.CompletedProcess) -> str:
    return (proc.stdout or "") + "\n" + (proc.stderr or "")


def _demo_config() -> Path:
    """`var/demo/config.yaml`；没有就先造一个（只写 var/，不入库）。"""
    config = ROOT / "var" / "demo" / "config.yaml"
    if not config.is_file():
        _run([PY, "scripts/demo_site.py"], timeout=120)
    return config


def probe_deleted_doc_section() -> ProbeResult:
    """删一节文档 → doc_sections 必须红。"""
    path = ROOT / "docs" / "contract.md"
    original = path.read_bytes()
    try:
        text = original.decode("utf-8")
        lines = text.splitlines(keepends=True)
        victim = next((ln for ln in lines if ln.startswith("## ")), None)
        if victim is None:
            return ProbeResult("删文档小节", False, "docs/contract.md 里找不到 '## ' 标题")
        kept = [ln for ln in lines if ln is not victim]
        path.write_text("".join(kept), encoding="utf-8", newline="\n")
        proc = _run([PY, "scripts/doc_sections.py"])
        out = _out(proc)
        ok = proc.returncode == 1 and "缺失" in out and victim.strip()[:12] in out
        detail = f"退出码 {proc.returncode}，报出被删章节「{victim.strip()[:24]}」" if ok else out[-200:]
        return ProbeResult("删文档小节", ok, detail)
    finally:
        path.write_bytes(original)


def probe_delivery_file_changed() -> ProbeResult:
    """往 README 追加一行 → delivery trust verify 必须红（退出 2）。"""
    path = ROOT / "README.md"
    original = path.read_bytes()
    try:
        path.write_bytes(original + b"\n<!-- adversarial probe -->\n")
        proc = _cli("trust", "verify", "--delivery")
        out = _out(proc)
        ok = proc.returncode == 2 and "README.md" in out
        detail = "退出码 2，列出 modified：README.md" if ok else f"退出码 {proc.returncode}：{out[-200:]}"
        return ProbeResult("改交付文件", ok, detail)
    finally:
        path.write_bytes(original)


def probe_bad_rule_id() -> ProbeResult:
    """写错规则名 → 退出 2 并列出可用规则（不能悄悄全跑）。"""
    proc = _cli("run", "-c", str(_demo_config()), "--only", "no_such_rule")
    out = _out(proc)
    ok = proc.returncode == 2 and "规则 ID 不存在" in out
    detail = "退出码 2，「规则 ID 不存在」并列 12 条可用规则" if ok else f"退出码 {proc.returncode}：{out[-200:]}"
    return ProbeResult("规则名写错", ok, detail)


def probe_bad_dataset() -> ProbeResult:
    """盲测文件不存在 → 退出 1（不能当成 0 例通过）。"""
    proc = _cli("evaluate", "--dataset", "nope.json")
    out = _out(proc)
    ok = proc.returncode == 1 and "无法读取标注样本" in out
    detail = "退出码 1，「无法读取标注样本」" if ok else f"退出码 {proc.returncode}：{out[-200:]}"
    return ProbeResult("盲测文件坏", ok, detail)


def probe_manifest_tampered() -> ProbeResult:
    """改台账里某个哈希 → verify 必须指出这个文件（哈希真的参与了比较）。"""
    path = ROOT / "var" / "trust" / "delivery-manifest.json"
    original = path.read_bytes()
    try:
        data = json.loads(original.decode("utf-8"))
        target = "docs/contract.md"
        if target not in data.get("entries", {}):
            return ProbeResult("篡改台账", False, f"台账里没有 {target}")
        data["entries"][target] = "0" * 64
        path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        proc = _cli("trust", "verify", "--delivery")
        out = _out(proc)
        ok = proc.returncode == 2 and target in out
        detail = f"退出码 2，指出 {target} 与台账不符" if ok else f"退出码 {proc.returncode}：{out[-200:]}"
        return ProbeResult("篡改台账", ok, detail)
    finally:
        path.write_bytes(original)


def probe_readonly_web() -> ProbeResult:
    """只读看板（未开 --review）→ POST /api/reviews 必须 403。"""
    try:
        from fastapi.testclient import TestClient

        from intranet_inspection.config.loader import load_config
        from intranet_inspection.web import create_app
    except ImportError:
        return ProbeResult("只读看板写处置", True, "缺少 web 依赖（pip install '.[web]'）", skipped=True)
    loaded = load_config(str(_demo_config()))
    body = {
        "fingerprint": "probe-fp", "run_id": "probe-run", "state": "working",
        "note": "probe", "version": 0, "operator": "",
    }
    headers = {"Origin": "http://127.0.0.1", "X-Inspect-Review": "1"}
    with TestClient(create_app(loaded), base_url="http://127.0.0.1") as client:
        response = client.post("/api/reviews", json=body, headers=headers)
    ok = response.status_code == 403
    detail = "HTTP 403（只读模式拒绝写入）" if ok else f"HTTP {response.status_code}：{response.text[:120]}"
    return ProbeResult("只读看板写处置", ok, detail)


PROBES = (
    probe_deleted_doc_section,
    probe_delivery_file_changed,
    probe_bad_rule_id,
    probe_bad_dataset,
    probe_manifest_tampered,
    probe_readonly_web,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="对抗探针：故意破坏，确认该红的会红")
    parser.add_argument("--list", action="store_true", help="列出探针名后退出")
    args = parser.parse_args(argv)

    if args.list:
        for probe in PROBES:
            print(probe.__name__.removeprefix("probe_"))
        return 0

    results = [probe() for probe in PROBES]
    width = max(len(r.name) for r in results) + 2
    print(f"\n{'探针'.ljust(width)} 结果  说明")
    print("-" * 72)
    for r in results:
        mark = "SKIP" if r.skipped else ("PASS" if r.ok else "FAIL")
        print(f"{r.name.ljust(width)} {mark}  {r.detail}")
    failed = [r for r in results if not r.ok and not r.skipped]
    if failed:
        print(f"\n对抗探针未通过：{len(failed)} 项没有按预期变红")
        return 1
    ran = sum(1 for r in results if not r.skipped)
    print(f"\n对抗探针通过：{ran} 项全部按预期变红（所有改动已逐字节还原）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
