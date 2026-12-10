#!/usr/bin/env python3
"""M8 验收自检：一条命令跑完六项，给出 PASS/FAIL 表（交付与答辩用）。

## 为什么要有它

交付文档里的"已通过"有三种可能：真的通过了、上周通过了、写文档的人以为是通的。
这三种在纸面上长得一样。所以验收这件事不能靠人照着文档一条条敲 ——
要有一个**能重复跑、失败就非零退出**的入口，评审时当场跑一遍，比自己说十句都强。

## 六项检查（每项都对应验收原文里的某一句）

| # | 检查 | 对应验收 |
|---|---|---|
| 1 | 单元 / 集成用例全绿 | M1–M7 功能闭环 |
| 2 | 12 条规则全部装配成功、产出带 rule_id 的结论 | M3「一条构造的异常日志走完全链路」 |
| 3 | 等保映射 12 条 + 条款 8.1.4.1~10 齐全 | M6「合规矩阵」 |
| 4 | 端到端：造靶场 → 出报告，14 条告警（10/3/1/0）+ 2 项未判定 | M6「一条命令完成全流程」 |
| 5 | 快照回放与真机**逐条指纹一致** | M4/M5「可复盘」 |
| 6 | 打包产物：无编译产物、条目数符合预期 | M8「交付物」 |
| 7 | 两轮快照能对比，且「未判定」与「消失」分开 | FR-8.3（`inspect diff`）|

## 跑法

```bash
python scripts/acceptance.py            # 六项全跑（含 pytest，约 30 秒）
python scripts/acceptance.py --quick    # 跳过 pytest，只跑其余五项（约 8 秒）
```

退出码：0 = 全通过；1 = 有失败项（失败项会打印它的关键输出，不用再去翻日志）。
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

PYTHON = sys.executable


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


def _run(args: list[str], *, timeout: int = 300) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        args,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=timeout,
    )


# ----------------------------------------------------------------- 六项检查


def check_pytest() -> Check:
    result = _run([PYTHON, "-m", "pytest", "tests", "-q"])
    tail = (result.stdout or "").strip().splitlines()[-1] if result.stdout.strip() else "(无输出)"
    return Check("用例全绿", result.returncode == 0, tail)


def check_rules() -> Check:
    result = _run([PYTHON, "tools/verify_rules.py"])
    ok_lines = [line for line in result.stdout.splitlines() if line.startswith("[ok]")]
    failed = [line for line in result.stdout.splitlines() if "[FAIL]" in line or "[fail]" in line]
    detail = f"{len(ok_lines)} 条规则产出结论" + (f"；失败 {len(failed)} 条" if failed else "")
    return Check("12 条规则装配", result.returncode == 0 and len(ok_lines) == 12, detail)


def check_compliance() -> Check:
    result = _run([PYTHON, "tools/check_compliance.py"])
    summary = next(
        (line for line in result.stdout.splitlines() if line.startswith("规则 ")),
        "(未找到统计行)",
    )
    return Check("等保映射自检", result.returncode == 0, summary)


def check_end_to_end() -> Check:
    """造靶场 → 生成报告。数字与 docs 里写的必须一致，不一致就说明有一侧过期了。"""
    built = _run([PYTHON, "scripts/demo_site.py", "--tamper"])
    if built.returncode != 0:
        return Check("端到端巡检", False, f"靶场生成失败：{built.stderr.strip()[:120]}")

    config = ROOT / "var" / "demo" / "config.yaml"
    # 清理上一轮状态，保证这是"第一轮"的数字
    for junk in ("state", "alerts", "reports"):
        target = ROOT / "var" / "demo" / junk
        if target.exists():
            for item in sorted(target.rglob("*"), reverse=True):
                try:
                    item.unlink() if item.is_file() else item.rmdir()
                except OSError:
                    pass

    # `--no-fail-on-high`：报告默认"有高危就 exit 1"（给 cron 判活用，是对的），
    # 但验收这里要看的是"流程是否跑通、数字是否对"，不能把"发现了高危"当成失败。
    result = _run(
        [
            PYTHON, "-m", "intranet_inspection.cli", "report",
            "-c", str(config), "--dry-run", "--no-fail-on-high",
            # `--fresh`：2026-11-16 起 `inspect report` 默认**回放状态库里的快照**，
            # 不带它而库里没快照时会明确报错（这是刻意的：不允许"顺手跑一轮"）。
            # 验收要验的是"现场跑一轮能不能出正确数字"，所以必须带 --fresh。
            "--fresh",
        ]
    )
    text = result.stdout or ""
    line = next((item for item in text.splitlines() if "告警" in item and "条" in item), "")
    undetermined = next((item for item in text.splitlines() if "结论完整" in item), "")
    # 数字口径的历史（改这里前先看这段）：
    #   11 条（8/2/1）—— 2026-11-15 之前。当时 `extras["baseline_path"]` 没注入，
    #                    `file_integrity` 拿不到基线、恒 0 条，靶场那三处变更**一条都报不出来**。
    #   14 条（10/3/1）—— 2026-11-15 起。注入之后三处变更各出一条（改/删 high、增 medium），
    #                    这一项才第一次真的覆盖了"完整性检查"。
    # 所以这个数字变大**不是回归**，而是原来那 3 条被沉默掉了。文档里的对照表要一起改。
    ok = (
        result.returncode == 0
        and "14 条" in line
        and "high 10" in line
        and "结论完整" in undetermined
    )
    detail = " ".join(part.strip() for part in (line, undetermined) if part.strip()) or "(未找到统计行)"
    return Check("端到端巡检", ok, detail)


def check_replay_parity() -> Check:
    """快照回放与真机的结论必须**逐条指纹一致**（M4/M5「可复盘」的硬口径）。"""
    from intranet_inspection.config import load_config
    from intranet_inspection.engine import InspectionEngine, StateStore
    from intranet_inspection.reader import FileReader
    from intranet_inspection.reader.snapshot import SnapshotReader, create_snapshot

    config_path = ROOT / "var" / "demo" / "config.yaml"
    snapshot_dir = ROOT / "var" / "demo" / "acceptance-snapshot"
    if not config_path.is_file():
        return Check("回放一致性", False, "缺少 var/demo/config.yaml（先跑一次端到端）")

    cfg = load_config(str(config_path))
    paths = [c for source in cfg.app.targets.log_sources for c in source.candidates if Path(c).exists()]
    paths += [item for item in cfg.app.targets.baseline_paths if Path(item).exists()]
    if not paths:
        return Check("回放一致性", False, "配置里没有任何可采集的路径")

    if snapshot_dir.exists():
        for item in sorted(snapshot_dir.rglob("*"), reverse=True):
            item.unlink() if item.is_file() else item.rmdir()
    create_snapshot(FileReader(), paths, snapshot_dir)

    live = InspectionEngine(cfg, reader=FileReader(), state=StateStore(":memory:")).run()
    replay = InspectionEngine(cfg, reader=SnapshotReader(snapshot_dir), state=StateStore(":memory:")).run()

    def sig(result):
        return sorted((item.fingerprint, item.rule_id, str(item.subject), item.level.value) for item in result.findings)

    same = sig(live) == sig(replay)
    detail = f"真机 {len(live.findings)} 条 / 回放 {len(replay.findings)} 条，指纹{'一致' if same else '不一致'}"
    return Check("回放一致性", same, detail)


def check_snapshot_diff() -> Check:
    """FR-8.3：两轮快照要能对比，而且**「未判定」不能混进「消失」**。

    这一步依赖端到端那一步已经跑过一轮（状态库里至少 1 份快照），这里再补一轮凑够两轮。
    为什么不直接构造两份快照：这个脚本要验的是"用户照文档敲命令能不能得到结果"，
    构造出来的快照验不到 CLI 的取数与会话键。
    """
    config = ROOT / "var" / "demo" / "config.yaml"
    if not config.is_file():
        return Check("两轮差异", False, "缺少 var/demo/config.yaml（端到端那项没跑成？）")

    # 第二轮（第一轮由端到端那项产生）
    second = _run(
        [PYTHON, "-m", "intranet_inspection.cli", "report", "-c", str(config),
         "--dry-run", "--no-fail-on-high", "--fresh"]
    )
    if second.returncode != 0:
        return Check("两轮差异", False, f"补第二轮失败：{(second.stderr or second.stdout).strip()[:120]}")

    result = _run([PYTHON, "-m", "intranet_inspection.cli", "diff", "-c", str(config)])
    text = result.stdout or ""
    if result.returncode != 0:
        return Check("两轮差异", False, f"diff 退出码 {result.returncode}：{text.strip()[:120]}")

    # 断言三件事：四态都在、条数行可解析、"未判定不计入消失"的提示在场
    needed = ("新增", "消失（确认修复）", "等级变化", "未判定")
    missing = [word for word in needed if word not in text]
    if missing:
        return Check("两轮差异", False, f"输出缺分节：{missing}")

    counts = {}
    for line in text.splitlines():
        for name in ("新增", "消失（确认修复）", "等级变化", "未判定", "不变"):
            if line.startswith(f"| {name} |") or line.startswith(f"| **{name}** |"):
                digits = [ch for ch in line if ch.isdigit()]
                counts[name] = int("".join(digits) or 0)
    detail = "、".join(f"{k} {v}" for k, v in counts.items()) or "未解析到条数"
    # 两轮之间问题集合不应变化：如果出现"消失"，要么真修好了，要么把未判定错算成消失
    if counts.get("消失（确认修复）", 0) and not counts.get("未判定", 0):
        return Check("两轮差异", False, f"出现「消失」但「未判定」为 0，口径可疑：{detail}")
    return Check("两轮差异", True, detail)


def check_package() -> Check:
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "delivery.zip"
        result = _run([PYTHON, "scripts/package.py", "-o", str(output)])
        if result.returncode != 0:
            return Check("打包复检", False, (result.stderr or result.stdout).strip()[:160])
        with zipfile.ZipFile(output) as archive:
            names = archive.namelist()
        junk = [n for n in names if "__pycache__" in n or n.endswith((".pyc", ".pyo")) or "/build/lib/" in n]
        ok = not junk and len(names) > 150
        return Check("打包复检", ok, f"{len(names)} 条目、编译产物 {len(junk)} 个")


# --------------------------------------------------------------------- 入口


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="M8 验收自检（六项）")
    parser.add_argument("--quick", action="store_true", help="跳过 pytest（最快跑完其余五项）")
    args = parser.parse_args(argv)

    checks: list[Check] = []
    if not args.quick:
        checks.append(check_pytest())
    checks.append(check_rules())
    checks.append(check_compliance())
    checks.append(check_end_to_end())
    checks.append(check_replay_parity())
    checks.append(check_snapshot_diff())
    checks.append(check_package())

    width = max(len(item.name) for item in checks)
    print()
    print(f"{'检查项'.ljust(width)}  结果   关键数字 / 失败原因")
    print("-" * (width + 44))
    for item in checks:
        mark = "PASS" if item.ok else "FAIL"
        print(f"{item.name.ljust(width)}  {mark}   {item.detail}")

    failed = [item for item in checks if not item.ok]
    print()
    if failed:
        print(f"验收未通过：{len(failed)} 项失败 —— {', '.join(item.name for item in failed)}")
        return 1
    print(f"验收通过：{len(checks)} 项全部 PASS（本次跳过 pytest）" if args.quick else f"验收通过：{len(checks)} 项全部 PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
