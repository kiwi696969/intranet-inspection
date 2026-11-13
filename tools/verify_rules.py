"""规则装配实证：把 builtin.yaml 的 params 注入 checker，跑真实样本。

目的只有一个 —— 证明「yaml 里的键真的被 checker 接收了」。
键名写错时 dataclass 构造会丢弃它（或被 ** 直接顶回 TypeError），
规则静默退回代码默认值，配置等于没写。
"""

from __future__ import annotations

import sys
import typing
from dataclasses import fields, is_dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import importlib
import intranet_inspection.checks  # noqa: F401  包本身
from intranet_inspection import registry

# checks/__init__.py 不主动 import 子模块，冷启动时 registry 是空的。
# 引擎（M5）会做这一步扫描，此处等价实现，保证脚本与未来引擎行为一致。
for _mod in sorted((ROOT / "src" / "intranet_inspection" / "checks").glob("*.py")):
    if _mod.stem.startswith("_"):
        continue
    importlib.import_module(f"intranet_inspection.checks.{_mod.stem}")
from intranet_inspection.context import Context
from intranet_inspection.preprocess import Preprocessor
from intranet_inspection.reader import FileReader, LogSource

FIX = ROOT / "tests" / "fixtures" / "logs"


def ctx_for(fmt: str, name: str, fname: str) -> Context:
    source = LogSource(name=name, candidates=(str(FIX / fname),), fmt=fmt)
    events = list(Preprocessor().iter_events(FileReader(), source))
    return Context(reader=FileReader(), extras={"events": events})


def params_type(cls: type):
    hints = typing.get_type_hints(cls.__init__)
    for key, typ in hints.items():
        if key != "params":
            continue
        # 形如 `WebScanParams | None`，取非 None 的那一支
        for arg in typing.get_args(typ) or (typ,):
            if arg is not type(None):
                return arg
    return None


def main() -> int:
    rules = yaml.safe_load((ROOT / "rules" / "builtin.yaml").read_text(encoding="utf-8"))["rules"]
    print(f"规则 {len(rules)} 条\n")

    bad = 0
    for rule in rules:
        rid, checker_name = rule["id"], rule["checker"]
        try:
            cls = registry.get(checker_name)
        except KeyError:
            print(f"[--] {rid:<22} checker={checker_name}（未实现，跳过）")
            continue

        ptype = params_type(cls)
        accepted = {f.name for f in fields(ptype)} if is_dataclass(ptype) else set()
        given = dict(rule.get("params") or {})
        extra = sorted(set(given) - accepted)
        if extra:
            bad += 1
            print(f"[!!] {rid:<22} 以下键不被 {ptype.__name__} 接收，会被静默丢弃：{extra}")
        filtered = {k: v for k, v in given.items() if k in accepted}
        # 引擎在装配时强制注入 rule_id / level（见 engine/params.py），
        # 所以本工具也必须走同一条路，否则 `ssh_root_login` 这类共用 checker 的
        # 规则会拿不到自己的身份、回落成 `log_pattern` —— 那是工具失真，不是规则写错。
        #
        # **按字段过滤**，与引擎一致：不吃 `level` 的 checker（suid_scan / perm_scan /
        # passwd_audit / config_audit / cron_scan / file_integrity）要静默跳过这个键，
        # 不能硬塞进去 —— 硬塞就是 TypeError，而引擎那边根本不会发生。
        for key, value in {"rule_id": rid, "level": rule.get("level", "medium")}.items():
            if key in accepted:
                filtered[key] = value

        try:
            instance = cls(ptype(**filtered))
        except Exception as exc:  # noqa: BLE001
            bad += 1
            print(f"[!!] {rid:<22} 参数构造失败：{type(exc).__name__}: {exc}")
            continue

        src = filtered.get("source") or "auth"
        fmt = "nginx" if src == "nginx_access" else "syslog"
        fname = "nginx_access.log" if src == "nginx_access" else "auth_ubuntu24.log"
        if not (FIX / fname).exists():
            # 声明了期望值却没有样本 = 这条断言永远不执行，比不填更糟
            if rule.get("expect_hits") is not None:
                bad += 1
                print(f"[!!] {rid:<22} 声明了 expect_hits 但样本缺失（{fname}），断言无法执行")
            else:
                print(f"[ok] {rid:<22} 参数装配通过（无样本，未执行）")
            continue

        findings = instance.run(ctx_for(fmt, src, fname))
        ids = {f.rule_id for f in findings}
        mark = "[ok]" if (not findings or ids == {rule["id"]}) else "[!!]"
        if findings and ids != {rule["id"]}:
            bad += 1
        detail = f"命中 {len(findings)} 条，rule_id={sorted(ids) or '无'}"

        # `expect_hits` 只声明不校验的话，等于又一个"写了没人读"的死键。
        # 这里把它变成断言：条数对不上就红，和 rule_id 串味同等处理。
        expect = rule.get("expect_hits")
        if expect is not None and len(findings) != expect:
            mark = "[!!]"
            bad += 1
            detail += f"，期望 {expect} 条"

        print(f"{mark} {rid:<22} {detail}")

    print(f"\n{'全部通过' if bad == 0 else f'发现 {bad} 处问题'}")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
