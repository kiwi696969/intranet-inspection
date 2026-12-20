"""``file_integrity`` 的"沉默零条"守卫（FR-3.2 / FR-9.3）。

这个文件守的是一个**数字上对不上、但没人看得出来**的缺陷类型：

内置完整性规则曾经永远产出 0 条结论 —— 因为 ``rules/builtin.yaml`` 刻意没写
``params.roots``（清单属于站点配置），而引擎当时没把 ``targets.baseline_paths``
注入进来。报告上"0 条高危"和"文件一个都没动"长得一模一样，属于最危险的那类沉默。

所以这里的断言不是 ``expect_hits``（那是拿测试固化某个具体数字），而是：

    有基线、查得到文件时，命中数 **必须等于** 基线差异数。

这条等式一旦不成立，说明产出侧漏了、重了或者干脆没跑。它同时也能抓住另一种
反向缺陷：同一处差异产出两条 Finding（指纹相同），第一轮报告会把问题数翻倍，
第二轮又被冷静期一起抑制 —— 两轮数字互相矛盾，但都"看起来正常"。
"""

from __future__ import annotations

import os

from intranet_inspection.checks.baseline import (
    Baseline,
    DiffResult,
    build_baseline,
    diff_baseline,
)
from intranet_inspection.checks.file_integrity import FileIntegrity, FileIntegrityParams
from intranet_inspection.context import Context
from intranet_inspection.models import Severity
from intranet_inspection.reader import FileReader


def _write(path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return path


def _ctx(tmp_path, baseline=None, **extras):
    payload = dict(extras)
    if baseline is not None:
        payload["baseline"] = baseline
    return Context(reader=FileReader(root=tmp_path), extras=payload)


def _checker(**kwargs) -> FileIntegrity:
    # ignore_mtime 默认就是 False（规则里显式写的），本文件里统一关掉，
    # 免得 mtime 抖动干扰"命中数 = 差异数"这条等式；mtime 单独一条用例守。
    kwargs.setdefault("ignore_mtime", True)
    return FileIntegrity(FileIntegrityParams(**kwargs))


# ------------------------------------------------- 命中数 = 差异数


def test_hit_count_equals_diff_count(tmp_path):
    """三态各一处 → 三条结论。少一条意味着某类差异没被报出来。"""
    keep = _write(tmp_path / "etc" / "keep.conf", "k\n")
    gone = _write(tmp_path / "etc" / "gone.conf", "g\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    assert len(baseline) == 2

    keep.write_bytes(b"k-modified\n")
    gone.unlink()
    _write(tmp_path / "etc" / "brand_new.conf", "n\n")

    diff = diff_baseline(baseline, reader, ["etc"], ignore_mtime=True)
    findings = _checker(roots=["etc"]).run(_ctx(tmp_path, baseline))

    assert diff.total == 3
    assert len(findings) == diff.total
    assert {item.subject for item in findings} == {
        "etc/keep.conf",
        "etc/gone.conf",
        "etc/brand_new.conf",
    }


def test_zero_hits_means_zero_diff_not_zero_attempt(tmp_path):
    """0 条结论必须能反推到"确实比对过、确实没有差异"。"""
    _write(tmp_path / "etc" / "a.conf", "same\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])

    diff = diff_baseline(baseline, reader, ["etc"], ignore_mtime=True)
    findings = _checker(roots=["etc"]).run(_ctx(tmp_path, baseline))

    assert len(baseline) == 1, "基线是空的，这条用例就什么都证明不了"
    assert diff.total == 0 and diff.changed is False
    assert findings == []


def test_no_duplicate_findings_when_same_diff_emitted_twice(tmp_path):
    """产出侧有重复 → 指纹重复 → C 去重后数字自相矛盾。这里直接喂重复差异。"""
    _write(tmp_path / "etc" / "a.conf", "a\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])

    diff = DiffResult(
        modified=[("etc/a.conf", "old", "new"), ("etc/a.conf", "old", "new")],
        added=[("etc/b.conf", "d"), ("etc/b.conf", "d")],
    )
    findings = _checker(roots=["etc"]).findings_for(diff)

    assert len(findings) == 2, f"重复差异被折叠失败：{[f.subject for f in findings]}"
    keys = [(f.rule_id, f.subject, f.title, f.level) for f in findings]
    assert len(set(keys)) == len(keys)
    assert len({f.fingerprint for f in findings}) == len(findings)


def test_touched_reported_once_not_twice(tmp_path):
    """内容未变、只有 mtime 变 → 恰好一条 INFO。

    曾经这里被整段复制了一遍：同一条提示产出两条一模一样的 Finding。
    没有任何用例守 ``touched``，所以 900 条用例全绿也没发现。
    """
    target = _write(tmp_path / "etc" / "a.conf", "same\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])

    stat = target.stat()
    os.utime(target, (stat.st_atime, stat.st_mtime + 100))

    diff = diff_baseline(baseline, reader, ["etc"], ignore_mtime=False)
    findings = _checker(roots=["etc"], ignore_mtime=False).run(_ctx(tmp_path, baseline))

    assert len(diff.touched) == 1
    assert len(findings) == 1, f"同一条 mtime 提示产出了 {len(findings)} 条"
    assert findings[0].level is Severity.INFO
    # 只提示、不告警：HIGH 数量必须是 0，否则会淹没真篡改
    assert all(item.level is not Severity.HIGH for item in findings)


# --------------------------------------------- 引擎接线（待 A 注入后自动生效）


def test_baseline_paths_extra_drives_roots_fallback(tmp_path):
    """``params.roots`` 为空时，取 ``extras["baseline_paths"]``。

    内置规则不写 ``roots``，全部依赖这条兜底；它一断，规则就永远 0 条。
    """
    target = _write(tmp_path / "etc" / "passwd", "root:x:0:0\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    target.write_bytes(b"root:x:0:0\nbackdoor:x:0:0\n")

    checker = _checker(roots=[])
    assert checker.run(_ctx(tmp_path, baseline, baseline_paths=["etc"])) != []


def test_baseline_path_extra_loads_json(tmp_path):
    """``extras["baseline_path"]`` 指向落盘基线时能直接加载（A 的注入点）。"""
    target = _write(tmp_path / "etc" / "sshd_config", "PermitRootLogin no\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    stored = tmp_path / "baseline.json"
    baseline.save(str(stored))

    target.write_bytes(b"PermitRootLogin yes\n")

    findings = FileIntegrity(
        FileIntegrityParams(roots=["etc"], ignore_mtime=True)
    ).run(_ctx(tmp_path, baseline_path=str(stored)))
    assert len(findings) == 1
    assert findings[0].subject == "etc/sshd_config"


def test_loaded_baseline_and_inline_baseline_agree(tmp_path):
    """同一份基线，落盘读回与内存直传必须给出相同结论。

    否则"报告里的数字"会依赖它是从磁盘加载还是引擎顺手传进来的。
    """
    target = _write(tmp_path / "etc" / "a.conf", "v1\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc"])
    stored = tmp_path / "b.json"
    baseline.save(str(stored))

    target.write_bytes(b"v2\n")

    inline = _checker(roots=["etc"]).run(_ctx(tmp_path, baseline))
    loaded = _checker(roots=["etc"]).run(_ctx(tmp_path, baseline_path=str(stored)))

    assert [f.subject for f in inline] == [f.subject for f in loaded]
    assert [f.fingerprint for f in inline] == [f.fingerprint for f in loaded]


def test_missing_roots_still_reports_nothing_but_is_recorded(tmp_path):
    """查不到路径时 0 条是正常的，但基线必须把"缺了哪些根"记下来 —— 留痕靠它。"""
    _write(tmp_path / "etc" / "a.conf", "a\n")
    reader = FileReader(root=tmp_path)
    baseline = build_baseline(reader, ["etc", "not-there"])

    assert baseline.missing_roots == ["not-there"]
    roundtrip = Baseline.from_dict(baseline.to_dict())
    assert roundtrip.missing_roots == ["not-there"]
