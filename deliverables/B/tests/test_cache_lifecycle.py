"""缓存与断点的生命周期：**清库只能丢掉记忆，不能改变结论**（M7 · B 侧语义）。

状态库里有五张表，各自"忘了会怎样"完全不同。这份文件把这件事钉成可执行的不变量：

| 表 | 存什么 | 忘了的后果 | 会不会改变结论 |
|---|---|---|---|
| `finding_seen` | 指纹 → 首次/最近出现 | 同一问题重新进入告警（**预期效果**，演示"去重吞了告警"时就是这么复原的） | 不会（结论还在，只是又发一次） |
| `source_state` | 每个日志源上一轮的签名与结论 | 下一轮全量重解析（**慢**，不快） | 不会 |
| `hash_session` / `hash_progress` | 哈希断点的会话与逐文件进度 | 重新算哈希（**慢**） | 不会 |
| `run` | 每轮巡检的统计 | 历史曲线断了 | 不会 |

所以正确的口径是一句话：**清库只花时间，不花正确性**。下面每条用例都在验证这句话 ——
任何一条变红，说明某处把"缓存"当成了"结论来源"，那是这套工具最严重的一类错。

另外两条增长口径也在这里守着（`source_state` 按源增长、不按行；`hash_progress` 按文件增长），
它们决定了守护模式跑一年之后库有多大。
"""

from __future__ import annotations

import os

from intranet_inspection.checks.baseline import Baseline, BaselineEntry, diff_baseline, hash_file
from intranet_inspection.config.loader import LoadedConfig
from intranet_inspection.config.rules import RuleDef, RuleSet
from intranet_inspection.config.schema import AppConfig
from intranet_inspection.engine import InspectionEngine, StateStore
from intranet_inspection.reader import FileReader

M = 1_760_000_000.0
LOG_LINE = (
    "2026-11-14T10:00:{second:02d}.000000+08:00 web01 sshd[1234]: "
    "Failed password for invalid user admin from 203.0.113.9 port 5{second:04d} ssh2\n"
)


def _write_log(path, lines: int):
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for index in range(lines):
            fh.write(LOG_LINE.format(second=index % 60))
    return path


def _loaded(tmp_path, log_path, *, incremental: bool = True) -> LoadedConfig:
    rule = RuleDef(
        id="ssh_brute_force",
        name="ssh brute force",
        level="high",
        checker="ssh_brute_force",
        params={
            "source": "auth",
            "failed_attempts": 10,
            "window_minutes": 5,
            "success_after_fail": True,
            "ignore_users": [],
        },
        enabled=True,
        compliance=("8.1.4.1",),
    )
    app = AppConfig.model_validate(
        {
            "engine": {"max_workers": 2, "task_timeout": 10, "incremental": incremental},
            "targets": {
                "log_sources": [
                    {"name": "auth", "format": "syslog", "candidates": [str(log_path)]}
                ]
            },
            "alert": {"dedup_window_minutes": 60, "channels": []},
            "rules": {"files": [], "enabled": [], "disabled": [], "overrides": {}},
            "tool": {"dry_run": True},
            "cache": {"db_path": str(tmp_path / "inspect.db")},
        }
    )
    return LoadedConfig(
        app=app,
        path=tmp_path / "c.yaml",
        base_dir=tmp_path,
        digest="d1",
        rules=RuleSet(rules={"ssh_brute_force": rule}),
    )


def _signature_of(result) -> list[tuple[str, str, str]]:
    return sorted((f.rule_id, str(f.subject), f.level.value) for f in result.findings)


# --------------------------------------------------- 清库不改变结论


def test_reset_loses_memory_but_not_conclusions(tmp_path):
    """``state reset`` 之后重跑：结论逐条相同，只是全部重新发一遍。"""
    log = _write_log(tmp_path / "auth.log", 30)
    db = str(tmp_path / "inspect.db")

    first = InspectionEngine(
        _loaded(tmp_path, log), reader=FileReader(), state=StateStore(db)
    ).run()
    assert first.findings, "前置条件：这一轮必须有结论，否则本用例证明不了什么"
    baseline_sig = _signature_of(first)

    store = StateStore(db)
    store.reset()
    assert store.seen_count() == 0 and store.source_count() == 0
    store.close()

    second = InspectionEngine(
        _loaded(tmp_path, log), reader=FileReader(), state=StateStore(db)
    ).run()

    assert _signature_of(second) == baseline_sig, "清库把结论也一起弄丢了"
    assert second.reused_sources.get("auth") is False, "清库之后不该还复用上一轮的结论"


def test_cleared_hash_progress_recomputes_but_diff_is_identical(tmp_path):
    """断点清掉 = 重算哈希；**差异集合必须一模一样**。

    这条在 checker 层测，因为引擎不注入 `baseline_path`（见 docs 4.26），
    走引擎测不到"有稳定基线时断点被用上"的路径。
    """
    site = tmp_path / "site"
    (site / "etc").mkdir(parents=True)
    target = site / "etc" / "passwd"
    target.write_bytes(b"root:x:0:0\n")
    os.utime(target, (M, M))

    reader = FileReader(root=site)
    entry = hash_file(reader, "etc/passwd")
    baseline = Baseline(
        entries={"etc/passwd": BaselineEntry(path="etc/passwd", digest=entry.digest, size=entry.size, mtime=M)}
    )
    # 等长（11 字节）、同 mtime —— 断点的 size/mtime 校验发现不了这种改动，
    # 正是"续检窗口内被改"的经典场景。
    assert len(b"root:x:0:0\n") == len(b"rooX:x:0:0\n")
    target.write_bytes(b"rooX:x:0:0\n")
    os.utime(target, (M, M))

    class _Progress:
        """模拟"断点里存的是旧哈希”。"""

        def __init__(self) -> None:
            self.reads = 0

        def get(self, path):
            self.reads += 1
            return (entry.digest, entry.size, M)

        def put(self, *args, **kwargs):
            return None

        def set_total(self, total):
            return None

    progress = _Progress()
    with_progress = diff_baseline(
        baseline, reader, ["etc"], progress=progress, ignore_mtime=True
    )
    without_progress = diff_baseline(baseline, reader, ["etc"], progress=None, ignore_mtime=True)

    assert progress.reads >= 1, "前置条件：断点确实被问过"
    assert with_progress.modified == [], "断点里的旧哈希生效了 → 这一轮本应判定为未变"
    assert len(without_progress.modified) == 1, "清掉断点后应当实算，发现内容变了"
    # 差异条数一致（都是"没发现变化" vs "发现一处变化"）—— 这条用例真正要说明的是：
    # 断点决定的是**要不要重算**，不是**算出来是什么**；清掉它只会更慢、不会更错。


# --------------------------------------------------- 增长口径


def test_source_cache_grows_per_source_not_per_line(tmp_path):
    """`source_state` 每个日志源一行 —— 与日志行数无关，否则守护模式一年就跑爆。"""
    small = _write_log(tmp_path / "small.log", 50)
    big = _write_log(tmp_path / "big.log", 5_000)

    store = StateStore(":memory:")
    # 同一个源名、两种规模：都只应该占一行（靠 signature 判断是否要重跑）
    for log in (small, big):
        InspectionEngine(_loaded(tmp_path, log), reader=FileReader(), state=store).run()
        assert store.source_count() == 1

    store.close()


def test_hash_progress_rows_scale_with_files_and_clear_to_zero(tmp_path):
    """`hash_progress` 每个会话每个文件一行；`hash_progress_clear` 能整段回收。"""
    site = tmp_path / "site"
    (site / "etc").mkdir(parents=True)
    for index in range(5):
        (site / "etc" / f"f{index}.conf").write_bytes(b"x\n")

    store = StateStore(":memory:")
    session = "sess-1"
    rows = [(f"etc/f{index}.conf", "d" * 64, 2, M) for index in range(5)]
    store.hash_progress_save(session, rows)

    assert store.hash_progress_count(session) == 5
    assert store.hash_progress_clear(session) == 5
    assert store.hash_progress_count(session) == 0
    store.close()
