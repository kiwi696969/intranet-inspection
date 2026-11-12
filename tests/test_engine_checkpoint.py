"""断点续检（FR-9.3）。

断点续检最容易写错的地方不是"记住进度"，而是**记错了还照用**：
把上次算出的哈希当成这次的结果，攻击者只要在中断窗口里改文件，
续检就会报"与基线一致"——这是漏报，不是性能问题。

所以这里除了测"续上了"，还专门测两条防错线：
1. 会话键不含基线/配置指纹（改判据不该白扔哈希），但**含** roots/算法/主机；
2. 命中前必须用 stat 复核，size 或 mtime 一变就重算。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import pytest

from intranet_inspection.checks import baseline as baseline_mod
from intranet_inspection.engine import InspectionEngine, StateStore
from intranet_inspection.engine.checkpoint import (
    HashCheckpoint,
    prune_sessions,
    session_key,
)
from intranet_inspection.reader import FileReader
from tests.conftest import build_loaded, make_rule


@pytest.fixture
def store():
    instance = StateStore(":memory:")
    yield instance
    instance.close()


# ---------------------------------------------------------------- 会话键
def test_session_key_is_order_insensitive():
    """roots 顺序换了还是同一个任务 —— 配置里调换两行不该让进度作废。"""
    a = session_key(roots=["/etc", "/usr/bin"], algorithm="sha256", host="h1")
    b = session_key(roots=["/usr/bin", "/etc"], algorithm="sha256", host="h1")
    assert a == b


@pytest.mark.parametrize(
    "kwargs",
    [
        {"roots": ["/etc"], "algorithm": "sha1", "host": "h1"},
        {"roots": ["/etc"], "algorithm": "sha256", "host": "h2"},
        {"roots": ["/etc", "/opt"], "algorithm": "sha256", "host": "h1"},
    ],
)
def test_session_key_changes_with_identity(kwargs):
    base = session_key(roots=["/etc"], algorithm="sha256", host="h1")
    assert session_key(**kwargs) != base


def test_session_key_ignores_baseline_and_config():
    """刻意不把基线/配置指纹算进来。

    它们只影响"怎么判差异"，不改变"这个文件的哈希是多少"。因为一次 baseline accept
    就把几万个已算哈希全部作废，属于白扔；真正的风险（文件在中断窗口被改）由
    命中前的 stat 复核兜住。
    """
    base = session_key(roots=["/etc"], algorithm="sha256", host="h1")
    # 函数签名里没有这两个参数，改配置不会改变键 —— 用签名锁住这个决定
    import inspect

    params = inspect.signature(session_key).parameters
    assert set(params) == {"roots", "algorithm", "host"}, (
        "会话键的构成是刻意的，新增维度前先想清楚会不会让可用进度反复作废"
    )
    assert base


# ---------------------------------------------------------------- 状态库表
def test_schema_version_is_three(store):
    """v3 给 hash_progress 加了 inode（FR-9.1 第三项判据）。"""
    from intranet_inspection.engine.state import SCHEMA_VERSION

    assert SCHEMA_VERSION == 3
    assert store.stats()["schema_version"] == 3


def test_progress_save_is_idempotent(store):
    """同一个 path 反复写只留一条 —— 续检会把"上次算到一半又重算"的文件再报一次。"""
    store.hash_session_begin("s1", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_progress_save("s1", [("/etc/a", "old", 1, 1.0, 11)])
    store.hash_progress_save("s1", [("/etc/a", "new", 2, 2.0, 22)])
    rows = store.hash_progress_load("s1")
    assert rows == {"/etc/a": ("new", 2, 2.0, 22)}


def test_progress_load_returns_tuples(store):
    store.hash_session_begin("s1", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_progress_save("s1", [("/etc/b", "dig", 10, 3.5, 777)])
    assert store.hash_progress_load("s1")["/etc/b"] == ("dig", 10, 3.5, 777)


def test_progress_save_accepts_old_four_tuple(store):
    """四元组（不带 inode）照样能写：外部进度对象可能只实现旧形状。

    inode 落 0 表示"未知"，复核时退化成只比 size+mtime —— 少一层校验，
    但不能因为缺一个字段就整片不复用。
    """
    store.hash_session_begin("s1", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_progress_save("s1", [("/etc/c", "dig", 5, 1.0)])
    assert store.hash_progress_load("s1")["/etc/c"] == ("dig", 5, 1.0, 0)


def test_begin_keeps_progress_of_unfinished_session(store):
    """未完成的会话再进来：明细必须留着，这就是断点。"""
    store.hash_session_begin("s1", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_progress_save("s1", [("/etc/a", "d", 1, 1.0)])
    info = store.hash_session_begin("s1", algorithm="sha256", roots=["/etc"], host="h")
    assert info["_restarted"] is False
    assert store.hash_progress_count("s1") == 1


def test_begin_clears_progress_of_finished_session(store):
    """已完成的会话再进来：旧明细必须清。

    不清的话新一轮会"一路命中"，看起来很快，实际一个哈希都没算 —— 那是把缓存当结果。
    """
    store.hash_session_begin("s1", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_progress_save("s1", [("/etc/a", "d", 1, 1.0)])
    store.hash_session_update("s1", finished=True)
    info = store.hash_session_begin("s1", algorithm="sha256", roots=["/etc"], host="h")
    assert info["_restarted"] is True
    assert store.hash_progress_count("s1") == 0
    assert info["finished_at"] is None


def test_session_delete_removes_progress(store):
    store.hash_session_begin("s1", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_progress_save("s1", [("/etc/a", "d", 1, 1.0)])
    assert store.hash_session_delete("s1") is True
    assert store.hash_session_load("s1") is None
    assert store.hash_progress_count("s1") == 0


def test_stats_expose_unfinished_sessions(store):
    store.hash_session_begin("s1", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_session_begin("s2", algorithm="sha256", roots=["/opt"], host="h")
    store.hash_session_update("s2", finished=True)
    stats = store.stats()
    assert stats["hash_sessions"] == 2
    assert stats["unfinished_hash_sessions"] == 1


def test_reset_clears_checkpoint_tables(store):
    store.hash_session_begin("s1", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_progress_save("s1", [("/etc/a", "d", 1, 1.0)])
    store.reset()
    assert store.hash_sessions() == []
    assert store.hash_progress_count("s1") == 0


# ---------------------------------------------------------------- 进度句柄
def test_get_miss_returns_none(store):
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"])
    assert ckpt.get("/etc/nope") is None
    assert ckpt.reused_hashes == 0


def test_get_hit_counts_reuse(store):
    store.hash_session_begin("s", algorithm="sha256", roots=["/etc"], host="localhost")
    store.hash_progress_save("s", [("/etc/a", "d", 5, 1.5)])
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"])
    assert ckpt.get("/etc/a") == ("d", 5, 1.5)
    assert ckpt.reused_hashes == 1
    assert ckpt.resumed is True


def test_put_batches_until_batch_size(store):
    """不逐文件落盘：每文件一次 fsync 会把哈希校验拖慢一个数量级。"""
    ckpt = HashCheckpoint(
        store, session="s", algorithm="sha256", roots=["/etc"], batch_size=3, flush_seconds=0
    )
    ckpt.put("/a", "d", 1, 1.0)
    ckpt.put("/b", "d", 1, 1.0)
    assert store.hash_progress_count("s") == 0
    ckpt.put("/c", "d", 1, 1.0)
    assert store.hash_progress_count("s") == 3
    assert ckpt.new_hashes == 3


def test_flush_is_manual_too(store):
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"], batch_size=99)
    ckpt.put("/a", "d", 1, 1.0)
    assert ckpt.flush() == 1
    assert store.hash_progress_count("s") == 1
    assert ckpt.flush() == 0


def test_same_path_put_twice_writes_once(store):
    """同一个文件算两遍只留一条 —— 否则进度会显示 7/5 这种没人信的数字。"""
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"], batch_size=99)
    ckpt.put("/a", "old", 1, 1.0)
    ckpt.put("/a", "new", 2, 2.0)
    ckpt.flush()
    assert store.hash_progress_count("s") == 1
    assert store.hash_progress_load("s")["/a"] == ("new", 2, 2.0, 0)
    assert ckpt.done == 1


def test_in_run_hit_does_not_count_as_resumed(store):
    """本轮刚算完的在比对阶段能命中，但不算"复用上次的" —— 那是这次花的力气。"""
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"], batch_size=99)
    ckpt.put("/a", "d", 1, 1.0)
    assert ckpt.get("/a") == ("d", 1, 1.0)  # 没落盘也能命中
    assert ckpt.reused_hashes == 0
    assert ckpt.new_hashes == 1
    assert ckpt.resumed is False


def test_cross_run_hit_counts_as_resumed(store):
    store.hash_session_begin("s", algorithm="sha256", roots=["/etc"], host="localhost")
    store.hash_progress_save("s", [("/a", "d", 1, 1.0)])
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"])
    ckpt.get("/a")
    assert ckpt.reused_hashes == 1
    assert ckpt.resumed is True


def test_finish_clears_detail_but_keeps_stats(store):
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"])
    ckpt.set_total(2)
    ckpt.put("/a", "d", 1, 1.0)
    ckpt.put("/b", "d", 1, 1.0)
    ckpt.finish()
    row = store.hash_session_load("s")
    assert row["finished_at"] is not None
    assert row["done"] == 2
    assert store.hash_progress_count("s") == 0
    assert ckpt.done == 0


def test_abort_keeps_detail(store):
    """中断收尾：只落盘不清 —— 下次就靠这些行接着走。"""
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"])
    ckpt.put("/a", "d", 1, 1.0)
    ckpt.abort()
    assert store.hash_progress_count("s") == 1
    assert store.hash_session_load("s")["finished_at"] is None


def test_set_total_is_persisted(store):
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"])
    ckpt.set_total(120)
    assert store.hash_session_load("s")["total"] == 120
    assert ckpt.remaining == 120


def test_remaining_is_none_without_total(store):
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"])
    assert ckpt.remaining is None


def test_stats_shape(store):
    ckpt = HashCheckpoint(store, session="s", algorithm="sha1", roots=["/etc"], host="web-01")
    ckpt.set_total(4)
    ckpt.put("/a", "d", 1, 1.0)
    stats = ckpt.stats()
    for key in (
        "session",
        "algorithm",
        "host",
        "total",
        "done",
        "remaining",
        "new_hashes",
        "reused_hashes",
        "resumed",
        "restarted",
    ):
        assert key in stats, f"stats 缺 {key}：报告层要靠它显示续检情况"
    assert stats["host"] == "web-01"
    assert stats["algorithm"] == "sha1"


def test_prune_only_removes_finished_old_sessions(store):
    """未完成的断点永不自动删 —— 那正是要保留的东西。"""
    import time

    store.hash_session_begin("done", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_session_update("done", finished=True)
    store.hash_session_begin("open", algorithm="sha256", roots=["/opt"], host="h")
    # 显式给一个"三天后"的时刻，而不是 keep_days=0：
    # Windows 上 time.time() 约 15.6ms 才跳一次，会话刚写完就判过期会撞上
    # finished == cutoff，用例随机失败（不是实现问题，但会浪费排查时间）
    removed = prune_sessions(store, keep_days=1, now=time.time() + 3 * 86400)
    assert removed == 1
    assert [row["session"] for row in store.hash_sessions()] == ["open"]


def test_prune_keeps_recent_finished_session(store):
    import time

    store.hash_session_begin("done", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_session_update("done", finished=True)
    assert prune_sessions(store, keep_days=7, now=time.time()) == 0


def test_prune_skips_unparsable_timestamp(store):
    store.hash_session_begin("bad", algorithm="sha256", roots=["/etc"], host="h")
    store._conn.execute("UPDATE hash_session SET finished_at = 'not-a-date' WHERE session = 'bad'")
    store._conn.commit()
    assert prune_sessions(store, keep_days=0) == 0


# ---------------------------------------------------------------- 哈希层接入
def test_build_baseline_reuses_progress_without_hashing(tmp_path, monkeypatch):
    """命中进度时不再读文件 —— 否则断点续检就没有意义了。"""
    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    reader = FileReader(root=tmp_path)
    stat = reader.stat("a.txt")
    store = StateStore(":memory:")
    store.hash_session_begin("s", algorithm="sha256", roots=["a.txt"], host="h")
    store.hash_progress_save("s", [("a.txt", "deadbeef", stat.size, stat.mtime)])

    calls: list[str] = []
    real = baseline_mod.hash_file

    def counting(*args, **kwargs):
        calls.append(args[1])
        return real(*args, **kwargs)

    monkeypatch.setattr(baseline_mod, "hash_file", counting)
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["a.txt"])
    built = baseline_mod.build_baseline(reader, ["a.txt"], progress=ckpt)
    store.close()

    assert calls == []  # 一个都没重算
    assert built.entries["a.txt"].digest == "deadbeef"


def test_reused_hash_is_discarded_if_file_changed(tmp_path):
    """中断窗口里文件被改过 → 旧 digest 必须作废。

    这是整个特性最关键的一条：复用错 digest 的后果是**漏报**。
    """
    import hashlib

    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    reader = FileReader(root=tmp_path)
    store = StateStore(":memory:")
    store.hash_session_begin("s", algorithm="sha256", roots=["a.txt"], host="h")
    # 记一个 size 明显对不上的旧 digest
    store.hash_progress_save("s", [("a.txt", "deadbeef", 1, 0.0)])
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["a.txt"])
    built = baseline_mod.build_baseline(reader, ["a.txt"], progress=ckpt)
    store.close()

    assert built.entries["a.txt"].digest == hashlib.sha256(b"alpha").hexdigest()
    assert ckpt.reused_hashes == 1  # 命中过
    assert ckpt.new_hashes == 1  # 但没用，重算了


def test_diff_baseline_uses_progress(tmp_path):
    from intranet_inspection.checks.baseline import Baseline, BaselineEntry

    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    reader = FileReader(root=tmp_path)
    stat = reader.stat("a.txt")
    store = StateStore(":memory:")
    store.hash_session_begin("s", algorithm="sha256", roots=["a.txt"], host="h")
    store.hash_progress_save("s", [("a.txt", "dig", stat.size, stat.mtime)])
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["a.txt"])

    base = Baseline(algorithm="sha256")
    base.entries["a.txt"] = BaselineEntry(
        path="a.txt", digest="dig", size=stat.size, mtime=stat.mtime
    )
    diff = baseline_mod.diff_baseline(base, reader, ["a.txt"], progress=ckpt)
    store.close()

    assert diff.modified == []
    assert ckpt.reused_hashes == 1


def test_progress_none_changes_nothing(tmp_path):
    """默认 None 时行为与接钩子前完全一致 —— B 的独立用法不受影响。"""
    import hashlib

    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    built = baseline_mod.build_baseline(FileReader(root=tmp_path), ["a.txt"])
    assert built.entries["a.txt"].digest == hashlib.sha256(b"alpha").hexdigest()


# ---------------------------------------------------------------- 引擎编排
@dataclass
class _IntegrityParams:
    roots: list[str] = field(default_factory=list)
    algorithm: str = "sha256"


class _InterruptingIntegrity:
    """跑到第二个文件就崩：模拟超时 / Ctrl-C / 机器重启。"""

    id = "file_integrity"

    def __init__(self, params: _IntegrityParams | None = None):
        self.params = params or _IntegrityParams()

    def run(self, ctx):
        progress = ctx.extras["hash_progress"]
        for index, path in enumerate(ctx.reader.glob("*")):
            progress.put(path, f"digest-{index}", 1, 1.0)
            if index == 1:
                raise RuntimeError("模拟巡检中断")
        return []


class _ResumingIntegrity:
    """第二次跑：只算没算过的，命中就记账。"""

    id = "file_integrity"
    hits = 0

    def __init__(self, params: _IntegrityParams | None = None):
        self.params = params or _IntegrityParams()

    def run(self, ctx):
        progress = ctx.extras["hash_progress"]
        for path in ctx.reader.glob("*"):
            if progress.get(path) is not None:
                type(self).hits += 1
                continue
            progress.put(path, "fresh", 1, 1.0)
        return []


def _integrity_engine(tmp_path, make_reader, resolver, *, files=None, **engine_kwargs):
    reader = make_reader(files or {"a.txt": "a", "b.txt": "b", "c.txt": "c"})
    rules = [
        make_rule("file_integrity", "file_integrity", level="high", params={"roots": ["/etc"]})
    ]
    loaded = build_loaded(tmp_path, rules=rules, **engine_kwargs)
    state = StateStore(str(tmp_path / "ckpt.db"))
    engine = InspectionEngine(loaded, reader=reader, state=state, resolver=resolver)
    return engine, state


def test_interrupted_run_leaves_checkpoint_pending(tmp_path, make_reader):
    engine, state = _integrity_engine(tmp_path, make_reader, lambda _id: _InterruptingIntegrity)
    result = engine.run()
    stats = result.checkpoints[0]
    state.close()

    assert stats["status"] == "pending"
    assert stats["new_hashes"] == 2
    assert stats["rule_id"] == "file_integrity"


def test_interrupted_run_says_progress_was_saved(tmp_path, make_reader):
    """结论不完整这件事必须写进输出，否则"0 条高危"会被读成"没问题"。"""
    engine, state = _integrity_engine(tmp_path, make_reader, lambda _id: _InterruptingIntegrity)
    result = engine.run()
    state.close()

    text = "\n".join(result.lines())
    assert "断点已保存" in text
    assert "不代表没有风险" in text


def test_second_run_resumes_from_checkpoint(tmp_path, make_reader):
    db = str(tmp_path / "ckpt.db")
    files = {"a.txt": "a", "b.txt": "b", "c.txt": "c"}
    rules = [
        make_rule("file_integrity", "file_integrity", level="high", params={"roots": ["/etc"]})
    ]
    loaded = build_loaded(tmp_path, rules=rules)

    reader = make_reader(files)
    first_state = StateStore(db)
    InspectionEngine(
        loaded, reader=reader, state=first_state, resolver=lambda _id: _InterruptingIntegrity
    ).run()
    first_state.close()

    _ResumingIntegrity.hits = 0
    second_state = StateStore(db)
    result = InspectionEngine(
        loaded, reader=reader, state=second_state, resolver=lambda _id: _ResumingIntegrity
    ).run()
    second_state.close()

    stats = result.checkpoints[0]
    assert stats["resumed"] is True
    assert stats["reused_hashes"] == 2  # 上次算过两个
    assert stats["status"] == "completed"
    assert _ResumingIntegrity.hits == 2


def test_completed_run_clears_detail(tmp_path, make_reader):
    """正常完成后明细必须清：留着的话下一轮一路命中，等于把缓存当结果。"""
    _ResumingIntegrity.hits = 0
    engine, state = _integrity_engine(tmp_path, make_reader, lambda _id: _ResumingIntegrity)
    result = engine.run()
    sessions = state.hash_sessions()
    state.close()

    assert result.checkpoints[0]["status"] == "completed"
    assert sessions[0]["finished_at"] is not None
    assert result.checkpoints[0]["reused_hashes"] == 0


def test_resume_can_be_disabled(tmp_path, make_reader):
    engine, state = _integrity_engine(
        tmp_path, make_reader, lambda _id: _InterruptingIntegrity, engine={"resume": False}
    )
    result = engine.run()
    state.close()
    assert result.checkpoints == []


def test_rule_without_roots_has_no_checkpoint(tmp_path, make_reader):
    """两处目标都空时不做断点 —— 会话键要由目标清单算，没有清单就没有身份。"""
    loaded = build_loaded(
        tmp_path,
        rules=[make_rule("file_integrity", "file_integrity", level="high", params={})],
    )
    state = StateStore(str(tmp_path / "x.db"))
    result = InspectionEngine(
        loaded, reader=make_reader({}), state=state, resolver=lambda _id: _ResumingIntegrity
    ).run()
    state.close()
    assert result.checkpoints == []


def test_baseline_paths_drive_checkpoint(tmp_path, make_reader):
    """内置规则不写 params.roots，目标在 targets.baseline_paths —— 断点必须认它。"""
    _ResumingIntegrity.hits = 0
    loaded = build_loaded(
        tmp_path,
        rules=[make_rule("file_integrity", "file_integrity", level="high", params={})],
        targets={"host": "h", "baseline_paths": ["/etc", "/usr/bin"]},
    )
    state = StateStore(str(tmp_path / "x.db"))
    result = InspectionEngine(
        loaded, reader=make_reader({"a.txt": "a"}), state=state, resolver=lambda _id: _ResumingIntegrity
    ).run()
    state.close()
    assert result.checkpoints, "有基线路径却没建断点，说明目标清单没接进引擎"
    assert result.checkpoints[0]["total"] >= 0


def test_missing_targets_warns_instead_of_silence(tmp_path, make_reader):
    """没有目标清单时结论为空，必须出声 —— 否则报告上和"文件都没变"一样。"""
    loaded = build_loaded(
        tmp_path,
        rules=[make_rule("file_integrity", "file_integrity", level="high", params={})],
    )
    state = StateStore(str(tmp_path / "x.db"))
    result = InspectionEngine(
        loaded, reader=make_reader({}), state=state, resolver=lambda _id: _ResumingIntegrity
    ).run()
    state.close()
    assert any("没有巡检目标" in item for item in result.warnings)


def test_file_integrity_uses_config_baseline_paths(tmp_path, monkeypatch):
    """校验器要能从 extras 拿到站点级目标清单，否则内置规则永远空转。"""
    from intranet_inspection.checks import file_integrity as fi_mod
    from intranet_inspection.checks.baseline import Baseline
    from intranet_inspection.checks.file_integrity import FileIntegrity
    from intranet_inspection.context import Context

    captured: dict[str, list[str]] = {}

    def fake_build(reader, roots, **kwargs):
        captured["roots"] = list(roots)
        return Baseline(algorithm="sha256")

    monkeypatch.setattr(fi_mod, "build_baseline", fake_build)
    ctx = Context(
        reader=FileReader(root=tmp_path),
        extras={"baseline_paths": ["etc", "usr/bin"], "whitelist": []},
    )
    assert FileIntegrity().run(ctx) == []
    assert captured["roots"] == ["etc", "usr/bin"]


def test_rule_level_roots_win_over_config(tmp_path, monkeypatch):
    from intranet_inspection.checks import file_integrity as fi_mod
    from intranet_inspection.checks.baseline import Baseline
    from intranet_inspection.checks.file_integrity import FileIntegrity, FileIntegrityParams
    from intranet_inspection.context import Context

    captured: dict[str, list[str]] = {}

    def fake_build(reader, roots, **kwargs):
        captured["roots"] = list(roots)
        return Baseline(algorithm="sha256")

    monkeypatch.setattr(fi_mod, "build_baseline", fake_build)
    checker = FileIntegrity(FileIntegrityParams(roots=["only-this"]))
    ctx = Context(
        reader=FileReader(root=tmp_path),
        extras={"baseline_paths": ["etc"]},
    )
    checker.run(ctx)
    assert captured["roots"] == ["only-this"]


def test_file_integrity_whitelist_merges_site_and_rule(tmp_path):
    from intranet_inspection.checks.file_integrity import FileIntegrity, FileIntegrityParams
    from intranet_inspection.context import Context

    checker = FileIntegrity(FileIntegrityParams(whitelist=["rule-level"]))
    ctx = Context(reader=FileReader(root=tmp_path), extras={"whitelist": ["site-level"]})
    # 取并集：站点白名单和规则白名单都要生效，覆盖会让其中一份悄悄失效
    assert checker._whitelist(ctx) == ["rule-level", "site-level"]


def test_checkpoint_reported_in_summary(tmp_path, make_reader):
    """报告层（C）要从 summary() 拿续检信息。"""
    engine, state = _integrity_engine(tmp_path, make_reader, lambda _id: _ResumingIntegrity)
    result = engine.run()
    state.close()
    assert result.summary()["checkpoints"][0]["rule_id"] == "file_integrity"


def test_host_enters_session_key(tmp_path, make_reader):
    """同一台机器换个 host 名就是另一个任务 —— 断点不该串台。"""
    _ResumingIntegrity.hits = 0
    engine_a, state_a = _integrity_engine(
        tmp_path, make_reader, lambda _id: _ResumingIntegrity, targets={"host": "web-01"}
    )
    session_a = engine_a.run().checkpoints[0]["session"]
    state_a.close()

    engine_b, state_b = _integrity_engine(
        tmp_path, make_reader, lambda _id: _ResumingIntegrity, targets={"host": "web-02"}
    )
    session_b = engine_b.run().checkpoints[0]["session"]
    state_b.close()

    assert session_a != session_b


# ---------------------------------------------------------------- CLI
@pytest.fixture
def cli_config(config_factory, tmp_path):
    """带独立状态库的配置，避免 CLI 测试碰到仓库里的 var/。"""
    db = json.dumps(str(tmp_path / "cli.db"))
    return config_factory(f"cache:\n  db_path: {db}\n")


def test_state_progress_empty(cli_config):
    from typer.testing import CliRunner

    from intranet_inspection.cli import app

    r = CliRunner().invoke(app, ["state", "progress", "-c", str(cli_config)])
    assert r.exit_code == 0
    assert "没有断点记录" in r.stdout


def test_state_progress_lists_pending_session(cli_config, tmp_path):
    from typer.testing import CliRunner

    from intranet_inspection.cli import app

    store = StateStore(str(tmp_path / "cli.db"))
    store.hash_session_begin("sess-abc", algorithm="sha256", roots=["/etc"], host="web-01")
    store.hash_progress_save("sess-abc", [("/etc/a", "d", 1, 1.0)])
    store.hash_session_update("sess-abc", total=4, done=1)
    store.close()

    r = CliRunner().invoke(app, ["state", "progress", "-c", str(cli_config)])
    assert r.exit_code == 0
    assert "sess-abc" in r.stdout
    assert "待续检" in r.stdout


def test_state_progress_clear_needs_target(cli_config):
    from typer.testing import CliRunner

    from intranet_inspection.cli import app

    r = CliRunner().invoke(app, ["state", "progress", "--clear", "-c", str(cli_config)])
    assert r.exit_code == 1
    assert "--all" in r.stdout


def test_state_progress_clear_all(cli_config, tmp_path):
    from typer.testing import CliRunner

    from intranet_inspection.cli import app

    store = StateStore(str(tmp_path / "cli.db"))
    store.hash_session_begin("sess-abc", algorithm="sha256", roots=["/etc"], host="h")
    store.hash_progress_save("sess-abc", [("/etc/a", "d", 1, 1.0)])
    store.close()

    runner = CliRunner()
    r = runner.invoke(app, ["state", "progress", "--clear", "--all", "-c", str(cli_config)])
    assert r.exit_code == 0
    assert "从头重算" in r.stdout

    check = StateStore(str(tmp_path / "cli.db"))
    assert check.hash_progress_count("sess-abc") == 0
    check.close()


def test_state_show_hints_unfinished_checkpoint(cli_config, tmp_path):
    from typer.testing import CliRunner

    from intranet_inspection.cli import app

    store = StateStore(str(tmp_path / "cli.db"))
    store.hash_session_begin("sess-abc", algorithm="sha256", roots=["/etc"], host="h")
    store.close()

    r = CliRunner().invoke(app, ["state", "show", "-c", str(cli_config)])
    assert r.exit_code == 0
    assert "未完成断点" in r.stdout


# ---------------------------------------------------------------- inode 判据（FR-9.1）
def test_get_keeps_three_fields_but_get_full_exposes_inode(store):
    """`get` 是对外公布的形状，不能改；inode 走 `get_full`。

    改 `get` 的解包字段数，别人按三个变量接的地方会直接崩 ——
    加一个方法比改形状便宜得多。
    """
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"], batch_size=99)
    ckpt.put("/a", "d", 1, 1.0, 4242)
    assert ckpt.get("/a") == ("d", 1, 1.0)
    assert ckpt.get_full("/a") == ("d", 1, 1.0, 4242)


def test_reused_hash_is_discarded_if_inode_changed(tmp_path):
    """`cp -p` 式覆盖：size 和 mtime 一模一样，只有 inode 变了。

    size+mtime 两项判据下这种改动"看起来没动过"，续检会把旧 digest 交出去 ——
    那是漏报。inode 是第三项判据，专门堵这个口子。
    """
    import hashlib

    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    reader = FileReader(root=tmp_path)
    stat = reader.stat("a.txt")
    store = StateStore(":memory:")
    store.hash_session_begin("s", algorithm="sha256", roots=["a.txt"], host="h")
    store.hash_progress_save(
        "s", [("a.txt", "deadbeef", stat.size, stat.mtime, int(stat.inode) + 1)]
    )
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["a.txt"])

    built = baseline_mod.build_baseline(reader, ["a.txt"], progress=ckpt)
    store.close()

    assert built.entries["a.txt"].digest == hashlib.sha256(b"alpha").hexdigest()
    assert ckpt.reused_hashes == 1  # 命中过
    assert ckpt.new_hashes == 1  # 但被 inode 判据否掉，重算了


def test_reused_hash_survives_when_inode_unknown(tmp_path):
    """旧库迁上来的行 inode=0 → 退回两项判据，照常复用。

    拿不准一项就不比那一项。反过来（缺 inode 就整片不复用）等于让升级
    后的第一次巡检白算几万个哈希，用户会以为断点坏了。
    """
    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    reader = FileReader(root=tmp_path)
    stat = reader.stat("a.txt")
    store = StateStore(":memory:")
    store.hash_session_begin("s", algorithm="sha256", roots=["a.txt"], host="h")
    store.hash_progress_save("s", [("a.txt", "deadbeef", stat.size, stat.mtime)])
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["a.txt"])

    built = baseline_mod.build_baseline(reader, ["a.txt"], progress=ckpt)
    store.close()

    assert built.entries["a.txt"].digest == "deadbeef"
    assert ckpt.new_hashes == 0


def test_legacy_progress_object_with_three_field_get_still_works(tmp_path):
    """只实现 get/put（三元组、四参数）的外部进度对象不能被新判据打断。

    `progress` 是鸭子类型接口，B 那边可能自己实现一份；这里用一个严格按
    最早公布的形状写的替身，确认它照样能命中且不会 TypeError。
    """

    class LegacyProgress:
        def __init__(self, row):
            self.row = row

        def get(self, path):
            return self.row

        def put(self, path, digest, size=0, mtime=0.0):  # 没有 inode 参数
            raise AssertionError("命中时不应该走到 put")

    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    reader = FileReader(root=tmp_path)
    stat = reader.stat("a.txt")
    legacy = LegacyProgress(("deadbeef", stat.size, stat.mtime))

    built = baseline_mod.build_baseline(reader, ["a.txt"], progress=legacy)
    assert built.entries["a.txt"].digest == "deadbeef"


# ---------------------------------------------------------------- inode 判据（FR-9.1）
def test_get_keeps_three_fields_but_get_full_exposes_inode(store):
    """`get` 是对外公布的形状，不能改；inode 走 `get_full`。

    改 `get` 的解包字段数，别人按三个变量接的地方会直接崩 ——
    加一个方法比改形状便宜得多。
    """
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["/etc"], batch_size=99)
    ckpt.put("/a", "d", 1, 1.0, 4242)
    assert ckpt.get("/a") == ("d", 1, 1.0)
    assert ckpt.get_full("/a") == ("d", 1, 1.0, 4242)


def test_reused_hash_is_discarded_if_inode_changed(tmp_path):
    """`cp -p` 式覆盖：size 和 mtime 一模一样，只有 inode 变了。

    size+mtime 两项判据下这种改动"看起来没动过"，续检会把旧 digest 交出去 ——
    那是漏报。inode 是第三项判据，专门堵这个口子。
    """
    import hashlib

    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    reader = FileReader(root=tmp_path)
    stat = reader.stat("a.txt")
    store = StateStore(":memory:")
    store.hash_session_begin("s", algorithm="sha256", roots=["a.txt"], host="h")
    store.hash_progress_save(
        "s", [("a.txt", "deadbeef", stat.size, stat.mtime, int(stat.inode) + 1)]
    )
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["a.txt"])

    built = baseline_mod.build_baseline(reader, ["a.txt"], progress=ckpt)
    store.close()

    assert built.entries["a.txt"].digest == hashlib.sha256(b"alpha").hexdigest()
    assert ckpt.reused_hashes == 1  # 命中过
    assert ckpt.new_hashes == 1  # 但被 inode 判据否掉，重算了


def test_reused_hash_survives_when_inode_unknown(tmp_path):
    """旧库迁上来的行 inode=0 → 退回两项判据，照常复用。

    拿不准一项就不比那一项。反过来（缺 inode 就整片不复用）等于让升级
    后的第一次巡检白算几万个哈希，用户会以为断点坏了。
    """
    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    reader = FileReader(root=tmp_path)
    stat = reader.stat("a.txt")
    store = StateStore(":memory:")
    store.hash_session_begin("s", algorithm="sha256", roots=["a.txt"], host="h")
    store.hash_progress_save("s", [("a.txt", "deadbeef", stat.size, stat.mtime)])
    ckpt = HashCheckpoint(store, session="s", algorithm="sha256", roots=["a.txt"])

    built = baseline_mod.build_baseline(reader, ["a.txt"], progress=ckpt)
    store.close()

    assert built.entries["a.txt"].digest == "deadbeef"
    assert ckpt.new_hashes == 0


def test_legacy_progress_object_with_three_field_get_still_works(tmp_path):
    """只实现 get/put（三元组、四参数）的外部进度对象不能被新判据打断。

    `progress` 是鸭子类型接口，B 那边可能自己实现一份；这里用一个严格按
    最早公布的形状写的替身，确认它照样能命中且不会 TypeError。
    """

    class LegacyProgress:
        def __init__(self, row):
            self.row = row

        def get(self, path):
            return self.row

        def put(self, path, digest, size=0, mtime=0.0):  # 没有 inode 参数
            raise AssertionError("命中时不应该走到 put")

    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    reader = FileReader(root=tmp_path)
    stat = reader.stat("a.txt")
    legacy = LegacyProgress(("deadbeef", stat.size, stat.mtime))

    built = baseline_mod.build_baseline(reader, ["a.txt"], progress=legacy)
    assert built.entries["a.txt"].digest == "deadbeef"


# ---------------------------------------------------------------- prune 接 CLI
def _finished_session(store, name: str, *, days_ago: int) -> None:
    """造一个"已完成 days_ago 天"的会话。"""
    from datetime import datetime, timedelta, timezone

    store.hash_session_begin(name, algorithm="sha256", roots=["/etc"], host="h")
    store.hash_progress_save(name, [("/etc/a", "d", 1, 1.0)])
    store.hash_session_update(name, done=1, total=1, finished=True)
    stamp = (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()
    with store._tx() as conn:  # noqa: SLF001 - 只为把 finished_at 挪到过去
        conn.execute("UPDATE hash_session SET finished_at = ? WHERE session = ?", (stamp, name))


def test_prune_dry_run_counts_without_deleting(store):
    """预览必须不删 —— 定时任务上线前靠它确认数字。"""
    _finished_session(store, "old", days_ago=30)
    assert prune_sessions(store, keep_days=7, dry_run=True) == 1
    assert [row["session"] for row in store.hash_sessions()] == ["old"]


def test_state_prune_cli_removes_only_finished(cli_config, tmp_path):
    """未完成的断点不能被 prune 删掉 —— 那是下次要接着算的东西。"""
    from typer.testing import CliRunner

    from intranet_inspection.cli import app

    disk = StateStore(str(tmp_path / "cli.db"))
    _finished_session(disk, "done-old", days_ago=30)
    disk.hash_session_begin("pending", algorithm="sha256", roots=["/etc"], host="h")
    disk.close()

    r = CliRunner().invoke(app, ["state", "prune", "--days", "7", "-c", str(cli_config)])
    assert r.exit_code == 0
    assert "已清理 1 个" in r.stdout

    check = StateStore(str(tmp_path / "cli.db"))
    assert [row["session"] for row in check.hash_sessions()] == ["pending"]
    check.close()


def test_state_prune_cli_dry_run(cli_config, tmp_path):
    from typer.testing import CliRunner

    from intranet_inspection.cli import app

    disk = StateStore(str(tmp_path / "cli.db"))
    _finished_session(disk, "done-old", days_ago=30)
    disk.close()

    r = CliRunner().invoke(
        app, ["state", "prune", "--days", "7", "--dry-run", "-c", str(cli_config)]
    )
    assert r.exit_code == 0
    assert "预览" in r.stdout

    check = StateStore(str(tmp_path / "cli.db"))
    assert len(check.hash_sessions()) == 1
    check.close()


# ---------------------------------------------------------------- prune 接 CLI
def _finished_session(store, name: str, *, days_ago: int) -> None:
    """造一个"已完成 days_ago 天"的会话。"""
    from datetime import datetime, timedelta, timezone

    store.hash_session_begin(name, algorithm="sha256", roots=["/etc"], host="h")
    store.hash_progress_save(name, [("/etc/a", "d", 1, 1.0)])
    store.hash_session_update(name, done=1, total=1, finished=True)
    stamp = (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()
    with store._tx() as conn:  # noqa: SLF001 - 只为把 finished_at 挪到过去
        conn.execute("UPDATE hash_session SET finished_at = ? WHERE session = ?", (stamp, name))


def test_prune_dry_run_counts_without_deleting(store):
    """预览必须不删 —— 定时任务上线前靠它确认数字。"""
    _finished_session(store, "old", days_ago=30)
    assert prune_sessions(store, keep_days=7, dry_run=True) == 1
    assert [row["session"] for row in store.hash_sessions()] == ["old"]


def test_state_prune_cli_removes_only_finished(cli_config, tmp_path):
    """未完成的断点不能被 prune 删掉 —— 那是下次要接着算的东西。"""
    from typer.testing import CliRunner

    from intranet_inspection.cli import app

    disk = StateStore(str(tmp_path / "cli.db"))
    _finished_session(disk, "done-old", days_ago=30)
    disk.hash_session_begin("pending", algorithm="sha256", roots=["/etc"], host="h")
    disk.close()

    r = CliRunner().invoke(app, ["state", "prune", "--days", "7", "-c", str(cli_config)])
    assert r.exit_code == 0
    assert "已清理 1 个" in r.stdout

    check = StateStore(str(tmp_path / "cli.db"))
    assert [row["session"] for row in check.hash_sessions()] == ["pending"]
    check.close()


def test_state_prune_cli_dry_run(cli_config, tmp_path):
    from typer.testing import CliRunner

    from intranet_inspection.cli import app

    disk = StateStore(str(tmp_path / "cli.db"))
    _finished_session(disk, "done-old", days_ago=30)
    disk.close()

    r = CliRunner().invoke(
        app, ["state", "prune", "--days", "7", "--dry-run", "-c", str(cli_config)]
    )
    assert r.exit_code == 0
    assert "预览" in r.stdout

    check = StateStore(str(tmp_path / "cli.db"))
    assert len(check.hash_sessions()) == 1
    check.close()


# ---------------------------------------------------------------- 并发写（FR-9.2）
def test_two_connections_write_progress_concurrently(tmp_path):
    """两个进程（这里是两个连接）同时写进度不能丢、不能报错。

    FR-9.2 要求"支持并发安全写入"。守护进程与手工巡检同时跑时，
    靠的是 WAL + busy_timeout + 单写事务；这条用例把它钉住 ——
    改回 ``isolation_level=None`` 或去掉 busy_timeout 会立刻红。
    """
    import threading

    db = str(tmp_path / "shared.db")
    writer_a = StateStore(db)
    writer_b = StateStore(db)
    writer_a.hash_session_begin("s", algorithm="sha256", roots=["/etc"], host="h")
    writer_b.hash_session_begin("s", algorithm="sha256", roots=["/etc"], host="h")

    errors: list[BaseException] = []

    def pump(store, prefix):
        try:
            for round_no in range(4):
                store.hash_progress_save(
                    "s",
                    [(f"{prefix}-{round_no}-{i}", "d", i, float(i), i) for i in range(25)],
                )
        except BaseException as exc:  # noqa: BLE001 - 线程里必须把异常带出来
            errors.append(exc)

    threads = [
        threading.Thread(target=pump, args=(writer_a, "a")),
        threading.Thread(target=pump, args=(writer_b, "b")),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert writer_a.hash_progress_count("s") == 200
    writer_a.close()
    writer_b.close()
