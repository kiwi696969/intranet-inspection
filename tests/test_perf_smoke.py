"""性能与内存的冒烟用例（NFR-1.1 吞吐 / NFR-1.4 内存）。

## 与 `scripts/bench.py` 的分工

- `scripts/bench.py`：人看，出**真实数字**（含 MB/s、事件/s），用于报告与答辩
- 本文件：CI 看，只守**下限**与**内存形状**，阈值放得很宽

## 阈值为什么这么宽

性能断言在 CI 上最大的敌人是**抖动**：共享 runner、其他任务抢 CPU、磁盘冷缓存，
同一段代码能差出 3～5 倍。阈值卡太紧的结果是"今天红明天绿"，最后大家习惯性重跑
—— 那这个用例就白写了。所以这里只守两类事：

1. **数量级**：该跑完的能跑完（不是"快"，是"不会慢到不可用"）
2. **内存形状**：峰值不随行数线性上涨（这是流式实现的结构性保证，不受抖动影响）

真实性能基线看 `bench.py` 的实测值。
"""

from __future__ import annotations

import time
import tracemalloc
from pathlib import Path

import pytest

from intranet_inspection.checks import baseline as baseline_mod
from intranet_inspection.preprocess import Preprocessor
from intranet_inspection.reader import FileReader, LogSource

AUTH_LINE = (
    "2026-11-08T13:{mm:02d}:{ss:02d}.{us:06d}+08:00 lab-ubuntu sshd[{pid}]: "
    "Failed password for invalid user {user} from 192.168.96.{octet} port {port} ssh2\n"
)

#: 冒烟规模：2 万行（生成快、跑得快，仍足以暴露线性内存问题）
LINES = 20_000


def _write_auth_log(path: Path, lines: int) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for i in range(lines):
            fh.write(
                AUTH_LINE.format(
                    mm=i // 3600 % 60,
                    ss=i // 60 % 60,
                    us=i % 1_000_000,
                    pid=1000 + i % 500,
                    user=("admin", "root", "test")[i % 3],
                    octet=i % 250,
                    port=30000 + i % 30000,
                )
            )


@pytest.fixture
def big_log(tmp_path):
    path = tmp_path / "auth.log"
    _write_auth_log(path, LINES)
    return path


# ------------------------------------------------------------------ 吞吐下限


def test_line_iteration_is_not_slow(big_log):
    """2 万行逐行读取：给 10 秒（实测约 0.02 秒，留 500 倍余量防抖动）。"""
    reader = FileReader()
    t0 = time.perf_counter()
    count = sum(1 for _ in reader.iter_lines(str(big_log)))
    elapsed = time.perf_counter() - t0

    assert count == LINES
    assert elapsed < 10.0, f"逐行读取 {LINES} 行用了 {elapsed:.2f}s，超出数量级"


def test_preprocess_is_not_slow(big_log):
    """2 万行预处理（解析 + 字段抽取）：给 30 秒（实测约 0.35 秒）。"""
    source = LogSource(name="auth", candidates=(str(big_log),), fmt="syslog")
    reader = FileReader()
    t0 = time.perf_counter()
    events = sum(1 for _ in Preprocessor().iter_events(reader, source))
    elapsed = time.perf_counter() - t0

    assert events == LINES, "每行都应解析成一条事件，少一条说明解析器有回归"
    assert elapsed < 30.0, f"预处理 {LINES} 行用了 {elapsed:.2f}s，超出数量级"


def test_hash_throughput(big_log):
    """SHA-256 单文件：给 10 秒（实测 12 MB 约 0.02 秒）。"""
    reader = FileReader()
    t0 = time.perf_counter()
    entry = baseline_mod.hash_file(reader, str(big_log))
    elapsed = time.perf_counter() - t0

    assert len(entry.digest) == 64
    assert elapsed < 10.0


# ------------------------------------------------------------------ 内存形状


def test_peak_memory_does_not_scale_with_file_size(big_log):
    """**流式实现的结构性保证**：峰值内存不随行数线性上涨。

    这条比"跑得快"重要得多：如果读取器把整份文件读进内存，10 万行能过、千万行就 OOM，
    而那种崩溃发生在客户的机器上、不在 CI 里。

    量法：20k 行的峰值内存应当远小于"把文件整体读成 list"的体积
    （20k 行 ≈ 2.4 MB 文本，转成 str 列表还要更多）。
    """
    text_size = big_log.stat().st_size
    source = LogSource(name="auth", candidates=(str(big_log),), fmt="syslog")

    tracemalloc.start()
    reader = FileReader()
    consumed = sum(1 for _ in Preprocessor().iter_events(reader, source))
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert consumed == LINES
    # 峰值应显著小于文件本身（留 2 倍余量吸收解析中间态）
    assert peak < text_size * 2, (
        f"峰值内存 {peak / 1024:.0f} KB 超过了文件大小 {text_size / 1024:.0f} KB 的两倍，"
        "说明读取路径可能没走流式（会把整份文件读进内存）"
    )


def test_memory_shape_is_flat_not_linear(tmp_path):
    """小文件与大文件的峰值内存应当在同一量级 —— 线性实现会差出一个数量级。

    这是上一条的加强版：单看一个规模可能碰巧在阈值内，两个规模一对比就露馅。
    """
    small = tmp_path / "small.log"
    large = tmp_path / "large.log"
    _write_auth_log(small, 2_000)
    _write_auth_log(large, 20_000)  # 10 倍行数

    def peak_of(path: Path) -> int:
        source = LogSource(name="auth", candidates=(str(path),), fmt="syslog")
        tracemalloc.start()
        reader = FileReader()
        for _ in Preprocessor().iter_events(reader, source):
            pass
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return peak

    small_peak = peak_of(small)
    large_peak = peak_of(large)

    # 行数差 10 倍，峰值不应差到 5 倍以上（流式实现下两者基本相同）
    assert large_peak < max(small_peak * 5, 1 * 1024 * 1024), (
        f"小文件峰值 {small_peak / 1024:.0f} KB、大文件 {large_peak / 1024:.0f} KB，"
        "增长接近线性，读取路径可能不是流式"
    )


# ------------------------------------------------ 稳态：轮间不累积（M7 的 24h 指标）


def test_steady_state_memory_does_not_grow(tmp_path):
    """连跑 N 轮，**轮间堆占用不累积** —— 24 小时稳定性的缩短版。

    M7 的验收原文是"连续运行 24h 无内存增长"。现场没法真跑 24 小时，但这件事故意
    做成"同一进程里连跑多轮"就够了：泄漏的特征是**每轮都往上抬一点**，
    不会因为把 24h 缩成 5 轮就消失。

    为什么不用 RSS：进程 RSS 受分配器缓存、GC 时机、DLL 加载影响，几百 KB 的泄漏
    会被噪声淹掉。这里量的是 ``tracemalloc`` 的**当前堆**，每轮 gc 之后取一次，
    看的正是"我们有没有忘掉什么"。

    判据取两条而不是一条：
    1. 首末差 < 1 MB（总量上没长）
    2. 任一轮相对上一轮的增量 < 512 KB（**没有台阶式累积** —— 只看首末的话，
       中间涨两次又被一次回收抹平，会被漏掉）
    """
    import gc

    _write_auth_log(tmp_path / "auth.log", 5_000)
    path = tmp_path / "auth.log"
    source = LogSource(name="auth", candidates=(str(path),), fmt="syslog")
    rounds = 5

    tracemalloc.start()
    samples: list[int] = []
    for _ in range(rounds):
        reader = FileReader()
        for _ in Preprocessor().iter_events(reader, source):
            pass
        gc.collect()
        samples.append(tracemalloc.get_traced_memory()[0])
    tracemalloc.stop()

    growth = samples[-1] - samples[0]
    steps = [later - earlier for earlier, later in zip(samples, samples[1:])]

    assert growth < 1 * 1024 * 1024, (
        f"{rounds} 轮后堆占用增长 {growth / 1024:.0f} KB（曲线 {[s // 1024 for s in samples]} KB），"
        "疑似泄漏"
    )
    assert max(steps) < 512 * 1024, (
        f"轮间增量出现台阶：{[s // 1024 for s in steps]} KB，"
        "这种累积在 24h 里会变成真正的 OOM"
    )


def test_stage_benchmark_runs_and_reports(tmp_path, capsys):
    """分段基准脚本本身要能跑 —— 它是给 A 的定位工具，坏了比没有更误导。

    只跑 300 行：验证"五个分段都产出了数字、结论句里有分段名"，
    不验证具体耗时（那是机器相关的，不该进 CI）。
    """
    import importlib.util
    import sys as _sys

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "bench_stages", root / "scripts" / "bench_stages.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module.main(["--lines", "300"]) == 0
    out = capsys.readouterr().out
    for stage in ("① 只读", "② 解码", "③ 解析", "④ 聚合", "⑤ 规则正则匹配"):
        assert stage in out, f"分段输出里缺 {stage}"
    assert "结论" in out
    del _sys


def test_soak_script_runs_and_writes_curve(tmp_path, capsys):
    """长稳压测脚本本身要能跑，且判据会给结论。

    和 ``bench_stages`` 同样的道理：这类脚本不进 CI 就会被悄悄写坏，
    坏掉的压测工具比没有更误导 —— 它还是会打印一张漂亮的表。
    只跑 3 轮 500 行（秒级），验的是"能跑通、落了曲线、判据有输出"，
    真实压测看 ``scripts/soak.py --rounds 400`` 的实测。
    """
    import importlib.util
    import json

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("soak", root / "scripts" / "soak.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    curve = tmp_path / "soak.json"
    assert module.main(
        [
            "--rounds",
            "3",
            "--lines",
            "500",
            "--report-every",  # 顺带压一遍报告链路（矩阵 + 模板 + 保留策略）
            "1",
            "--json",
            str(curve),
        ]
    ) == 0

    out = capsys.readouterr().out
    assert "判据通过" in out
    data = json.loads(curve.read_text(encoding="utf-8"))
    assert data["rounds"] == 3
    assert len(data["samples"]) == 3
    # 判据字段必须在，否则下游画图/贴报告时才发现少了一列
    for key in ("tail_growth_kb", "tail_slope_bytes_per_round", "projected_24h_kb"):
        assert key in data, f"曲线里缺 {key}"


def test_memory_bench_script_runs_and_judges(capsys):
    """峰值内存基准脚本（NFR-1.4）本身要能跑，且给得出达标/不达标结论。

    ``scripts/bench_memory.py`` 是唯一能量到"引擎真跑一遍的峰值"的工具 ——
    上两条内存用例量的都是预处理器，事件列表被 checkers 持有那部分它看不到，
    所以这条峰值曲线没有别的守门人。跑 1500 行（秒级），只验结论句，
    真实数字看 ``--lines 100000`` 的实测。
    """
    import importlib.util

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "bench_memory", root / "scripts" / "bench_memory.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    assert module.main(["--lines", "1500"]) == 0
    out = capsys.readouterr().out
    assert "巡检期间峰值" in out
    assert "NFR-1.4 达标" in out
