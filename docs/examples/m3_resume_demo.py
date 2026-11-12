"""M3 断点续检的端到端演示（真实 FileIntegrity + 真实文件 + 真实状态库）。

场景：
1. 造 5 个文件，模拟"上一轮算到第 3 个就被打断"，把 3 条 digest 预置进状态库；
2. 用真实引擎跑一轮，看它是否只算了剩下 2 个，且输出里明确写了复用了几条。

不是测试，是给交付说明留实证的脚本。
"""

from __future__ import annotations

import hashlib
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from intranet_inspection.engine import InspectionEngine, StateStore  # noqa: E402
from intranet_inspection.engine.checkpoint import session_key  # noqa: E402
from intranet_inspection.reader import FileReader  # noqa: E402
from tests.conftest import build_loaded, make_rule  # noqa: E402

DEMO = Path(__file__).resolve().parent / "m3demo"


def main() -> None:
    if DEMO.exists():
        shutil.rmtree(DEMO)
    etc = DEMO / "etc"
    etc.mkdir(parents=True)
    for index in range(1, 6):
        (etc / f"f{index}.conf").write_text(f"config-{index}\n", encoding="utf-8")

    loaded = build_loaded(
        DEMO,
        rules=[make_rule("file_integrity", "file_integrity", level="high", params={})],
        targets={"host": "demo-host", "baseline_paths": [str(etc)]},
    )
    reader = FileReader(root=DEMO)
    db = str(DEMO / "var" / "inspect.db")
    Path(db).parent.mkdir(parents=True, exist_ok=True)

    # ---- 预置"上一轮算到第 3 个"的断点
    seed = StateStore(db)
    session = session_key(roots=[str(etc)], algorithm="sha256", host="demo-host")
    seed.hash_session_begin(session, algorithm="sha256", roots=[str(etc)], host="demo-host")
    rows = []
    for index in range(1, 4):
        path = f"etc/f{index}.conf"
        data = (etc / f"f{index}.conf").read_bytes()
        stat = reader.stat(path)
        rows.append((path, hashlib.sha256(data).hexdigest(), stat.size, stat.mtime))
    seed.hash_progress_save(session, rows)
    seed.hash_session_update(session, done=len(rows), total=5)
    print(f"[预置] 会话 {session}：已完成 {len(rows)}/5，模拟上次被 Ctrl-C 打断\n")
    seed.close()

    # ---- 真实跑一轮
    state = StateStore(db)
    result = InspectionEngine(loaded, reader=reader, state=state).run()
    for line in result.lines():
        print(line)
    print("\n[checkpoint stats]", result.checkpoints[0])
    state.close()


if __name__ == "__main__":
    main()
