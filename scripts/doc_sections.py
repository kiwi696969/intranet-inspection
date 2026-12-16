"""文档章节快照：**只增不减**的机器判据（治"文档被旧副本整体覆盖"）。

## 为什么需要它

README 与 `b-delivery.md` 各被旧副本覆盖过一次，两次都是：文件还在、内容回到旧版、
`pytest` 全绿。`inspect trust` 的文件级台账能看见"这个文件变了"，但看不见
**"它变回了哪个版本"** —— 而"少了三节"恰恰是回退最可靠的指纹。

所以这里记一份章节清单，检查规则只有一条：

> **快照里出现过的章节，现在必须还在。**（新增允许，删除一律红。）

不比较哈希、不比较正文 —— 正文会正常改写，章节号只会往前走。

## 为什么不硬编码在用例里

硬编码就得每加一节改一次测试，改两次以后就没人愿意加了。
快照是脚本产出的、和文档放在一起（`docs/doc-sections.json`），加章节时
`--accept` 一次即可；**忘记 accept 只会让检查变宽松，不会误报**（新章节不在快照里）。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "docs" / "doc-sections.json"

#: 纳入监控的文档。只放**多人会合并**的那几份：它们才可能被旧副本覆盖。
#: 单人维护的专项文档（如 a-delivery-*.md）不进：那些由作者自己保证。
WATCHED = (
    "docs/b-delivery.md",
    "docs/m8-acceptance.md",
    "docs/m8-defense-script.md",
    # 2026-12-16 合 v23 + C 的 12-11 补丁时补入：C 的文档也会被整包/补丁覆盖，
    # 两次「补丁没进包」都表现为文件不在一处；纳入快照后，章节被删会直接红。
    "docs/b-final-delivery.md",
    "docs/c-changes-20261113.md",
    "docs/c-compliance-guide.md",
    "docs/c-delivery.md",
    "docs/c-manual.md",
    "docs/c-retrospective.md",
    "docs/c-test-report.md",
)

#: 章节标题里"会被有意重写"的部分不参与比对：编号与标题文字保留，其余忽略。
_HEADING = re.compile(r"^(#{2,3})\s+(.+?)\s*$", re.MULTILINE)


def sections(path: Path) -> list[str]:
    """抽出二/三级标题，归一成 ``"### 4.40 ..."`` 的形式（去掉行尾空白）。"""
    text = path.read_text(encoding="utf-8")
    out: list[str] = []
    for match in _HEADING.finditer(text):
        marks, title = match.group(1), " ".join(match.group(2).split())
        out.append(f"{marks} {title}")
    return out


def snapshot(root: Path = ROOT) -> dict[str, list[str]]:
    data: dict[str, list[str]] = {}
    for rel in WATCHED:
        path = root / rel
        if path.is_file():
            data[rel] = sections(path)
    return data


def missing_sections(root: Path = ROOT, snapshot_path: Path | None = None) -> dict[str, list[str]]:
    """快照里有、现在没了 → 按文档分组返回。空 dict 表示通过。"""
    path = snapshot_path or (root / "docs" / "doc-sections.json")
    if not path.is_file():
        # 没有快照 ≠ 通过。这条与 `inspect trust` 的口径一致：没有可比对象时不能报"一致"。
        return {"<快照缺失>": [f"先跑 python scripts/doc_sections.py --accept（期望 {path}）"]}

    recorded = json.loads(path.read_text(encoding="utf-8"))
    current = snapshot(root)

    problems: dict[str, list[str]] = {}
    for rel, headings in recorded.items():
        now = set(current.get(rel, []))
        lost = [item for item in headings if item not in now]
        if lost:
            problems[rel] = lost
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="文档章节快照：只增不减")
    parser.add_argument("--accept", action="store_true", help="把当前章节写进快照（覆盖旧快照）")
    parser.add_argument("--json", action="store_true", help="机器读的输出")
    args = parser.parse_args(argv)

    # 传参而不是吃默认值：`root: Path = ROOT` 是**定义时**绑定的，测试里 monkeypatch
    # 换掉模块常量后默认值仍指向旧路径 —— 这个坑让"该红不红"的用例当场失效过。
    if args.accept:
        data = snapshot(ROOT)
        SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
        SNAPSHOT.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        total = sum(len(items) for items in data.values())
        print(f"已写入 {SNAPSHOT.name}：{len(data)} 份文档 / {total} 个章节")
        print("提示：这份快照要跟着仓库走；删章节是有意的就一起 accept，不要临时放宽检查。")
        return 0

    problems = missing_sections(ROOT)
    if args.json:
        print(json.dumps({"ok": not problems, "missing": problems}, ensure_ascii=False, indent=2))
    else:
        if not problems:
            print("章节快照一致（没有章节被删）")
        else:
            print("章节缺失 —— 文档可能被旧副本整体覆盖了：")
            for rel, lost in problems.items():
                print(f"  {rel}：")
                for item in lost:
                    print(f"    - {item}")
            print("\n确认是有意删除的话，重新 accept：python scripts/doc_sections.py --accept")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
