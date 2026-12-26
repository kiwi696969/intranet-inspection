"""文档章节快照：**只增不减**的机器判据（治"文档被旧副本整体覆盖"）。

## 为什么需要它

README 与 `b-delivery.md` 各被旧副本覆盖过一次，两次都是：文件还在、内容回到旧版、
`pytest` 全绿。`inspect trust` 的文件级台账能看见"这个文件变了"，但看不见
**"它变回了哪个版本"** —— 而"少了三节"恰恰是回退最可靠的指纹。

所以这里记一份章节清单，检查规则只有一条：

> **快照里出现过的章节，现在必须还在。**（新增允许，删除一律红。）
> 以及：**`docs/` 下每个 `.md` 都必须登记进 `WATCHED`**（`a-*` 除外）—— 没登记 = 快照看不见 = 永远不红。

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
    # 12-16 合并时扩充（跟主干 7520c2a 一致）：
    "docs/b-final-delivery.md",
    "docs/c-compliance-guide.md",
    "docs/c-retrospective.md",
    "docs/c-delivery.md",
    "docs/c-manual.md",
    "docs/c-test-report.md",
    "docs/c-changes-20261113.md",
    # 12-16 第二轮扩充：此前未登记的共享文档一并纳入（这样"新增 .md 忘了登记"才会红）
    "docs/alert-severity.md",
    "docs/c-changes-20261112.md",
    "docs/checker-integration.md",
    "docs/contract.md",
    "docs/event-fields.md",
    "docs/lab.md",
    "docs/log-sources-survey.md",
    "docs/log-sources.md",
    "docs/m8-offline-deploy.md",
    "docs/requirements.md",
    # 12-26：给外组评审的互检指南（读代码顺序 / 快捷测试 / 已知局限清单）
    "docs/review-guide.md",
)

#: 前缀排除：`a-*` 是 A 的个人交付/合并记录，由作者自己保证（A 的边界，不越权收进清单）。
UNTRACKED_PREFIXES = ("a-",)
#: 单文件排除：`m8-product-readiness.md` 是 A 的 AC 对照单页（12-10 加进主干，我的树里没有）。
#: 同理——作者自己保证，不收进清单；否则在主干上跑这条检查会因它红。
UNTRACKED_NAMES = ("m8-product-readiness.md",)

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


def unregistered(root: Path = ROOT) -> list[str]:
    """``docs/`` 下没进快照的 ``.md``。

    这条补的是"闸的边界"那一类漏：新文档没登记 = 快照里没有它 = 章节检查永远看不见它。
    快照里没登记的文档，写再多、丢再多次都不会红 —— 所以"必须登记"本身要能被检查。
    排除 ``a-*``（A 的个人交付/合并记录，由作者自己保证）。
    """
    docs = root / "docs"
    if not docs.is_dir():
        return []
    known = {Path(rel).name for rel in WATCHED}
    return sorted(
        path.name
        for path in docs.glob("*.md")
        if path.name not in known
        and path.name not in UNTRACKED_NAMES
        and not path.name.startswith(UNTRACKED_PREFIXES)
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="文档章节快照：只增不减")
    parser.add_argument("--accept", action="store_true", help="把当前章节写进快照（覆盖旧快照）")
    parser.add_argument("--json", action="store_true", help="机器读的输出")
    args = parser.parse_args(argv)

    # 未登记的文档 = 快照看不见它 = 以后它丢了也不会红。先拦下来，accept 也不能绕过：
    # accept 只会刷新"已登记"的文档，不会替你登记新文件。
    unreg = unregistered(ROOT)
    if unreg:
        if args.json:
            print(json.dumps({"ok": False, "unregistered": unreg}, ensure_ascii=False, indent=2))
        else:
            print("docs/ 下有未登记进快照的 .md（章节检查看不见它们）：")
            for name in unreg:
                print(f"  - docs/{name}")
            print("请在 scripts/doc_sections.py 的 WATCHED 里登记后重跑 --accept（a-* 单人文档除外）。")
        return 1

    # 传参而不是吃默认值：`root: Path = ROOT` 是**定义时**绑定的，测试里 monkeypatch
    # 换掉模块常量后默认值仍指向旧路径 —— 这个坑让"该红不红"的用例当场失效过。
    if args.accept:
        data = snapshot(ROOT)
        SNAPSHOT.parent.mkdir(parents=True, exist_ok=True)
        SNAPSHOT.write_text(
            json.dumps(data, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",  # Windows 上 write_text 默认写 CRLF，会让台账哈希与 Linux 不一致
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
