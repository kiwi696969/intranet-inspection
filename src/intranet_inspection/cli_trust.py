"""``inspect trust`` —— 工具自身配置与规则文件的完整性台账（FR-3.5）。

```
inspect trust accept      # 把当前的 rules/config 记成台账（等价于"这批文件我认了"）
inspect trust verify      # 与台账比对：修改 / 新增 / 缺失 分开报
inspect trust show        # 打印台账内容（谁、什么时候、多少条）
```

退出码：`verify` 干净 = 0；有差异 = 2（与 `report` 无快照、`diff` 不可比同口径）——
CI 里能把"没变"和"变了"分开，不需要去 grep 文本。

**为什么不挂在引擎链路里**：一条"规则文件被改"不该让整轮巡检作废。巡检该照常出结论，
变更由这条独立命令（或 CI）负责报警。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer

from .selfcheck import app_prefix
from .trust import (
    DEFAULT_SCOPES,
    build_manifest,
    manifest_path,
    verify_manifest,
)

trust_app = typer.Typer(help="工具自身配置/规则文件的完整性台账（FR-3.5）", no_args_is_help=True)

_ROOT_HELP = "安装根目录（默认取程序所在根；源码树里就是仓库根）"
_MANIFEST_HELP = "台账文件路径（默认 <根>/var/trust/tool-manifest.json）"


def _resolve_root(root: Optional[Path]) -> Path:
    return Path(root).expanduser().resolve() if root else app_prefix()


@trust_app.command("accept")
def trust_accept(
    root: Optional[Path] = typer.Option(None, "--root", help=_ROOT_HELP),
    manifest: Optional[Path] = typer.Option(None, "--manifest", help=_MANIFEST_HELP),
    scope: Optional[list[str]] = typer.Option(
        None, "--scope", help=f"纳入台账的相对路径，可重复；默认 {'、'.join(DEFAULT_SCOPES)}"
    ),
) -> None:
    """采集当前状态并写入台账（覆盖旧台账）。"""
    base = _resolve_root(root)
    target = manifest_path(base, manifest)
    built = build_manifest(base, scopes=tuple(scope) if scope else None)
    if not built.entries:
        typer.echo(f"没找到任何可纳入台账的文件（根 {base}）；检查 --root 或 --scope", err=True)
        raise typer.Exit(code=2)
    built.save(target)
    typer.echo(f"已写入台账 {target}（{len(built.entries)} 个文件，算法 {built.algorithm}）")
    typer.echo("提示：台账要跟着交付包一起走；改完规则后重新 accept，并在变更记录里写清改了什么。")


@trust_app.command("verify")
def trust_verify(
    root: Optional[Path] = typer.Option(None, "--root", help=_ROOT_HELP),
    manifest: Optional[Path] = typer.Option(None, "--manifest", help=_MANIFEST_HELP),
    as_json: bool = typer.Option(False, "--json", help="输出 JSON"),
) -> None:
    """与台账比对。有差异时退出码 2。"""
    base = _resolve_root(root)
    target = manifest_path(base, manifest)
    if not target.is_file():
        # 没有台账 ≠ 一切正常。这条要明说，否则 CI 里"没建台账"会被当成"没变化"放过。
        typer.echo(
            f"台账不存在：{target}；先跑 `inspect trust accept` 建立基线（没有台账就没有可比对象）",
            err=True,
        )
        raise typer.Exit(code=2)

    loaded = json_from(target)
    diff = verify_manifest(loaded, base)

    if as_json:
        typer.echo(
            json.dumps(
                {
                    "clean": diff.clean,
                    "counts": diff.counts,
                    "added": diff.added,
                    "removed": diff.removed,
                    "modified": diff.modified,
                    "root_note": diff.root_note,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        if diff.root_note:
            typer.echo(f"注意：{diff.root_note}")
        typer.echo(diff.describe())
        for label, items in (("修改", diff.modified), ("新增", diff.added), ("缺失", diff.removed)):
            if items:
                typer.echo(f"  {label}：")
                for item in items:
                    typer.echo(f"    - {item}")
        if not diff.clean:
            typer.echo(
                "\n若确认这批改动是有意为之：重新 `inspect trust accept`，"
                "并在变更记录里写明改了哪条规则/哪个阈值。"
            )

    if not diff.clean:
        raise typer.Exit(code=2)


@trust_app.command("show")
def trust_show(
    root: Optional[Path] = typer.Option(None, "--root", help=_ROOT_HELP),
    manifest: Optional[Path] = typer.Option(None, "--manifest", help=_MANIFEST_HELP),
) -> None:
    """打印台账内容（给评审看"这批文件的指纹是什么时候认下来的"）。"""
    target = manifest_path(_resolve_root(root), manifest)
    if not target.is_file():
        typer.echo(f"台账不存在：{target}", err=True)
        raise typer.Exit(code=2)
    loaded = json_from(target)
    typer.echo(f"台账：{target}")
    typer.echo(f"  版本 {loaded.version} · 算法 {loaded.algorithm} · 采集于 {loaded.created_at or '未知'}")
    typer.echo(f"  根 {loaded.root or '未记录'}")
    typer.echo(f"  条目 {len(loaded.entries)} 个：")
    for rel in sorted(loaded.entries):
        typer.echo(f"    {loaded.entries[rel][:16]}…  {rel}")


def json_from(path: Path):
    """读台账。单独包一层，便于测试替换（也避免在命令里散落 JSON 处理）。"""
    from .trust import TrustManifest

    return TrustManifest.load(path)
