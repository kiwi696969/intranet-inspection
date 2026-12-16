"""基线的导出 / 导入：可移植文件 + 自带校验（FR-3.4）。

## 为什么"手工拷 JSON"不够

`Baseline.save()` 写出来的就是一份 JSON，拷到 U 盘也算"导出"。但**离线比对的前提是基线本身可信**：
拷到一半断了、编辑器另存成了 UTF-16、有人在导出文件里顺手改了一条 digest —— 这些都不会报错，
只会在比对时表现为"这个文件跟基线不一致"，于是被当成**真告警**处理。

所以导出成一个**带自校验的包**：

```
{
  "format": "inspect-baseline-bundle",
  "version": 1,
  "algorithm": "sha256",
  "created_at": "...",
  "entries": { "<path>": {"path","digest","size","mtime"}, ... },
  "digest": "<对 entries 规范化 JSON 的 sha256>"
}
```

导入时先验 `format` / `version` / `digest`，三项都对才落盘 —— **宁可拒绝导入，也不要导入一份"看起来能比"的坏基线**。

## 边界

- 不做签名：能改包的人也能改 `digest`。这是"防误传 / 防半截文件"的完整性，不是抗篡改（同 `inspect trust` 的口径）。
- 不压缩：基线是文本，gzip 会让人不能 `diff` 两个版本；真要传就用 `.json` 直传。
- 导入**默认不覆盖**已有基线：`--force` 才写。覆盖基线等于"把当前告警一次性清零"，必须是显式动作。
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .baseline import Baseline, BaselineEntry

BUNDLE_FORMAT = "inspect-baseline-bundle"
BUNDLE_VERSION = 1


class BaselineBundleError(ValueError):
    """包结构不对 / 校验不通过。消息要能直接告诉人下一步做什么。"""


def _canonical_entries(baseline: Baseline) -> str:
    """规范化：按路径排序、字段固定、不带缩进 —— 同一份基线永远得到同一个字符串。"""
    payload = {
        path: {
            "path": entry.path,
            "digest": entry.digest,
            "size": int(entry.size),
            "mtime": float(entry.mtime),
        }
        for path, entry in sorted(baseline.entries.items())
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def entries_digest(baseline: Baseline) -> str:
    return hashlib.sha256(_canonical_entries(baseline).encode("utf-8")).hexdigest()


def to_bundle(baseline: Baseline, *, now: datetime | None = None) -> dict[str, Any]:
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
    return {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "algorithm": baseline.algorithm,
        "created_at": stamp,
        "entries": json.loads(_canonical_entries(baseline)),
        "digest": entries_digest(baseline),
    }


def from_bundle(data: Mapping[str, Any]) -> Baseline:
    """校验并还原。三项检查的顺序是刻意的：先认不认得，再谈版本，最后才验完整性。"""
    fmt = data.get("format")
    if fmt != BUNDLE_FORMAT:
        raise BaselineBundleError(
            f"这不是基线导出包（format={fmt!r}，期望 {BUNDLE_FORMAT!r}）；"
            "如果你手上的是一份基线 JSON，直接用 `inspect baseline show -b <file>` 查看，"
            "或用 `--baseline` 指定它"
        )
    version = data.get("version")
    if version != BUNDLE_VERSION:
        raise BaselineBundleError(
            f"包版本 {version!r} 与本工具支持的 {BUNDLE_VERSION} 不一致；"
            "用与导出方相同版本的工具导入，或让对方重新导出"
        )

    raw = data.get("entries")
    if not isinstance(raw, Mapping):
        raise BaselineBundleError("包内 entries 不是对象，文件可能被截断")
    entries: dict[str, BaselineEntry] = {}
    for path, item in raw.items():
        if not isinstance(item, Mapping) or "digest" not in item:
            raise BaselineBundleError(f"条目 {path!r} 结构不完整（缺 digest）")
        entries[str(path)] = BaselineEntry(
            path=str(item.get("path") or path),
            digest=str(item["digest"]),
            size=int(item.get("size") or 0),
            mtime=float(item.get("mtime") or 0.0),
        )

    baseline = Baseline(entries=entries, algorithm=str(data.get("algorithm") or "sha256"))
    expected = data.get("digest")
    actual = entries_digest(baseline)
    if expected != actual:
        raise BaselineBundleError(
            f"包内校验值不匹配（声明 {str(expected)[:12]}…，实际 {actual[:12]}…）："
            "文件在传输/编辑过程中被改过或被截断。**不要**用 `--force` 绕过这条，重新导出一次"
        )
    return baseline


def write_bundle(baseline: Baseline, path: str | os.PathLike[str]) -> Path:
    """原子写：先写临时文件再 `replace` —— 半截文件比没有文件更危险。"""
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = to_bundle(baseline)
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp = tempfile.mkstemp(dir=str(target.parent), prefix=".baseline-export-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return target


def read_bundle(path: str | os.PathLike[str]) -> Baseline:
    source = Path(path).expanduser()
    if not source.is_file():
        raise BaselineBundleError(f"找不到导出包：{source}")
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except UnicodeDecodeError as exc:
        raise BaselineBundleError(
            f"{source} 不是 UTF-8 文本（{exc}）：可能被编辑器另存成了 GBK/UTF-16，请重新导出"
        ) from None
    except json.JSONDecodeError as exc:
        raise BaselineBundleError(f"{source} 不是合法 JSON（{exc}）：文件可能被截断") from None
    if not isinstance(data, Mapping):
        raise BaselineBundleError(f"{source} 顶层不是对象")
    return from_bundle(data)
