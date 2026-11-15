"""文件类告警通道：整轮一份 JSON + 逐条 JSONL。

两个都保留，因为用途不同，不是重复建设：

- :class:`FileChannel` —— **每轮巡检写一个文件**。适合归档与取证：
  "12 月 3 日那次巡检报了什么"是一个可独立打开的文件，不依赖别的文件拼出来。
- :class:`JsonlChannel` —— **追加式单文件**。适合喂给 ELK / Splunk 这类采集器，
  它要的是"一行一条记录"的流，不是每轮一个文件。

编码统一 UTF-8、不转义中文（``ensure_ascii=False``）：报告是要给人看的，
``\\u5f02\\u5e38`` 这种东西在现场排查时毫无意义。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ..models import AlertBundle


@dataclass
class FileChannel:
    """每轮一个 JSON 文件：``<dir>/alerts-YYYYmmdd-HHMMSS.json``。

    内容含 ``coverage`` —— 告警文件自己就能回答"这一轮到底读到了哪些日志"，
    不需要再去翻报告。契约 §5.4 要的是"读不到与读到没问题必须可分"，
    归档文件里断掉这条线索等于又要靠人拼。
    """

    directory: Path
    name: str = "file"

    def emit(self, bundle: AlertBundle) -> int:
        self.directory.mkdir(parents=True, exist_ok=True)
        stamp = bundle.generated_at.strftime("%Y%m%d-%H%M%S")
        target = self.directory / f"alerts-{stamp}.json"
        payload = bundle.to_dict()
        payload["coverage"] = [
            {
                "name": getattr(item, "name", ""),
                "path": getattr(item, "path", None),
                "status": getattr(item, "status", ""),
                "lines": getattr(item, "lines", 0),
                "reason": getattr(item, "reason", ""),
            }
            for item in bundle.coverage
        ]
        target.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return len(bundle.alerts)


@dataclass
class JsonlChannel:
    """追加一行一条：``<path>``。"""

    path: Path
    name: str = "jsonl"

    def emit(self, bundle: AlertBundle) -> int:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            for alert in bundle.alerts:
                record = alert.to_dict()
                record["run_at"] = bundle.generated_at.isoformat()
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        return len(bundle.alerts)
