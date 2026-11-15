"""告警通道协议。

**所有通道输出同一份结构化数据**（``Alert.to_dict()``），差别只在落盘形状：
邮件正文、JSON 文件、终端输出都是它的渲染，不允许某条通道少几个字段 ——
否则"邮件里说的"和"库里存的"就成了两件事，事后没法对账。

第 4 周才加 SMTP / Syslog；本模块只定协议 + 落地文件类通道，
新增通道实现 ``Channel`` 即可，流水线不用改。
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from ..models import AlertBundle


@runtime_checkable
class Channel(Protocol):
    """告警出口。``emit`` 返回写入条数，失败必须抛异常由流水线记录，不许静默吞掉。"""

    name: str

    def emit(self, bundle: AlertBundle) -> int: ...
