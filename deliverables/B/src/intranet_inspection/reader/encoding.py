"""编码容错链（FR-2.7）。

内网现场的日志编码并不统一：Linux 多为 UTF-8，国产化设备、Windows 服务导出
的日志常见 GBK/GB18030，个别老旧应用还有 GB2312 与混合编码。要求是
**任何编码都不能让巡检崩掉**，且能记录"这行是按什么编码解出来的"，供 C 的
证据链在报告里标注。

三层策略：
1. BOM 优先：文件头带 BOM 时直接采信（utf-8-sig / utf-16 / utf-32）
2. 样本探测：对文件头部若干字节按 ``DEFAULT_ENCODING_CHAIN`` 顺序严格解码，
   第一个不报错的即胜出（样本尾部被截断的多字节字符不算错，见 ``_strict_tail``）
3. 逐行兜底：单行解码失败时重新走一遍链，全失败则用 ``FALLBACK_ENCODING``
   并替换非法字节 —— 宁可这一行是乱码，也不能中断整轮巡检
"""

from __future__ import annotations

import codecs
from dataclasses import dataclass

#: 样本探测与逐行兜底使用的编码顺序。
#: gb18030 是 GBK / GB2312 的超集，放在前面即可一并覆盖三类中文编码。
DEFAULT_ENCODING_CHAIN: tuple[str, ...] = ("utf-8", "gb18030", "big5")

#: 链全部失败后的最后兜底：latin-1 对任意字节序列都不会失败。
FALLBACK_ENCODING = "latin-1"

#: BOM 表。注意 UTF-32 的 BOM 以 UTF-16 的 BOM 为前缀，必须先判断 UTF-32。
_BOM_TABLE: tuple[tuple[bytes, str], ...] = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)

#: 样本可能把一个多字节字符切成两半，末尾这么多字节内的解码错误视为"截断"而非"编码不符"。
_TAIL_TOLERANCE = 4


@dataclass(frozen=True)
class DecodeReport:
    """一次解码的结果与依据，写进证据链便于复现排查。"""

    encoding: str
    strict: bool = True
    """True 表示整个字节串按该编码能完整解出，False 表示用了兜底替换。"""

    def describe(self) -> str:
        return f"{self.encoding}{'' if self.strict else '(含替换字符)'}"


def sniff_bom(sample: bytes) -> str | None:
    """文件头带 BOM 时返回对应编码名，否则 None。"""
    for bom, name in _BOM_TABLE:
        if sample.startswith(bom):
            return name
    return None


def _strict_tail(data: bytes, encoding: str) -> bool:
    """严格解码，但允许"样本尾部被切成半个字符"这种截断错误。"""
    try:
        data.decode(encoding)
        return True
    except UnicodeDecodeError as exc:
        return exc.start >= len(data) - _TAIL_TOLERANCE


def detect_encoding(sample: bytes, chain: tuple[str, ...] = DEFAULT_ENCODING_CHAIN) -> str:
    """按 BOM → 编码链顺序判定样本的编码，必定返回一个可用的编码名。

    链全部失败时返回链首（通常 UTF-8）而不是 latin-1：混合编码文件里
    "大部分行是 UTF-8、个别行是别的编码" 比 "整个文件是 latin-1" 常见得多，
    逐行兜底会把这些个例救回来，全局判成 latin-1 反而会把整份日志读成乱码。
    """
    if not sample:
        return chain[0]
    bom = sniff_bom(sample)
    if bom:
        return bom
    for encoding in chain:
        if _strict_tail(sample, encoding):
            return encoding
    return chain[0]


def decode_bytes(
    data: bytes,
    chain: tuple[str, ...] = DEFAULT_ENCODING_CHAIN,
) -> tuple[str, DecodeReport]:
    """一次解码：先严格走链，全失败则用兜底编码替换非法字节。"""
    bom = sniff_bom(data)
    if bom:
        try:
            return data.decode(bom), DecodeReport(bom, strict=True)
        except UnicodeDecodeError:
            pass
    for encoding in chain:
        try:
            return data.decode(encoding), DecodeReport(encoding, strict=True)
        except UnicodeDecodeError:
            continue
    return (
        data.decode(FALLBACK_ENCODING, errors="replace"),
        DecodeReport(FALLBACK_ENCODING, strict=False),
    )
