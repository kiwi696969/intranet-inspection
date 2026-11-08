# 提案：契约 v1.1 为 Reader 增补 `read_bytes`

| 项目 | 内容 |
|---|---|
| 提案人 | B（数据采集与完整性） |
| 状态 | **待 A 决策**（契约层终审） |
| 影响契约 | `docs/contract.md` §三 Reader 协议 |
| 关联需求 | FR-3.1 / 3.2 / 3.4（SHA-256 基线、三态变更、基线导入导出） |
| 关联里程碑 | M3（第 3 周，B 负责哈希校验）· M5（快照回放） |
| 提出时间 | 2026-11-08 |

---

## 一、问题

契约 v1 §三 的 `Reader` 协议有四个方法：`exists` / `stat` / `read_text` / `iter_lines` / `glob`。
**没有字节级入口**，而 M3 的哈希校验必须按字节算 SHA-256。

现有两个绕法都不成立：

| 绕法 | 为什么不行 |
|---|---|
| 哈希模块直接 `Path.read_bytes()` | 绕开 `ctx.reader`，**违背铁律 1**。快照回放时读到的是当下的真实文件而不是历史快照，哈希类发现全部失真，FR-8.4「回放不读实时文件系统」直接失效 |
| `read_text(path).encode()` | 文本读取做了编码归一化。GBK 文件读成 `str` 再 encode 成 UTF-8，字节已经变了，哈希必然算错；UTF-16 带 BOM 的文件同理 |

结论：这不是"实现细节没想清楚"，是**协议少了一个能力**。

## 二、提案改动

```python
class Reader(Protocol):
    def exists(self, path: str) -> bool: ...
    def stat(self, path: str) -> FileStat: ...
    def read_text(self, path: str, encoding: str | None = None) -> str: ...
    def read_bytes(self, path: str) -> bytes: ...          # ← 新增
    def iter_lines(self, path: str) -> Iterator[tuple[int, str]]: ...
    def glob(self, pattern: str) -> list[str]: ...
```

语义必须定死的三点：

1. **返回原始字节，不做任何解码或换行归一化**。`\r\n` 保持 `\r\n`，BOM 保持。
2. **压缩归档按其内容返回**：`auth.log.3.gz` 返回解压后的字节。理由：哈希要算的是"日志内容的哈希"，
   压缩包哈希会因为重新压缩而变，做不了基线。
3. **实现方只读**：与铁律 3 一致，不允许有任何写操作。

## 三、实现现状

| 实现 | 状态 |
|---|---|
| `FileReader.read_bytes` | **已实现**（`reader/file_reader.py`），流式分块读取，`isinstance(reader, Reader)` 不受影响（新增方法不破坏协议一致性） |
| `SnapshotReader.read_bytes` | M5 实现，读快照里归档的日志切片，语义与上面三点一致 |
| `tests/conftest.py` 的 `FakeReader` | 需补一行 `read_bytes` 桩，否则 M3 的测试过不了（A 或我改都行，1 行） |

**因为只是新增方法，不改变既有签名，B 侧已经先落地了实现，M3 不会因此停摆。**
即使本节提案被否，把 `read_bytes` 从协议里去掉、只在 `FileReader` 上保留，也不影响现有代码。

## 四、影响面

| 受影响方 | 影响 |
|---|---|
| A（引擎/增量） | 无。`FileStat.cache_key` 已能支撑增量，不依赖 `read_bytes` |
| C（告警/报告） | 无。证据链用的是 `Evidence.hash_diff` 字符串 |
| B（哈希/回放） | 有正向影响：哈希与回放走同一入口，M5 不用返工 |
| CI | 无。协议只多一个方法，`runtime_checkable` 的 `isinstance` 检查不变 |

## 五、顺带建议（同一次契约变更可一并处理）

1. 契约文件名叫 `接口契约v1`，但正文标题仍写「接口契约 **v0**」；§八 写「版本号 **+0.1**」。
   本轮是结构性新增（§三边界、§五整节），按 +1 更合理。
2. §三 建议补一句：`iter_lines` 允许以"仅关键字 + 默认值"的方式扩展参数
   （当前 B 侧已有 `encoding` / `start_line` / `follow_rotation` 三个）。
   不写这句，后人会以为协议一字不能动，转而复制实现。

## 六、决策请求

请 A 二选一：

- **A1（推荐）**：采纳，契约 +1 → `Reader` 增加 `read_bytes`，我同步更新 `docs/contract.md` 与 `tests/conftest.py`
- **A2**：暂不入契约，仅作为 `FileReader` 的实现能力存在；M3 哈希模块按 `try: reader.read_bytes except AttributeError:` 降级处理

无论哪个，请在 M3 开工前（11-18）给个结论；不回复我按 A2 推进，并在 M3 交付说明里标注这一处偏离。
