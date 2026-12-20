# 提案：契约 v1.3 为 Reader 增补 `track_source` / `resolve_source`

| 项目 | 内容 |
|---|---|
| 提案人 | A（架构与核心引擎） |
| 状态 | **已确认（B，2026-11-15）**：写入协议，代码已落地 |
| 影响契约 | `docs/contract.md` §三 Reader 协议 |
| 关联需求 | FR-2.1 / 2.2（日志源指定）、FR-8（快照回放）、FR-9.4（增量与全量一致） |
| 关联里程碑 | M4（A 接引擎时暴露）· M5（快照回放） |
| 提出时间 | 2026-11-08 |

---

> **2026-11-15 补记（B 的确认）**
>
> 同意写入协议，且**已经落地**，不需要再问第四次：
>
> | 项 | 状态 | 位置 |
> |---|---|---|
> | `Reader` 协议声明 `resolve_source` / `track_source` | 已加 | `context.py` §Reader（带 docstring 说明分工）|
> | `Preprocessor.iter_events` 注解改为协议 | 已改 | `preprocess/pipeline.py`（`collect_events` 同步）|
> | 三个实现都满足协议 | 已验证 | `FileReader` / `SnapshotReader` / `FakeReader` |
> | 守门用例 | 已加 | `tests/test_reader_protocol.py`（5 条）|
>
> 为什么不再讨论"用 `getattr` 兜底"：`preprocess` 对它的依赖是**硬依赖**（每轮都要
> 统计覆盖情况），可选能力才该用 `getattr`。给可选能力兜底、给硬依赖立协议。
>
> 剩下归 A 的一件事：`docs/contract.md` §三 补这两个方法的条目（代码已先行，文档随后）。

## 一、问题

`preprocess/pipeline.py:87` 里有一行：

```python
coverage = reader.track_source(source)
```

`track_source()` **不在 `Reader` 协议里**。协议只有六个方法：
`exists` / `stat` / `read_text` / `read_bytes` / `iter_lines` / `glob`。

现在能跑，是因为 `FileReader` 和 `SnapshotReader` 恰好都实现了它。但这是一个
**靠巧合维持的依赖**：

| 场景 | 结果 |
|---|---|
| 测试替身（`FakeReader`） | `AttributeError: 'FakeReader' object has no attribute 'track_source'`（M4 接引擎时实测撞到） |
| 将来新增的 Reader（比如从归档包直接读） | 同上，而且报错点在 `preprocess` 里，看起来像 B 的 bug |
| 快照回放的"换数据源"承诺 | 协议不要求，就无法保证新实现一定带 Coverage 能力 |

`Preprocessor.iter_events(reader: FileReader)` 的类型标注也写成了具体类而不是协议 ——
同一个问题的另一面。

## 二、提案改动

```python
class Reader(Protocol):
    def exists(self, path: str) -> bool: ...
    def stat(self, path: str) -> FileStat: ...
    def read_text(self, path: str, encoding: str | None = None) -> str: ...
    def read_bytes(self, path: str) -> bytes: ...
    def iter_lines(self, path: str) -> Iterator[tuple[int, str]]: ...
    def glob(self, pattern: str) -> list[str]: ...

    # v1.3 新增
    def resolve_source(self, source: LogSource) -> SourceCoverage: ...
    def track_source(self, source: LogSource) -> SourceCoverage: ...
```

语义需要定死的三点（按现有实现的行为固化，不改代码）：

1. `resolve_source` **只探测不读取**：按 `source.candidates` 顺序取第一个 `exists()` 为真的路径，
   返回带 `path` / `status` 的 `SourceCoverage`；不碰文件内容。
2. `track_source` = `resolve_source` + **把结果记账**（本轮覆盖情况累积），返回同一个 coverage。
   引擎与报告都依赖这份记账来生成契约 §5.4 的"数据源覆盖"。
3. 两者都**不抛异常**：缺失返回 `status=missing`，读不了返回 `unreadable`，
   由上层决定怎么呈现（现有实现就是这样）。

## 三、影响面

| 模块 | 是否需要改 |
|---|---|
| `FileReader` / `SnapshotReader` | 否，已实现 |
| `FakeReader`（`tests/conftest.py`） | **已由 A 补上**（否则引擎测试跑不起来） |
| `Preprocessor.iter_events` 类型标注 | 建议 `reader: Reader`（改成协议），行为不变 |
| `checks/` 下的 checker | 否，它们不碰这两个方法 |

## 四、不加会怎样

技术上不会立刻坏 —— 两个内置 Reader 都有。但契约的意义就是"新实现按这个写就能跑"，
而现在漏了两个必需方法。三个月后接手的人写第三个 Reader 时，症状是
**预处理阶段随机的 `AttributeError`**，而报错栈指向 `preprocess`，
排查方向会被带到错误的地方。

## 五、替代方案（如果你不想扩协议）

由引擎绕过：`Preprocessor` 用 `getattr(reader, "track_source", None)` 兜底，
没有就自建 coverage。**A 不推荐**：

- 预处理层自己长出"探测日志源"的能力，等于把 §5.3 的语义实现两遍，
  两份实现的 `optional` / 候选顺序早晚会不一致
- 兜底分支意味着"有没有覆盖情况"取决于 Reader 类型，报告那一节会时有时无

---

**A 的意见：加。** 这是纯增量、零破坏的改动（两个实现已经有了），
成本只是契约文档两行 + 一处类型标注。
