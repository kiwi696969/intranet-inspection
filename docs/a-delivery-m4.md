# A 交付说明 · M4（巡检引擎、增量与状态缓存）

| 项目 | 内容 |
|---|---|
| 里程碑 | M4 · 巡检执行与调度（FR-1）+ M3 遗留的增量与状态（FR-9） |
| 负责人 | A（架构与核心引擎） |
| 版本 | v1.0 |
| 日期 | 2026-11-08 |
| 状态 | 已完成，526 用例通过，覆盖率 93% |

---

## 一、这轮做了什么

`inspect run` 从"只做配置校验"变成**真正执行巡检**：

```
探测日志源 ──► 预处理成 Event ──► 并发跑各条规则 ──► 冷静期去重 ──► 汇总
     │              │                    │              │              │
  覆盖情况      按源分片缓存        超时/异常隔离    状态库记忆     RunResult
```

| 模块 | 行数 | 职责 |
|---|---|---|
| `engine/params.py` | 190 | 规则 `params` → checker 构造参数；未知键**报错**；`rule_id` / `level` 由引擎注入 |
| `engine/coverage.py` | 130 | 按 `candidates` 顺序探测、行数统计、缺失时产出 `data_source_missing` |
| `engine/task.py` | 215 | 单条规则执行：超时放弃、异常隔离、返回值校验、等保条款注入 |
| `engine/state.py` | 390 | SQLite WAL：冷静期、按源分片的结论缓存、巡检记录 |
| `engine/runner.py` | 590 | 主编排：Context 组装、并发调度、增量复用、去重、`RunResult` |

对应需求：FR-1.1 / 1.3 / 1.4 / 1.5 / 1.6 / 1.7、FR-9.1 / 9.2 / 9.4、NFR-2.1 / 2.3、FR-10.4。
（FR-1.2 守护模式留到 M7，先把单轮跑稳。）

---

## 二、六个决定，以及为什么这么定

### 1. 去重按指纹 + 等级，等级升高要突破冷静期

同一指纹在 `dedup_window_minutes` 内只发一次；但 `medium → high` 例外。

理由：冷静期的目的是"别重复打扰"，不是"别让人知道情况变糟了"。如果升级也被拦，
最有价值的那条信息就被静默吞掉。

### 2. 退出码按"存在高危"算，不按"本轮新发了几条"算

`inspect run` 被冷静期拦下全部告警时，退出码**仍然是 1**。

反例很具体：cron 每 5 分钟跑一次，第一次发现高危返回 1，第二次因为冷静期返回 0，
监控面板立刻显示"恢复正常"——这是安全事故级的误报。

### 3. 增量按日志源分片，不按整轮

整轮命中才复用，在"日志天天增长"的真实环境里几乎从不命中，等于没做增量。
现在 auth.log 追加几行只会重跑依赖 auth 的规则，nginx 那批直接吃缓存（NFR-1.3）。

缓存 key = `配置指纹 | 生效规则集指纹 | 路径 | inode | size | mtime`。

**为什么要单独算"规则集指纹"**：`loaded.digest` 只覆盖配置文件与规则文件的**字节内容**，
命令行 `-s ssh_brute_force.params.failed_attempts=5` 不在里面。现场调完阈值重跑却拿到
旧结论——正好是最需要它准的时候。

### 4. 复用的是"结论"，不是"事件"

未变的源直接复用上轮该源产出的 `Finding`，而不是"跳过它然后当作 0 条"。
后者会把漏报伪装成"没问题"，性质比慢一秒严重得多。

代价：缓存里存的是 JSON，`finding_from_dict()` 负责还原。它放在 `engine/state.py`
而不是 `models.py`——`models` 属契约层，动它要全员评审，而"怎么持久化"是实现细节。

### 5. "日志源没读到"和"规则引用了没配置的源"分开说

| 情况 | 状态 | 修法 |
|---|---|---|
| 配了 `log_sources`，但候选路径都不存在 | `blocked` + `data_source_missing`（info） | 查目标机路径 / 权限 |
| 规则写了 `params.source: nginx_access`，配置里没这个名字 | `blocked` + warning | 改配置 |

两种情况都不算"失败"（不中断整轮），但都进"无结论清单"。报告里那一节存在的唯一目的，
就是让"0 条高危"不能被读成"系统很安全"。

### 6. 超时说"已放弃等待"，不说"已终止"

Python 杀不掉正在跑的线程：`future.result(timeout)` 到点后我们只是不再等它。
所以报告的措辞是"已放弃等待"，并且**该检查项本轮不产出任何结论**——
半截结果当完整结论用，比没有结论更危险。

---

## 三、顺带查出的三个真问题

### 3.1 `builtin.yaml` 里 `file_integrity` 的 `ignore_mtime` 是死键

`FileIntegrityParams` 里没有这个字段，改它没有任何效果——症状是"这个参数怎么调都没用"。
而 `checks/baseline.py` 判定本来就只看内容哈希（`BaselineEntry` 注释写明 mtime 仅作参考），
所以这个开关既无效又多余。**已从规则里删除并留注释说明**，没有补实现。

### 3.2 `Finding.compliance` 一直没人填

契约写的是"产出方：配置注入"，`compliance.yaml` 的映射也确实加载进了 `RuleDef.compliance`，
但**没有任何代码把它写进 Finding**。于是等保矩阵那一章会是全空的。

现在由引擎在收结果时统一注入（`task._normalize_findings`）：条款归属写在 `compliance.yaml`，
checker 只负责检测。否则改一次条款要动 N 个 checker，必然有人漏改。

### 3.3 `Preprocessor` 依赖 `reader.track_source()`，而它不在 `Reader` 协议里

`preprocess/pipeline.py:87` 调用 `reader.track_source(source)`。`FileReader` 和
`SnapshotReader` 都实现了，所以内置路径能跑；但**任何新 Reader 实现（含测试替身）
不补这个方法就会 `AttributeError`**。

这是契约缺口，已在 `docs/proposals/contract-track-source.md` 提了 v1.3 建议，
**需要 B 确认**。当前的处理：`FakeReader` 已补上，引擎自己的探测走 `reader.exists()`，
不依赖这个方法。

---

## 四、接口变更（对 B / C）

### 4.1 新增（C 做报告要用）

```python
from intranet_inspection.engine import InspectionEngine, RunResult, StateStore

result: RunResult = InspectionEngine(loaded).run(mode="auto")

result.findings        # list[Finding]，通过冷静期、要发出去的
result.suppressed      # list[Finding]，被冷静期拦下的
result.coverage        # list[SourceCoverage]，§5.4 的数据源覆盖
result.tasks           # list[TaskResult]，每条规则的执行记录（ok/reused/timeout/error/blocked/unimplemented）
result.failed_tasks    # 失败清单（FR-1.6）
result.blocked_tasks   # 依赖的源本轮没数据 → 结论为空
result.counts          # {"high":1,"medium":2,...}
result.exit_code       # 0 / 1（FR-10.4）
result.summary()       # dict，写进快照/报告头
result.lines()         # 现成的文本结论，CLI 在用
```

`TaskResult`：`rule_id / checker_id / status / findings / duration_ms / message / source`（FR-1.7 耗时统计在这）。

### 4.2 改了一个共享文件

`checks/_common.py` 的 `load_events()` 新增优先读 `ctx.extras["events_by_source"]`（按源索引的
预置事件）。原 `extras["events"]` 路径完全保留，现有 checker 不用改。

**为什么非要加**：增量模式下只有"变了的源"被解析，`extras["events"]` 里自然缺别的源；
而原来的逻辑是"有事件但一条都对不上 source → 抛 KeyError"，会把正常的增量场景判成配置错误。

### 4.3 CLI

```bash
inspect run [--mode auto|full|incremental] [-q] [--fail-on-high/--no-fail-on-high]
inspect state show [--runs 5]
inspect state reset --yes      # 不做交互确认：cron 里跑会挂住
```

---

## 五、测试

| 文件 | 用例 | 覆盖点 |
|---|---|---|
| `test_engine_params.py` | 12 | 未知键、缺必填、未标注类型、`rule_id`/`level` 注入 |
| `test_engine_state.py` | 17 | 冷静期四条分支、行号不影响指纹、缓存往返、缓存损坏降级、reset |
| `test_engine_task.py` | 12 | 超时（真的没等）、异常、`None` 返回、错类型返回、未实现、等保注入 |
| `test_engine_coverage.py` | 11 | 候选顺序、optional 静默、缺失证据、行数统计 |
| `test_engine_runner.py` | 22 | 真 checker + 真日志端到端、并发、失败隔离、去重、增量复用、全量/增量一致、状态库降级 |
| `test_cli.py`（新增 11 条） | — | `run` 真跑、`-q`、`--mode` 校验、`state show/reset` |

**全量 526 passed（原 442），覆盖率 93%**；`engine/` 各模块 91–100%。

---

## 六、待确认

| # | 事项 | 找谁 |
|---|---|---|
| 1 | `track_source` 是否正式写进 `Reader` 协议（见提案） | B |
| 2 | 报告模板要用 `RunResult` 的哪些字段；`raw_lines` 最多 5 行的限制是否够 | C |
| 3 | 告警通道的冷静期：引擎已按指纹判过一次，C 的通道层是否还需要自己再判一次（建议不要，重复实现必然不一致） | C |
| 4 | `inspect run` 的退出码语义（含被拦下的高危也算 1）是否符合你们的使用方式 | B / C |

---

## 七、下一步

1. **M7 守护模式**：`--interval` 周期巡检 + 配置热加载（`config/reload.py` 已就绪但没接进引擎）。
2. **M5 报告**：等 C 的模板落地，`inspect report` 读 `RunResult` 即可，引擎侧不用改。
3. **CI 推送**：本地已积压提交，缺仓库地址与带 `workflow` scope 的 PAT。
