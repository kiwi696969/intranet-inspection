# M3 交付说明（断点续检，FR-9.3）

维护人：A（架构与核心引擎）　对应里程碑：M3　日期：2026-11-12

---

## 一、M3 的判定：只有一项是真缺口

`docs/requirements.md` 的 FR-9 有四条，M4 已经覆盖了三条：

| 编号 | 要求 | 状态 |
|---|---|---|
| FR-9.1 | 按指纹去重，冷静期内不重复发送 | M4 已完成（`state.should_emit`） |
| FR-9.2 | 按日志源分片缓存结论，未变即复用 | M4 已完成（`source_state` + 签名） |
| **FR-9.3** | **大范围哈希校验被打断后从断点继续（P2）** | **本次交付** |
| FR-9.4 | 巡检记录落库，可查最近 N 轮 | M4 已完成（`recent_runs`） |

所以 M3 的全部工作量集中在 FR-9.3。之所以值得单独做：`/etc + /usr/bin` 有几万个文件，
全量 SHA-256 要几十秒到几分钟；`task_timeout`、Ctrl-C、机器重启都会让这一轮白跑，
下一轮从头再算 —— 文件没变、哈希没变，纯属浪费。

---

## 二、四个刻意的语义决定

### 1. 复用的是 digest，不是结论

哈希是文件内容的纯函数，可安全复用；但"与基线是否有差异"必须每次重算，因为基线
可能在这期间被 `baseline accept` 更新过。复用结论就会出现"基线换了、结论没换"。

### 2. 会话键只含 roots / 算法 / 目标主机

```
session = sha256(roots 排序后 | algorithm | host)[:16]
```

**刻意不含**基线指纹与配置指纹。它们只改变"怎么判差异"，不改变"这个文件的哈希是多少"；
一次 accept 就把几万个已算哈希作废，属于白扔。真正的风险不是"配置变了还复用哈希"，
而是"文件在中途被改了却拿旧 digest 交差"——那个由下一条兜住。

### 3. 命中前必须用 stat 复核

```
size 或 mtime 任何一项对不上 → 丢弃旧 digest，重算
```

这是整个特性最关键的一条。复用错 digest 的后果是**漏报**：攻击者只要在巡检被中断的
窗口里改文件，续检就会报"与基线一致"。多算一次哈希的代价，远小于漏报的代价。

### 4. 只有正常完成才清明细

| 结局 | 动作 | 理由 |
|---|---|---|
| 任务成功 | `finish()`：落盘 + 标记完成 + 清明细 | 不清的话下轮一路命中，等于把缓存当结果 |
| 失败 / 超时 / 中断 | `abort()`：只落盘，不清 | 这就是断点本身 |
| 会话被重新开始 | `state` 层清旧明细，`_restarted=True` | 上一轮已完成，旧进度不能再用 |

批量提交（默认 200 条 / 1 秒）而不是逐文件 `commit`：每文件一次 fsync 会把哈希校验
拖慢一个数量级。代价是极端情况下丢掉最后不到一批的进度 —— 重算几百个文件，
比每文件写盘便宜得多。

---

## 三、实现清单

| 文件 | 改动 | 行数 |
|---|---|---|
| `engine/checkpoint.py` | **新增** `HashCheckpoint` / `session_key` / `prune_sessions` | 235 |
| `engine/state.py` | `SCHEMA_VERSION` 1→2；新增 `hash_session` / `hash_progress` 两表与 7 个方法 | +203 |
| `engine/runner.py` | 断点编排：建句柄 → 注入 `extras` → finish/abort → `RunResult.checkpoints` + `resume_lines()` | +180 |
| `checks/baseline.py` | `build_baseline` / `diff_baseline` 增加**可选** `progress` 参数 | +90 |
| `checks/file_integrity.py` | 从 `ctx.extras` 取进度与站点级目标清单 | +51 |
| `cli.py` | 新增 `inspect state progress`（查看 / `--clear`）；`state show` 提示未完成断点 | +93 |
| `config/schema.py` | `engine.resume` 开关；`log_sources[].host`；`targets.host`；绝对路径判定 | +26 |
| `tests/test_engine_checkpoint.py` | **新增** 47 个用例 | 707 |
| `docs/examples/m3_resume_demo.py` | 端到端演示脚本（真实校验器 + 真实文件） | 71 |

新增配置项（全部有默认值，不改旧配置即可用）：

```yaml
engine:
  resume: true        # 关掉等于"中断后从头重算"
targets:
  host: localhost     # 断点会话键的一部分，多目标归集到同一状态库时必须填
```

---

## 四、顺手修掉的五个真问题

做 FR-9.3 时接进去才发现的，都属于"沉默型缺陷"——不报错、只是结果不对。

### 1. `targets.baseline_paths` 从未被注入引擎（**最严重**）

配置里有这一项，`config validate` 也会显示"基线路径 8 项"，但**没有任何代码把它传给
校验器**。而 `rules/builtin.yaml` 里 `file_integrity` 刻意不写 `params.roots`
（"清单属于站点配置"），结果是：

- 内置的完整性规则**永远返回 0 条结论**；
- 报告里和"文件都没被改"长得一模一样。

修法：引擎组装 `Context` 时注入 `extras["baseline_paths"]` 与 `extras["whitelist"]`；
校验器按 `params.roots` → `extras["baseline_paths"]` 取值。两处都为空的规则现在会
出一条 warning："没有巡检目标……这不代表文件没有被篡改"。

### 2. 同一次运行内，同一个文件被算了两遍

`file_integrity` 先 `build_baseline`（采样）再 `diff_baseline`（比对），两次都走进度；
但批量窗口内的结果还没落盘，第二次查不到，于是又算一遍 —— 哈希工作量直接翻倍。
修法：`get()` 在查"上一轮遗留"之外再查"本轮已算"，落盘前也能命中。

### 3. 进度计数出现 7/5

`put` 用 list 累积，同一 path 重复 put 会算两次；`done` 直接取
`len(_stored) + len(_pending)`。演示时一度输出"共 5 个文件、完成 7 个"。
修法：`_pending` 改 dict 按 path 去重；`reused_hashes` 按**文件数**统计而不是命中次数
（采样和比对各命中一次，报"复用 6 个"但只有 3 个文件，用户立刻就不信这个数）。

### 4. `log_sources[].host` 被 `extra="forbid"` 拒掉

契约 §5.5 定了取值链"行内 host > `log_sources[].host` > localhost"，
B 的 `LogSource.from_config()` 也已经在读 `item["host"]`，**但 A 的 schema 里没有这个字段**，
配上去直接报"不认识的键"。等于契约里那条链在配置侧走不通。已补
（`host: str | None`，默认 None）。

### 5. 绝对路径判定只认 `/`

`targets.baseline_paths` 的校验是 `startswith("/")`。目标机是 Linux 没问题，
但开发与演示在 Windows 上跑时 `D:/demo/etc` 是货真价实的绝对路径却被拒 ——
现场演示会先卡在配置校验。已改为同时认盘符路径，相对路径仍然拒绝。

---

## 五、实测数据

```
576 passed, 93% 覆盖率（11 秒）
engine/checkpoint.py   100%
checks/file_integrity.py 98%
config/schema.py        99%
```

端到端演示（`docs/examples/m3_resume_demo.py`，真实文件 + 真实校验器）：

```
[预置] 会话 a207c807b3f73ca7：已完成 3/5，模拟上次被 Ctrl-C 打断
巡检完成 20261112-135159-9d46（incremental 模式，0.0s，1 条规则）
断点续检 file_integrity：复用上次已算的 3 个哈希，本轮只算 2 个（共 5 个文件）
```

新增 47 个用例覆盖：会话键稳定性与构成、进度表幂等、完成即清 / 中断保留、
命中前 stat 复核、同轮复用不重复计算、`resume=false` 不建断点、
无目标清单时出 warning、CLI 查看与清理。

---

## 六、需要与其他成员确认的事项

### B（日志读取 / 预处理 / 哈希校验）

| # | 事项 | 说明 |
|---|---|---|
| 1 | `checks/baseline.py` 的 `progress` 参数 | **可选参数，默认 None，行为完全不变**。只要求对象有两个方法：`get(path) -> (digest,size,mtime) | None`、`put(path,digest,size,mtime)`。B 独立调用不受影响 |
| 2 | `checks/file_integrity.py` 的取数改动 | 新增 `_roots()` / `_whitelist()`：从 `ctx.extras` 读站点配置；白名单**取并集**（站点 + 规则），不是覆盖 |
| 3 | `log_sources[].host` 已补进 schema | 契约 §5.5 那条链现在配置侧可用了，`LogSource.from_config()` 不用改 |
| 4 | `track_source` 进 Reader 协议（v1.3 提案） | **仍在等回复**，`FakeReader` 已补，真实链路还悬着 |

### C（报告 / 告警）

`RunResult.summary()` 新增 `checkpoints` 字段，报告层可直接取：

```python
[{"rule_id": "file_integrity", "session": "a207…", "host": "demo-host",
  "total": 5, "done": 5, "remaining": 0,
  "new_hashes": 2, "reused_hashes": 3,
  "resumed": True, "restarted": False, "status": "completed"}]
```

`status` 为 `pending` 时表示本轮被打断、结论不完整。**报告里必须显式写出来**，
否则"0 条高危"会被读成"没问题"。`RunResult.lines()` 已经这么做了，模板可以直接抄文案：

> 断点已保存 file_integrity：本轮算到 3/5 个文件，下次自动从断点继续
> （结论不完整，不代表没有风险）

---

## 七、已知局限

1. **只对 `file_integrity` 生效**。其它 checker（日志类）不做逐文件哈希，没有断点需求；
   日志源的增量复用是另一套机制（`source_state`，M4 已交付）。
2. **不是流式进度**。批量窗口内（默认 200 条 / 1 秒）的进度会丢，重算量上限就是一批。
3. **状态库必须可写**。`:memory:` 或库损坏时降级为"每轮全量"（`runner._open_state`
   已有该降级路径），断点自动失效但不影响巡检运行。
4. **并发安全**依赖 SQLite WAL + 单写事务。两个引擎实例同时跑同一会话时，
   后写的覆盖先写的 —— 结果仍然是"部分进度"，不会产生错误结论，但也不会都算数。
   设计上同一台机器的定时任务不该并行，未加跨进程锁。
5. `prune_sessions`（清理过期**已完成**会话）已实现但未接入定时任务，
   目前只在测试里调用；未完成的断点永不自动删。
