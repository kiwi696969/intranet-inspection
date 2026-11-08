# A 对 B「第 1–3 周交付 v1.4」的评审意见

| 项目 | 内容 |
|---|---|
| 评审人 | A（架构与核心引擎） |
| 被评审 | `intranet-inspection-B-第1-3周v1.4.zip` |
| 评审时间 | 2026-11-08 |
| 结论 | **通过，已合并进主仓库。10 项待确认点全部裁定，其中 1 处实现需修正（已由 A 修）。** |

---

## 一、合并结论

| 检查项 | 结果 |
|---|---|
| 与 A 侧共享文件冲突 | **零冲突**。`models.py` / `context.py` / `cli.py` / `logging.py` / `registry.py` / `pyproject.toml` / `config/example.yaml` / `docs/*.md` / `rules/*.yaml` / 4 份共享样本，逐字节相同 |
| 契约遵守 | 未擅自改契约、未擅自改规则与配置。唯一改动 `.gitignore` +2 行（忽略 `_generated/`），合理 |
| 测试 | 229 个用例全过（1.91s）。合并 A 的修正后 **233 个全过，覆盖率 92%** |
| 打包洁净度 | 无 `.venv` / `__pycache__` / `*.db` / `*.pyc` |
| 代码规模 | 4953 行（src + tests） |

这次交付的质量超出预期：**共享文件零差异**这一条尤其难得。三人并行最容易出的问题就是有人顺手改了别人的文件，这次完全没有。

---

## 二、契约 v1.1 变更（已生效）

四处，全部向后兼容，B 侧代码一行未改。

### 1. `Reader.read_bytes` 入契约 —— 采纳方案 A1

提案论证正确，两个绕法确实都不成立。已写入 `contract.md` §三，并把三条语义（原始字节 / 归档返回解压后 / 只读）钉死。

`conftest.py` 的 `FakeReader` 已补 `read_bytes` 桩（1 行，按 UTF-8 还原）。

顺手采纳了提案第五节的第二条建议：契约里补了一句「`iter_lines` 允许以仅关键字 + 默认值方式扩展参数」。不写这句，后人会以为协议一字不能动，转而去复制实现。

### 2. `Event.fields` 键名 —— 采纳 `docs/event-fields.md`

`CORE_KEYS = (user, src_ip, action, unit, message)` + 7 个可选键，比原设计成熟。特别是「核心键必须存在、缺值填 `None`」这一条，直接消灭了 `fields.get("user")` 和 `fields["user"]` 两种写法并存的隐患。

已把 `contract.md` §二 那行 `ip / user / port / path / status` 改成引用 `event-fields.md`。`rules/builtin.yaml` 里的 `(?P<ip>)` 保持不动——那是正则命名组，与 `Event.fields` 无关，B 的判断是对的。

### 3. `Finding.host` 新增（默认 `localhost`）

多主机巡检必需。靶场三台机，同一规则在不同主机上各命中一次必须是两条告警。带默认值，B 的 `file_integrity` 不用改。

### 4. `Finding.fingerprint` 算法修正 —— **这一处是 A 发现的缺陷**

B 在交付说明第 292 行写「去重靠 fingerprint（不含时间戳，已验证跨轮次稳定）」。**这句在 hash 类发现上成立，在日志类发现上不成立。**

原因：旧算法是 `sha256(rule_id + subject + evidence.summary())`，而 `summary()` 取 `locations[:3]`，形如 `/var/log/auth.log:1221`。B 的 `file_integrity` 传的是 `locations=[path]`（纯路径无行号），所以稳定；但 M4 要写的 `ssh_brute_force` 等日志类规则，`locator` 必然带行号。

实测：

```
同一主机、同一规则、同一攻击源
行号 1221  → 64701bc6da223e94
行号 1450  → ee768a0843a82a7e     ← 指纹变了
```

日志天天增长，行号天天变，于是同一问题每天都被当成新问题。冷静期去重完全失效。

**已改为 `sha256(rule_id + host + subject)[:16]`。位置属于"证据"，不属于"身份"。** 新增 4 条回归测试锁住该行为（`test_fingerprint_ignores_evidence_location` 等），233 个用例全过。

这个缺陷不会在 B 的测试里暴露，因为他写的 checker 恰好不产出带行号的 location。**说明测试必须覆盖"别人会怎么用"，而不只是"自己怎么用"。**

---

## 三、10 项待确认点裁定

| # | 事项 | 裁定 | 备注 |
|---|---|---|---|
| 1 | 归档 `locator` 格式 | ✅ 维持 | 已在调研表 R-4 闭环 |
| 2 | `start_line` 由谁维护 | ✅ **采纳 B 建议** | A 的缓存存 `last_offset + last_lineno`，Reader 只负责从 `start_line` 开始编号。理由：Reader 不该有状态，有状态就无法并发（M4 多线程会踩） |
| 3 | journald / EVTX 是否进 Reader | ✅ **本期不进** | 与 §三「Reader 只认本地文件系统」一致。经 `journalctl` / `Get-WinEvent` 中转导出为文本，属于部署环节，M6 再评估 |
| 4 | `read_bytes` 是否入契约 | ✅ **A1，入契约** | 见上 |
| 5 | 契约标题版本号 | ✅ 改 | 标题已是 v1.1，§八变更粒度按 +1 记 |
| 6 | `size_shrink` / `rotated` 不做静态文件 | ✅ **批准** | 这两者语义是"读取过程中状态变了"，静态文件无法表达。`fixtures/README.md` 的说明由 A 补 |
| 7 | 契约 §二 `ip` → `src_ip` | ✅ 已改 | 按 `event-fields.md` 改，正则组不动 |
| 8 | `log_sources[].format` 取值集合 | ✅ **批准，白名单卡死** | 与 `PARSERS` 键一致。配置校验时不在集合内直接报错——写错格式若解析出 0 条事件，会被误读为"安全" |
| 9 | 多行窗口合并默认是否开启 | ✅ **默认关**，显式配 `merge_window_seconds` | 同意理由：开与不开会让「5 分钟内失败 N 次」的计数结果不同，这种影响判定结果的开关不能有隐含默认 |
| 10 | 基线文件位置与触发 | ✅ **`var/baseline/`，CLI 手动 `--update`** | 绝不自动重建，否则永远检不出变更 |

## 四、新增的 3 条也一并裁定

| # | 事项 | 裁定 |
|---|---|---|
| 8 | `format` 白名单 | 见上，批准 |
| 9 | 多行合并默认关 | 见上，批准 |
| 10 | 基线位置 | 见上，批准 |

（编号与 B 的交付说明一致，第 8–10 条在第六节。）

---

## 五、边界调整：M2 配置解析的范围

B 已经实现了 `LogSource.from_config(item)`，吃 `log_sources[]` 的一项。这与 A 的 M2「配置解析模块」有重叠，划清如下：

| 职责 | 归属 | 内容 |
|---|---|---|
| 单项解析 | **B（已交付）** | `LogSource.from_config` —— 把一项 dict 变成 dataclass |
| 整体校验 | **A（待做）** | 整份 YAML 的 Pydantic schema、`format` 白名单、错误定位（文件+行号+期望类型）、优先级链、热加载 |
| 规则加载 | **A（待做）** | `rules.files` 按序加载、同 id 覆盖记 warning、`overrides` 合并 |

**B 不做改动**，A 的校验层前置在他的 `from_config` 之前：校验先通过，才允许调用 `from_config`。这样写错一个 `format` 会在校验阶段报「第 12 行 format 应为 syslog/clf/nginx/... 之一」，而不是解析出 0 条事件。

---

## 六、下一步

| 谁 | 做什么 | 时点 |
|---|---|---|
| A | 配置解析校验层（Pydantic schema + 错误定位） | M2 收尾 |
| A | 修 `fixtures/README.md` 的 `_generated/` 说明（第 6 条） | 本周 |
| B | 无需返工。M4 可开工，按 `action` + `src_ip` 聚合写 6 条规则 | — |
| B | `SnapshotReader` 时注意：`read_bytes` 返回快照归档里的字节，不是当下文件 | M5 |
| C | 去重可直接用 `finding.fingerprint`，算法已修正为跨轮次稳定 | M3 |
| 全员 | 拉最新主仓库，**不要再基于 v1.4 的 zip 继续改** | 立即 |

---

## 七、给 B 的一句话

代码质量没问题，两次主动提提案（`read_bytes`、`fields` 键名）都提在了点子上，而且都附了「即使被否也不阻塞」的兜底路径——这是很成熟的协作方式。唯一的偏差在指纹那句「已验证跨轮次稳定」，覆盖范围只包括自己产的 Findings。

**下次写「已验证」时，请标注验证范围。** 这次不是你的错，是 B 的 checker 恰好不产出带行号的位置；但标注范围能让下一个人知道哪里还没验。
