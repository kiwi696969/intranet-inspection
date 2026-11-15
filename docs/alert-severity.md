# 告警分级标准 v0.3

> 适用范围：内网安全巡检与日志告警系统，全部 Finding 的分级、去重、抑制
> 编制：成员 C（Poppy）　|　v0.3（2026-11-13）　|　取代 v0.2（2026-11-12）第 5 节（补 SMTP / Syslog 通道）
> 代码对应：`src/intranet_inspection/alert/severity.py`、`dedupe.py`

## 0. v0.1 → v0.2 改了什么，为什么改

| # | v0.1 的写法 | v0.2 改为 | 原因 |
|---|---|---|---|
| 1 | 自定义 P0~P3 四级，`critical` 为最高 | **直接使用契约 `models.Severity` 的 `high/medium/low/info`** | 接口契约只有这 4 个值。另建一套枚举会让报告、去重、通道、等保映射各认一套，序列化后对不上（B 在交付说明 §5.3 明确提醒过） |
| 2 | "P0 紧急"独立成一级 | P0 语义**并入 `high`**，靠"不可降级清单"保留"降不下去"的性质 | A 2026-11-08 裁定不给枚举加 `critical`：等级是四处公共输入，加一级要同时改四处，而"失败后成功登录"用 `high` + 标题标注已足够表达 |
| 3 | 硬底线写成"P0 规则最低只能到 P1" | 硬底线只**托底**、不**抬升**（`floor = min(high, base)`） | 否则 `file_integrity` 的"基线外新增文件"（base=medium）会被抬成 high，"不可降级"被误读成"必须升级" |
| 4 | 去重窗口按 P0~P3 分档 | 按 `high/medium/low/info` 分档（15 分钟 / 1 小时 / 24 小时 / 7 天） | 同上，级别口径统一 |

## 1. 设计原则（沿用 v0.1，未变）

1. **级别少而稳定**：只用契约的 4 级，不另造。
2. **级别由规则声明，不由代码判断**：代码里禁止 `if rule_id == "..."`；`rules/builtin.yaml` 的
   `level` 是 base。唯一允许的"按规则"判断是策略参数 `no_downgrade_rules`（配置化，不是 if 分支）。
3. **可计算、可复现**：纯函数，不看当前时间、不做随机，同一输入必得同一输出。
4. **宁可误报，不可静默**：降级/抑制一律留痕（`severity_reason` / `suppressed_reason`）。
5. **可解释**：每条告警输出 `severity_reason`，逐条说明为什么升/降。

## 2. 级别定义

| 级别 | 枚举值 | 含义 | 典型场景 |
|---|---|---|---|
| **高** | `high` | 已发生或正在发生的实质破坏，或存在可直接利用的入口 | 审计被停/被删、空口令账号、关键配置被改、SUID 提权迹象、暴力破解（含失败后成功） |
| **中** | `medium` | 明确的安全缺陷或已发生的入侵尝试 | 基线外新增文件、root 直接登录、Web 目录扫描、日志存在但读不到 |
| **低** | `low` | 加固不足、改进建议 | sudo 反复失败、配置优化项 |
| **信息** | `info` | 只归档，不告警 | 文件内容未变仅 mtime 变化、日志源未找到（工具自身覆盖度） |

数值序：`high=3 > medium=2 > low=1 > info=0`（`Severity.rank`）。**代码中禁止用字符串比较大小。**

## 3. 分级算法

```
final = clamp( base ⊕ 降级因子 ⊕ 升级因子 , 净变化 ∈ [-1, +1] ) → 硬底线托底 → 触顶/触底标注
```

### 3.1 执行顺序（改动顺序即改动结果，不许调换）

| 步 | 动作 | 说明 |
|---|---|---|
| ① | 取 `base_severity` | 规则声明；缺省 `medium` |
| ② | 降级因子 | 每条命中 `rank -= 1` |
| ③ | 升级因子 | 每条命中 `rank += 1` |
| ④ | 净变化截断 | 与 base 相比最多 ±1（`max_shift`，可配） |
| ⑤ | 硬底线 | 不可降级规则：`rank` 不得低于 `min(high, base)` |
| ⑥ | 触顶/触底标注 | high 已是最严重时记 `cap=high`，避免"写着 +1 却没变"被当成算错 |

### 3.2 因子

| 类型 | 因子 | 条件 |
|---|---|---|
| 降级 | `whitelisted` | 命中白名单（资产 + 规则 + 有效期三者匹配） |
| 降级 | `maintenance_window` | 落在声明的维护窗口内 |
| 降级 | `known_exception` | 已登记风险接受（含审批人与到期日） |
| 降级 | `evidence_incomplete` | 证据不足以定性，需人工确认 |
| 升级 | `asset_critical` | 资产 `criticality=critical` |
| 升级 | `persistent` | 7 天内 `occurrences ≥ 3` |
| 升级 | `spread` | 同一规则命中资产数 ≥ 5 |
| 升级 | `compliance_mandatory` | 映射条款属单位测评必测项 |

### 3.3 不可降级清单（配置，不是代码分支）

```python
# alert/severity.py → SeverityPolicy.no_downgrade_rules
uid_zero_account      # 空口令 / 第二个 UID 0 账号
file_integrity        # 关键配置被篡改
cron_suspicious       # 后门持久化
sshd_weak_config      # 鉴别配置失效
```

> v0.1 的"P0 八条"里有 4 条（审计未启用、审计记录被改/被删、审计进程被中断、入侵未报警）本期
> 没有对应规则，因为单机只读巡检拿不到这些证据 —— 这 4 条落在 `8.1.4.3` 的"条款未覆盖"说明里，
> 不在这里硬凑规则。

### 3.4 计算示例（取自实际运行输出）

| 场景 | base | 因子 | 结果 | severity_reason |
|---|---|---|---|---|
| SSH 暴力破解 13 次 | high | 无 | high | `base=high` |
| 同上，落在白名单 | high | `whitelisted` | medium | `base=high → -1 whitelisted` |
| 空口令账号落白名单 | high | `whitelisted` + 硬底线 | high | `base=high → -1 whitelisted → floor=high` |
| 基线外新增文件 | medium | 无（floor 不抬升） | medium | `base=medium` |
| 数据库机关键配置被改 | high | `asset_critical` | high | `base=high → +1 asset_critical → cap=high` |

## 4. 去重与冷静期

```
fingerprint = Finding.fingerprint  （契约层：sha256(rule_id | subject | 稳定身份摘要)[:16]）
```

- **不自己算指纹**：口径只允许有一个。位置（行号）与哈希值不进指纹，否则日志一长、
  文件一改就又成了"新问题"，去重与冷静期全部失效。
- 窗口按**最终级别**分档：

| 级别 | 窗口 | 窗口内行为 |
|---|---|---|
| high | 15 分钟 | 首次通知；每 10 次补一条摘要 |
| medium | 1 小时 | 同上 |
| low | 24 小时 | 只入库（日报） |
| info | 7 天 | 只入库 |

- **`notified_at` 只在真正发出时刷新**。若每次巡检都刷新，冷静期永远不过期，告警再也发不出去
  —— 这条由一个专门的回归测试钉住（`tests/test_alert_dedupe.py::test_quiet_run_does_not_refresh_notified_at`）。
- **抑制 ≠ 丢弃**：被压住的告警进 `bundle.suppressed` 并入库，报告固定输出"本周期被抑制 N 条"。

## 5. 通道与响应

| 级别 | 文件 | JSONL | 邮件（SMTP） | Syslog | 说明 |
|---|---|---|---|---|---|
| high | ✅ | ✅ | ✅ 即时 | ✅ | 邮件主题带 `[高 N]`，一眼能判断 |
| medium | ✅ | ✅ | ✅ 即时 | ✅ | |
| low | ✅ | ✅ | — | ✅ | 邮件不发；平台侧仍留档 |
| info | ✅ | — | — | ✅ | 只入库 / 只做关联 |

**三个通道不是冗余，分工不同**（2026-11-13 落地，`alert/channels/`）：

- **归档**（file / jsonl）—— 全量、可取证。`FileChannel` 每轮一个 JSON 文件，
  `JsonlChannel` 追加式一行一条。**永远排在投递顺序最前面**：网络通道全挂时证据必须还在。
- **通知**（smtp）—— 要人现在动手。默认级别下限 `medium`，`notify_when_empty=False`
  （每轮发一封"无告警"只会让人开始忽略这个发件人，真实告警也跟着被忽略）。
- **关联**（syslog）—— 全量、字段化，送中心日志平台。默认下限 `info` 不砍低危：
  "一个高危前后有多少低危"这类关联分析需要全量，砍掉就分析不了。

三条实现上的硬约束（都有回归测试钉住）：

1. **HTML 正文里所有日志取值过 `html.escape`**。`subject` / `title` 可能是攻击者控制的
   UA 或 URL，原样拼进 HTML 最轻是排版崩，最坏是伪造一条带样式的"已处置"批示。
2. **PRI 必须算 facility**（`local0` + `err` = `<131>`）。RFC 5424 的 TIMESTAMP 统一转
   UTC 再标 `Z` —— 对本地时间直接加 `Z` 是谎报时区，平台侧排序会错 8 小时。
3. **通道失败只记 `delivery_errors`，不吞告警、不中断一轮巡检**。捕获的是 `Exception`
   而不是 `OSError`：漏配收件人抛的是 `ValueError`，只捕 `OSError` 会让整轮巡检打崩。

UDP syslog 是"尽力而为"：发送成功只代表本机交给了网卡。所以**审计取证以文件通道为准**，
syslog 是"顺带送一份给平台"，不是唯一副本（契约 §二「不许因通道故障丢告警」靠的是
多通道并行 + 失败留痕，不是指望 UDP 可靠）。

## 6. 与等保映射的关系

- 每条告警的 `compliance` 由 `rules/compliance.yaml` 按 `rule_id` 注入（契约 §二），checker 不写条款号。
- 无法映射条款的发现（如 `data_source_missing`）标为"安全增强项"，报告单列，**不进合规矩阵**。
- 合规矩阵判定：`high` 命中 → 不符合；`medium` 命中 → 部分符合；`low` / `info` 不计入。

## 7. 反模式清单（评审时逐条对照）

1. ❌ 代码里 `if rule_id == "ssh_brute_force": level = HIGH`
2. ❌ 用字符串比较级别大小（`level > "high"`）
3. ❌ 报告正文里写死"高危"字样 → 必须由 `severity_label` 渲染
4. ❌ 时间用本地时间入库 → 统一 UTC（`datetime` 带 tzinfo）
5. ❌ 指纹里带时间戳/行号/哈希值
6. ❌ 抑制时 `continue` 丢掉
7. ❌ 把日志取值原样拼进 HTML 邮件（必须 `html.escape`）
8. ❌ 通道异常只捕 `OSError`（漏配收件人抛 `ValueError`，会把整轮巡检打崩）
7. ❌ 为了让"覆盖数"好看而给规则乱挂条款

---

*变更记录：v0.1 / 2026-11-07 / 初稿；v0.2 / 2026-11-12 / 对齐契约 4 级枚举、修正硬底线语义、落地去重与冷静期实现。*
