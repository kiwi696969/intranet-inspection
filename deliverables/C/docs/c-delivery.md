# C · M3 + M5 交付说明（告警输出 / 等保映射 / 证据链报告）

| 项目 | 内容 |
|---|---|
| 负责人 | C（Poppy）· 告警、合规与质量 |
| 覆盖里程碑 | **M3（第 3 周）告警输出模块 v1**** · **M5（第 5 周）证据链 + Jinja2 报告** · 附带闭环《对接 C》那张三条验收项 |
| 基线版本 | **B 的 `intranet-inspection-B-merge-A-M3M4-v2`（690 用例，A 的引擎 + 12 条规则全实现）**（v1.0 是 `第1-4周v2.1`，v1.1 是 `-v1`(688)，v1.2 跟到 `-v2`） |
| 建议分支 | `feature-alert-report`（从 `dev` 拉出，按契约 §七 提 PR） |
| 交付形态 | 3 个模块（alert / compliance / report）+ 1 份映射 + 2 个工具 + 1 个 CLI 子命令 + 9 个测试文件 + 3 份文档 |
| 自测结果 | **812 passed**（合并包基线 690 + 本侧 122），无 skipped |
| 版本 | v1.2（2026-11-13）—— 跟到 B 的 `-v2` 基线；补齐 SMTP / Syslog 通道；`check_compliance` 收编为 CLI 子命令 |

> **一句话结论**：`hash_diff` 三态、数据源覆盖四态、`action → 条款` 的分工三条全部按 B 的口径落地；
> 告警能分级、能去重、能留痕，报告每条结论都能回原文核对；覆盖 5/11 个控制点，
> 未覆盖的 6 条逐条写了原因。
>
> v1.1 新增的一句话：**「没查到」和「查了没问题」在报告上必须长得不一样** ——
> 未判定条目单列一区、不计入告警数，失败与断点都会让报告头部出现「本轮结论不完整」。

---

## 一、交付清单

| # | 交付物 | 路径 | 对应任务 |
|---|---|---|---|
| 1 | 可解释告警数据模型 | `src/intranet_inspection/alert/models.py` | M3 ·「可解释告警数据模型定义」 |
| 2 | 分级策略 | `alert/severity.py` | M3 ·「分级」 |
| 3 | 去重 + 冷静期 + 状态持久化 | `alert/dedupe.py` | M3 ·「去重」 |
| 4 | 通道路由（JSON / JSONL / 邮件 / syslog） | `alert/channels/` | M3 ·「文件/JSON」+「邮件/平台通知」 |
| 5 | 告警流水线 | `alert/pipeline.py` | M3 · 把上面几步串起来 |
| 6 | 条款映射加载 + 注入 | `compliance/loader.py` | 契约 §二「compliance 由配置注入」 |
| 7 | 合规矩阵 | `compliance/matrix.py` | 报告第三章 |
| 8 | 报告生成 + 模板 | `report/generator.py`、`report/templates/*.j2` | M5 ·「Jinja2 报告模板」 |
| 9 | 映射文件（C 独占） | `rules/compliance.yaml` | M2 延续 |
| 10 | 映射自检（CLI 子命令 + 兼容薄壳） | `cli_compliance.py`、`tools/check_compliance.py` | 提交前自检 + 答辩演示 + 进 CI |
| 11 | **端到端验收脚本** | `tools/c_acceptance.py` | 串起读→查→分级→报告，A 的引擎未到也能验 |
| 12 | 测试 9 个文件（122 条） | `tests/test_alert_*.py`、`test_cli_compliance.py`、`test_compliance_map.py`、`test_report.py`、`test_c_e2e_fixtures.py` | 契约 §六：各人对自己模块写测试 |
| 13 | 分级标准 v0.3 | `docs/alert-severity.md` | 取代 v0.2 第 5 节（补通道） |
| 14 | 本文档 | `docs/c-delivery.md` | — |

代码规模：模块约 2,050 行、测试约 1,250 行、工具约 520 行。**没有为了"看着完整"而分层**：
alert 只有 5 个文件，report 只有 1 个生成器 + 2 个模板。

---

## 二、三条验收项逐条交代（来自「对接 C」那张卡）

### 2.1 `hash_diff` 三态写法 —— 确认可用，报告里逐字呈现

B 的实现与我的报告格式**完全兼容**，没有改动一行：

| 变更类型 | `hash_diff` | 报告里的显示 | `reproduce` |
|---|---|---|---|
| 修改 | `旧 -> 新` | `a6c75dd8… -> 0eacf1b0…` | `sha256sum <path>` |
| 删除 | `旧 -> <missing>` | `21869199… -> <missing>` | `ls -l <path>` |
| 新增 | `<absent> -> 新` | `<absent> -> b716696b…` | `stat <path> && sha256sum <path>` |

为什么接受 `<missing>` / `<absent>` 这两个占位符而不接受空字符串：`Evidence.is_complete()`
把"有 hash_diff"当作证据充分的条件之一，空字符串会被判成证据不足，
于是**删除和新增这两类最该报警的变更反而产不出 Finding**。B 的判断是对的。

实测证据（`var/reports/report-*.md`）：

```
- 哈希差异：`218691994e83fa1a... -> <missing>`          ← 删除（/etc/crontab 被删）
- 哈希差异：`a6c75dd87d1b3603... -> 0eacf1b01a99d649...` ← 修改（PermitRootLogin no → yes）
- 哈希差异：`<absent> -> b716696b5892b946...`            ← 新增（/etc/cron.d/backdoor）
```

### 2.2 数据源覆盖 —— 直接调 `reader.format_coverage()`，不重写排版

报告 `§1 数据源覆盖情况` 的代码块**原样引用** `format_coverage()` 的输出（`generator.coverage_view`
里就只有一行 `format_coverage(bundle.coverage)`）。理由：契约 §5.4 给的是**固定格式**，
报告层再写一遍排版，两边迟早对不上。

四态在报告里的呈现（实测）：

```
数据源覆盖：
auth ✓ tests/fixtures/logs/auth_ubuntu24.log 27 行
      nginx_access ✓ tests/fixtures/logs/nginx_access.log 14 行
      syslog ✗ 候选路径均不存在：tests/fixtures/logs/__no_such_syslog.log
      app_audit ✗ 未找到（optional，跳过）
```

三层保证"读不到 ≠ 没问题"：

1. **摘要页的告警条**：只要有 `missing` / `unreadable`，结论摘要顶部会出现
   `⚠️ 本轮有日志源未读到（syslog）` + 一句"所有'未发现'的结论只对读到的那部分成立"；
2. **`data_source_missing` 走完整告警链路**：不是一个报告字段，而是一条 Finding（缺日志 = info，
   存在但读不到 = **medium**）。理由：`unreadable` 不是"没装这个服务"，是"日志就在那儿却读不了"，
   要么权限配错、要么有人在挡，按 info 处理会被埋在噪音里；
3. **`unreadable` 与 `missing` 从不合并**：B 的 `SourceCoverage.format_line()` 分别输出
   "候选路径均不存在" 与 "无权限读取"，报告的状态表里也分两行、两种措辞。

### 2.3 `action → 等保映射` —— 采纳"用 action 做抓手"，但**不写进 compliance.yaml**

B 的建议对，落地时加了边界：

- **`action` 的 12 值闭集确实够用**：我的 12 条映射逐条对过（上一轮已确认），没有一条需要新枚举。
- **但条件不许进映射文件**。理由是维护成本：一旦把
  「`action == auth_failure` 且同 `src_ip` 窗口内 ≥10 次」写进 `compliance.yaml`，
  改阈值就得改映射文件，改映射又要回头读正则 —— 最后由谁维护说不清。
- 所以分工写成三层（已写进 `compliance.yaml` 文末的注释块）：

| 层 | 归谁 | 只负责 |
|---|---|---|
| `rules/builtin.yaml` + `checks/` | A / B | 判"有没有这件事"（只按 `action` 分支，不出现条款号） |
| `rules/compliance.yaml` | **C** | 判"这件事归哪条要求"（只认 `rule_id`，不碰数据） |
| `alert/` + `report/` | **C** | 把两边拼成证据链与合规矩阵 |

示例口径（写在注释里，供答辩时解释）：

```
action == auth_failure 且同一 src_ip 窗口内 ≥10 次  →  8.1.4.1 身份鉴别
action == log_clear                               →  8.1.4.3 c 审计记录保护
action == config_change                           →  视配置对象（sshd_config → 8.1.4.1）
```

> 这三条**没有**变成代码里的 if 分支：条款归属始终由 `rule_id → clauses` 决定，
> `action` 只是"为什么这条规则该挂这条要求"的依据说明。答辩被问"为什么不按 action 直接映射"时，
> 答案就是：一条规则可能同时踩三条要求（`ssh_brute_force` → .1/.3/.4），
> `action` 无法表达"一次行为同时违反多条"。

---

## 三、M3：告警输出模块 v1

### 3.1 分级：只做"升降一级"，且必须给理由

`evaluate_severity()` 是纯函数，执行顺序固定：

```
base → 降级因子(每命中 -1) → 升级因子(每命中 +1) → 净变化截断(±1) → 硬底线托底 → 触顶标注
```

输出 `severity_reason` 逐条可读，报告里"定级依据"那一行就是它：

| 场景 | 输出 |
|---|---|
| SSH 暴力破解 | `base=high` |
| 同上命中白名单 | `base=high → -1 whitelisted` |
| 空口令账号落白名单 | `base=high → -1 whitelisted → floor=high`（托底，降不下去） |
| 数据库机配置被改 | `base=high → +1 asset_critical → cap=high`（已触顶，如实标注） |
| 基线外新增文件 | `base=medium`（"不可降级"**不**等于"必须升级"） |

> 后两条是这一轮改出来的两个坑：①早期版本用 floor 直接兜底，把 medium 的"新增文件"也抬成 high；
> ②high 之上再 +1 时 reasons 里写着 `+1` 而级别没变，看报告的人会以为算错了。
> 现在分别用 `floor=min(high, base)` 和 `cap=high` 处理，各有测试钉住。

### 3.2 去重与冷静期：抑制**不丢数据**

- 指纹直接用契约的 `Finding.fingerprint`，**不自己算**（口径只允许有一个）。
- 窗口按最终级别：high 15 分钟 / medium 1 小时 / low 24 小时 / info 7 天。
- `notified_at` 只在真正发出时刷新 —— 这条单独写了回归测试，
  因为"每次巡检都刷新"会让冷静期永远不过期、告警再也发不出去（症状极隐蔽）。
- 被压住的告警进 `bundle.suppressed`，报告第 4 节列出"规则 / 对象 / 原因 / 累计次数"。

### 3.3 通道

`FileChannel`（每轮一个 `alerts-YYYYmmdd-HHMMSS.json`，内含 coverage）+
`JsonlChannel`（追加一行一条，喂 ELK/Splunk）。两者输出**同一份** `Alert.to_dict()`。
通道异常不许吞告警：错误进 `bundle.delivery_errors`，报告里显示。

`dry_run=True`（契约默认）时只计算不落盘 —— 影子模式。

---

## 四、M5：证据链与报告

每条告警在报告里固定四段：**定级依据 / 等保条款 / 指纹与次数 / 证据链**。证据链包含

| 字段 | 来源 | 验收要求 |
|---|---|---|
| `locations` | `Event.locator`（`文件:行号`） | 按行号能 `sed -n 'Np'` 直接定位 |
| `raw_lines` | `Event.raw`（最多 5 行） | 原文不经二次加工 |
| `reproduce` | checker 生成 | 复制即可执行 |
| `hash_diff` / `config_ref` | 哈希类 / 配置类 | 三态见 §2.1 |

实测（auth_ubuntu24.log 的暴力破解）：

```
位置：tests/fixtures/logs/auth_ubuntu24.log:4、…:5、…:6、…:7、…:8
复现命令：grep -nE 'Failed password.*from 192.168.96.1' tests/fixtures/logs/auth_ubuntu24.log
```

`sed -n '4p'` 回原文即 `Failed password for invalid user admin from 192.168.96.1` ——
与证据一致，且 `grep -c` 得 13 次、与告警标题"13 次"吻合。这条链路有测试
（`tests/test_c_e2e_fixtures.py`）钉住：**不只断条数，还拿 locator 回原文对照**。

报告章节：`0 摘要` → `1 数据源覆盖` → `2 告警明细（高/中/低/信息 + 未映射增强项）`
→ `3 合规矩阵（含本期未覆盖 6 条及原因）` → `4 被抑制` → `5 复现方法` → `6 口径与局限`。

排版上踩过一个坑并已修：Jinja2 的 `trim_blocks` 会把 `{% for %}` 后的换行吃掉，
把 `- 位置：…- 复现命令：…` 挤成一行 —— 内容都在，但复制命令会带上半句话。
现在列表与代码块在 Python 里 `join` 好再进模板，并有一条测试专门盯这个。

---

## 五、怎么验（三条命令）

```bash
cd intranet-inspection
pip install -e ".[dev]"               # jinja2 已由 A 提到主依赖，不用再加 extra

python -m pytest -q                   # 765 passed
python tools/check_compliance.py      # 映射自检 + 覆盖矩阵（答辩演示用）
python tools/c_acceptance.py          # 端到端：引擎 → 告警 → 合规矩阵 → 报告
```

`tools/c_acceptance.py` 实测输出（2026-11-12，Windows 11 / Python 3.13）：

```
== 2/6 生成演示配置 + 采集基线，然后篡改（修改/删除/新增）==
  配置 var/demo/config.yaml
  基线 var/demo/baseline.json（5 个路径）
== 3/6 跑引擎（并发检查 + 冷静期 + 断点续检，A 的实现）==
  巡检完成 20261112-144850-xxxx（full 模式，0.0s，12 条规则）
  发现：high 8 / medium 2 / low 0 / info 3；冷静期拦截 0 条
  哈希校验 file_integrity：算完 3 个文件
  数据源覆盖：
  auth ✓ tests/fixtures/logs/auth_ubuntu24.log 27 行
        nginx_access ✓ tests/fixtures/logs/nginx_access.log 14 行
        syslog ✗ 未找到，候选：tests/fixtures/logs/__no_such_syslog.log
        app_audit ✗ 未找到（optional，跳过）
  [补] file_integrity 差异 3 条（引擎侧未注入 baseline_path，见第九节）
== 4/6 告警层：条款注入 → 分级 → 去重 → 落盘 ==
  告警 14 条（高 10 / 中 3 / 低 0 / 信息 1），抑制 0 条，未判定 3 项
  运行平台：Windows 11 AMD64（权限位可信：False）
  结论完整：False
...
覆盖 5/11 个控制点
```

**v1.1 与 v1.0 的差别，一张表说清**（左列是 v1.0 那份报告的 18 条）：

| 项 | v1.0（旧口径） | v1.1（本次） | 为什么变 |
|---|---|---|---|
| `sudo_failure` | 出现 1 条（阈值 5 却只命中 3 次） | **0 条** | B 2026-11-12 修掉 `threshold` 短路 bug |
| 权限过宽 ×3 | 3 条 high（`/etc/passwd` 0o666 等） | **不计入告警** | Windows `st_mode` 是合成值，那是平台差异不是漏洞（B v2.3） |
| SUID / 权限类 | 无提示 | **2 项「无法判定」**（单列，不计数） | 同上；"判不了"要显式说出来 |
| 未实现规则 | 混在失败清单里 | **单列「规则未实现」** | 没查 ≠ 没问题（A 2026-11-12） |
| 报告头 | 无平台信息 | **运行平台 + 平台口径**两行 | 供读者自己解释"为什么没有权限类告警" |

演示树是 `var/demo/target`（脚本自动生成，只写不删），靶场上把配置里
`rules.overrides` 那段删掉，规则就按 `builtin.yaml` 的真实路径跑。

---

## 六、需要 A / B 知道的四件事

### 6.1 我改了 B 的一个文件（一行，报告要用）

`src/intranet_inspection/preprocess/pipeline.py` → `iter_events()`

```diff
         for lineno, text in reader.iter_lines(path):
+            coverage.lines += 1        # ← 新增
             self.stats.lines += 1
```

**原因**：`track_source()` 建了 `SourceCoverage`，但逐行读取时只累加 `stats.lines`，
没累加 `coverage.lines`。后果不是报错，而是契约 §5.4 要求的 `auth ✓ /var/log/auth.log 4412 行`
里的行数**恒为 0** —— 而"读到了多少行"正是"读到但没问题"与"没读到"的分界证据。
B 的 `test_reader_sources.py` 没覆盖这条（它直接调 `read_source()`，走的是另一条路），
`iter_events` 这条路径漏了。

### 6.2 `Severity` 不加 `critical`，但 P0 的语义我另有用处

A 已裁定不加（B 也提过同一问题）。我的处理：P0 语义并入 `high`，
靠"不可降级清单"保留"降不下去"的性质。**这改变了 v0.1 分级标准的第 2 节**，
已写进 `docs/alert-severity.md` §0 的变更表，答辩时照那张表说即可。

### 6.3 合规矩阵按"实际启用"算覆盖，不按"规则存在"算

`build_matrix(..., enabled_rule_ids=...)`：三条 Web 规则默认 `enabled: false`，
所以它们**不算进覆盖数**（否则"7 条规则覆盖入侵防范"里有一半没在跑，最容易被追问）。
现在 `check_compliance.py` 会把这种情形标成「预留」，不叫「已覆盖」。

### 6.4 `Finding.host` —— v1.1 起改为直接取用，不再兜底

A 在 2026-11-12 确认 `models.py` 里 `host` 已稳定存在（且进了指纹，`FINGERPRINT_ALGO = 3`），
所以 `Alert.host` 改成 `str(self.finding.host or "localhost")`：

```diff
-        return str(getattr(self.finding, "host", "localhost") or "localhost")
+        return str(self.finding.host or "localhost")
```

v1.0 那层 `getattr` 兜底是为了让 C 的分支能在旧包上跑。现在两边一致了，兜底反而有害 ——
它会把"字段丢了"这种契约破坏悄悄掩盖成 `localhost`，而指纹里已经含 host，
掩盖的后果是多主机结论被合成一条（B 2026-11-12 说的漏报）。

**顺带一个 C 侧实测到的缺口**（留给 A）：引擎目前只把 `_host` 用于断点会话键，
**没有写进 `Finding.host`**，所以 checker 产出的每条结论 `host` 都是 `localhost`。
配置里的 `targets.host` 与 `log_sources[].host` 拿不到这条链上。单机演示无感，
多主机归集时"指纹含 host"实际上不生效。详见第九节。

---

## 七、遗留（如实列出）

| 项 | 状态 | 说明 |
|---|---|---|
| 引擎调度 | **已闭环** | A 的 M3+M4 已合入主干；C 侧 `bundle_from_result()` 直接吃 `RunResult`，用鸭子类型、不 import engine（层次不能倒） |
| SMTP / Syslog 通道 | 第 4 周 | `alert/channels/base.py` 已定协议，加通道不改流水线 |
| 跨资产扩散升级（≥5 资产 +1 级） | **12-11 补上** | 标准 §4.2 的"扩散"因子。`severity.py` 早就写了 `affected_assets >= spread_threshold`（默认 5），但 `pipeline.py` 两处构造 `FindingContext` 都**没填** `affected_assets`，默认 1 —— 判据写了、单测也直接喂 9 能升一级，线上却永远走不到。现改为按 `rule_id` 统计 distinct `host` 填入；单机所有 host 恒 `localhost`，计数 1，既有判定一条不变。5 条用例，含"一台机命中 5 次不算扩散""五条不同规则各占一台不互相抬级"两条反向 |
| 聚合告警（≥5 资产**合并成 1 条**） | 仍未做 | 与上一行**不是一回事**，别混着说：合并要跨主机收敛成单条 Alert，涉及指纹合并与报告结构改造。本期单机验收不需要 |
| 白名单 / 维护窗口 | **已接配置** | 引擎把 `targets.whitelist` 注入 `extras`，`file_integrity` 侧取并集生效；分级层的 `whitelisted` 因子仍等配置层给信号 |
| 真实靶场跑一遍 | 未做 | 当前结论全部来自样本日志 + 构造的基线目录，与 B 的状况一致 |
| 报告里"P0"字样 | 已清除 | 全文只有 高/中/低/信息，避免答辩时两套说法 |
| **`raw_lines` 截断标记** | **等 A 定** | A 问"5 行够不够、要不要给个 boolean 标记"。C 的回答见第九节 9.4 |

---

## 八、给 A、B 的确认清单

| # | 事项 | 找谁 | 我的建议 |
|---|---|---|---|
| 1 | `preprocess/pipeline.py` 那一行 `coverage.lines += 1` | B | 直接合；不放心可加一条断言 `iter_events` 后 `coverage.lines == 文件行数` |
| 2 | `Alert`/`AlertBundle` 放在 `alert/models.py` 而不是契约层 | A | 它们只是 `Finding` 的运行期包装 + 转发字段，**不进契约**；契约层不需要为一个视图加字段 |
| 3 | `data_source_missing` 的级别 | A | 缺失=info、无权限=medium。契约 §5.3 只写了 info，我把 `unreadable` 提高一级，理由是"日志在但读不到"不是缺服务 |
| 4 | `report` 依赖 jinja2，`pyproject.toml` 里是 optional extra | A | 打包时确认 `[report]` extra 会被装；或把 jinja2 提为硬依赖 |
| 5 | `tools/check_compliance.py` 我重写了（保留你原有的 6 类校验，矩阵改为复用 `compliance.matrix`） | A | 两边各写一份矩阵排版，迟早出现"CI 说 4/10、报告说 5/10" |
| 6 | `rules/compliance.yaml` 里 `file_integrity` 的 note 恢复了 11-08 的定论 | A | 你合入时那版写的是"待 targets 定稿后补"，与定论不符；我改回"不挂 8.1.4.7 / 8.1.4.3 c"并写明依据 |

---

## 九、2026-11-12 增量（接到最新主干 + 「未能判定」区块）

### 9.1 五条口径落地

| # | 口径来源 | 落地方式 | 落在哪 |
|---|---|---|---|
| 1 | B 2026-11-10 / 11-12：三类 INFO 不是"通过" | 新增 `undetermined_reason()` 识别语义锚点，未判定条目**不计入告警数**，单列 0.5 节 | `alert/models.py`、两个模板 |
| 2 | 契约 v1.1：`unreadable` 按轮聚合、`missing` 逐条 | `escalate_unreadable()`：把引擎的 info 提到 **medium** 并合成一条（subject 固定 `log_source:unreadable`，指纹跨轮稳定） | `alert/pipeline.py` |
| 3 | A 2026-11-12：`checkpoints.status=pending` 必须写"结论不完整" | `bundle.conclusion_complete` + 报告头部告警条 + 0.6 断点续检节 | `AlertBundle`、`report/generator.py` |
| 4 | B 2026-11-12：报告要写运行平台 | 报告头两行：`运行平台` + `平台口径`；第 6 节局限加第 4 条 | `running_platform()`、模板 |
| 5 | A 2026-11-12：`Finding.host` 已稳定 | `Alert.host` 去掉 `getattr` 兜底，直接转发 | `alert/models.py` |

「未判定」的四类来源分开列，因为**处置动作完全不同**：

| kind | 含义 | 谁的问题 | 是否计入告警数 |
|---|---|---|---|
| `data_source` | 日志源 `missing` / `unreadable` | 站点配置或账号权限 | **计入**（info / medium 各一次） |
| `check` | 跑到了但判不了（权限位未知 / shadow 不可读） | 巡检账号权限或平台 | 不计入 |
| `resume` | 断点没跑完 | 本轮被打断 | 不计入 |
| `unimplemented` | 根本没有 checker | 规则未实现 | 不计入 |

> 第 4 行那个 `unimplemented` 是 A 特别强调的：`unimplemented > 0` 时报告不能写「无问题」，
> 它和 `coverage` 里的 `missing` 是同一类东西 —— **看起来干净，实际是没查**。

### 9.2 我动了 B 的三处（都是一行级，请合并时确认）

| # | 文件 | 改动 | 为什么必须改 |
|---|---|---|---|
| 1 | `config/schema.py` | `LogSourceConfig._check_candidates`：`item.startswith("/")` → `_is_absolute_path(item)` | 同文件里 `_is_absolute_path` 已支持盘符，但这一处漏改。后果：**Windows 上任何日志源都配不上**，配置校验直接判"必须是绝对路径"。C 侧演示第一次就卡在这里 |
| 2 | `checks/file_integrity.py` | 删掉重复的 `for path, old_mtime, new_mtime in diff.touched:` 整块 | 合并时同一段粘贴了两遍，`ignore_mtime: false` 时**每条 mtime 提示产出两份**（实测 `mtime 1794494805 -> 1794494856` 出现两条）。测试用 `in` 断言，所以没红 |
| 3 | `rules/compliance.yaml` | `sql_injection` → `web_injection` | A 已把规则改名，映射键不改就报「拼错或规则已删除」，而且 `web_injection` 会变成「该挂未挂」。这是 C 独占文件，已自行修好 |

### 9.3 三处集成缺口（C 不擅自改，交 A/B 定）

**① 引擎没有注入 `baseline_path`，`file_integrity` 在引擎里恒为空转**

`FileIntegrity._baseline_from_context()` 的优先级是 `extras["baseline"]` → `extras["baseline_path"]` → 现场采集，
而 `runner.py` 只注入了 `baseline_paths`（目标清单）和 `whitelist`。结果是**每轮都现场采集当基线，
差异恒为空 → 0 条结论**。在报告上它和"文件没被改"长得完全一样，属于沉默型缺陷。

建议：`targets` 加 `baseline_file`（默认 `var/baseline/baseline.json`），引擎注入 `extras["baseline_path"]`。
C 侧验收脚本目前在自己补算这一段（`tools/c_acceptance.py` 3.5 步，有注释标明可删）。

**② `Finding.host` 恒为 `localhost`，指纹里那一节没起作用**

`runner.py:282` 取了 `self._host`，但只用于断点会话键；`runner.py:455` 用 `host=finding.host` 写状态，
没有任何一处把 `targets.host` 或 `log_sources[].host` 填进 Finding。于是：

- 所有 checker 产出的 `host` 都是默认值；
- 指纹 `sha256(rule_id|host|subject|...)` 里的 host 是常量，**A 2026-11-12 修的"多主机不撞指纹"在真实链路上不生效**；
- 报告里"主机"一列（如果按 Finding 取）也是 localhost。

最省事的补法：`_collect_findings()` 里统一 `finding.host = self._host`（checker 不填，符合 A 定的"ctx 注入"），
需要按源区分时再用 `log_sources[].host` 覆盖。

**③ 六个 checker 收不到规则的 `level`（B 2026-11-12 提出的设计缺口）**

`suid_scan` / `perm_scan` / `passwd_audit` / `config_audit` / `cron_scan` / `file_integrity` 的 params 里没有 `level`，
引擎按 dataclass 字段过滤时把它丢掉了。所以站点把某条规则改成 `level: low` 既不生效也不报错。

B 倾向"给这 6 个 params 加 `level` 字段"，C 同意，并补一句：**只要加了，`severity.py` 不用动** ——
它的入参就是 `base_severity=finding.level`，规则级 level 一旦落到 Finding 上，分级层自动跟着走。
在加之前，C 侧不做"按规则名硬编码覆盖"（那会变成第二套等级来源，违背 `severity.py` 的铁律 2）。

### 9.4 回 A 的两个问题

**① `raw_lines` 5 行够不够、要不要给"被截断"标记** —— 要，但不是给 boolean，给数字。

理由：报告里读者需要判断的是"这条证据我能不能拿去复现"，5 行和 500 行对他的决策没差别，
**"还有 N 行没显示"才影响判断**。所以建议 `checkpoints` 同级加 `raw_lines_total: int` /
`raw_lines_shown: int`，报告渲染成「原始行（显示 5/37 行）」。给 boolean 只能表达"截断过"，
说不出"截了多少"，而"截了 32 行还是 1 行"恰恰是会不会漏掉关键行的分界。

**② 冷静期要不要在通道层再判一次** —— 不要，接受 A 的建议。

理由和 A 一致：引擎已按指纹判过，结果在 `suppressed` 里。通道层再判一次，两套冷却窗口必然不同步，
最终会出现"引擎说抑制了、文件通道又写了一条"，这是最难查的那种不一致。
C 侧的 `dedupe` 已经做到"抑制也入库"（`bundle.suppressed` + 报告第 4 节），所以不存在"漏通知且无痕迹"。
如果将来真的需要独立判定，C 可以把被抑制项的指纹一并输出，但不建议现在就做。

### 9.5 实测数字 vs B 的推演

B 2026-11-12 22:16 按 C 的 demo 树推了一张表（高 9 / 中 4 / 信息 3 / 总 16），并要求"重生后自己核一遍"。
实测（`tools/c_acceptance.py`，2026-11-12 22:48）：

| 项 | B 推演 | C 实测 | 差异原因 |
|---|---|---|---|
| 高 | 9 | **10** | C 的 demo 树多一条 `file_integrity` 的**删除**（`crontab` 被删 → high）；B 的树里那条是修改 |
| 中 | 4 | **3** | 同一处改动落在另一个等级（新增文件 medium、`ssh_root_login` medium、`sshd_weak_config` 的 `PasswordAuthentication` medium） |
| 信息 | 3 | **1 计入 + 2 未计入** | B 把 `suid_scan` / `perm_scan` 两条「无法判定」算进信息数；C 按同一份建议把它们**移出告警数**单列，所以计入的是 1 |
| 告警总数 | 16 | **14（+3 项未判定，原始产出 17）** | 口径差异见上一行；`sudo_failure` 假阳性两条口径下都已归零 |
| 8.1.4.2 命中 | 2 | **4** | C 的 demo 里 `uid_zero_account` 两条（UID 0 + 空口令）都挂 .1/.2，加上 `suid`/`perm` 的未判定条目，矩阵按 `.2` 数到 4 |
| 8.1.4.4 命中 | — | **9** | 含 `file_integrity` 三条、`cron_suspicious` 一条、web 两条 |

一句话：**数字对不上是树不一样 + 口径不同，不是缺陷**。两边都同意"权限类三条假阳归零"这个方向，
C 这里只是把"归零"和"移出告警数"两步都做了，并在报告里写明。

---

## 十、2026-11-13 增量（通道补齐 + 自检收编 + 基线对齐 `-v2`）

### 10.1 基线跟到 B 的 `-v2`（690 → 本侧 812）

`-v2` 相对 `-v1` 只变 5 个文件，其中能影响 C 的只有两处：

| 文件 | 变化 | 对 C 的影响 |
|---|---|---|
| `rules/builtin.yaml` | `max_mode: "0o755"` 加引号；wget 正则改 `wget\s+.*\|\s*(ba)?sh` | 无。C 的 demo 用 `curl`，两条正则都命中 |
| `preprocess/pipeline.py` | `track_source` 降级（最小 Reader 也能解析） | 无。C 不直接调它，但**报告的行数统计因此更可靠** |
| 两个 B 侧测试 + B 的说明文档 | — | 无 |

我的三处改动（`config/schema.py` 的盘符校验、`file_integrity.py` 的重复块、`compliance.yaml` 的 `web_injection`）在升级后逐一核对仍在（`grep` 结果在内网盘交付包的可复现脚本里）。

### 10.2 SMTP / Syslog 通道落地（M3「告警输出」的最后一块）

原计划第 4 周，之前只有 file / jsonl。现在 `alert/channels/` 四类通道：

| 通道 | 定位 | 级别下限 | 关键约束 |
|---|---|---|---|
| `FileChannel` / `JsonlChannel` | **归档**（可取证） | 全量 | 投递顺序第一，网络全挂时证据必须还在 |
| `SmtpChannel` | **通知**（要人现在动手） | `medium` | `notify_when_empty=False`；HTML 全字段转义 |
| `SyslogChannel` | **关联**（送日志平台） | `info`（不砍低危） | PRI 含 facility；RFC 5424 时间转 UTC |

三条我认为值得单独说的判断：

**① 邮件默认不发"无告警"**。每轮一封"本轮无告警"听起来负责，实际结果是三天后收件人开始忽略这个发件人，真实告警到达时也一样被忽略。要心跳就把 `notify_when_empty` 打开，让它成为一个明确的选择。

**② syslog 不砍低危，邮件砍**。表面上不一致，其实是分工：邮件回答"要不要现在叫醒人"，syslog 回答"这批数据里高危前后有多少低危"。后者是关联分析的前提，砍掉就没得分析。

**③ UDP syslog 不可靠，所以它不是唯一副本**。`sendto` 成功只代表本机交给网卡了。审计取证仍以文件通道为准 —— 契约 §二「不许因通道故障丢告警」靠的是多通道并行 + 失败留痕，不是指望 UDP。

### 10.3 修掉一个我自己埋的坑：通道异常只捕 `OSError`

原来写的是：

```python
try:
    channel.emit(bundle)
except OSError as exc:            # ← 只兜网络错误
    bundle.delivery_errors.append(...)
```

但 `SmtpChannel.emit` 在**漏配收件人**时抛的是 `ValueError`。后果是：一轮巡检已经算完告警、存完状态、文件通道也落完盘，最后因为一个通道配错了直接把整轮打崩 —— 前面所有结论一起作废。

改成 `except Exception`（`KeyboardInterrupt` / `SystemExit` 属 `BaseException`，不会被吞）。

**这条是反向验证抓出来的**：我先写的测试里通道抛 `OSError`，改回 `except OSError` 之后测试**仍然是绿的** —— 说明测试只覆盖了一半。补了 `test_pipeline_records_non_oserror_channel_failure` 之后，改回旧实现立刻 1 条红。

### 10.4 `check_compliance` 收编为 `inspect compliance check`

A 2026-11-12 的定论：「进 CI 要跑的东西就不是一次性脚本，留在 `tools/` 会永远停在'某人本地能用'」。

- 逻辑全部移到 `src/intranet_inspection/cli_compliance.py`（`run_check()` 纯函数 + typer 外壳）
- `cli.py` 注册 `compliance` 子命令（两行）
- `tools/check_compliance.py` 保留为**薄壳**（约 70 行），只做"定根目录 + 转参数 + 给退出码"

顺手修掉原实现的一个真缺陷：`errors` / `warnings` 是**模块级全局 list**。单次脚本跑看不出来，
但在 CLI（同进程可多次调用）和测试套件里会把上一轮的错误带进下一轮结论。现在 `CheckResult`
是每次调用新建的 dataclass，有 `test_run_check_is_stateless_across_calls` 钉住。

### 10.5 时间口径统一（一个会被追问的细节）

同一轮巡检，报告里写 `14:13`（本地），邮件主题原本写 `06:13`（UTC 原始值）——收件人第一反应是"这是上一轮的吧"。现在：

| 位置 | 口径 | 理由 |
|---|---|---|
| 报告 | 本地时间 | 与 `report.generator._fmt` 一致（`astimezone()`） |
| 邮件 | 本地时间 | 收件人看的是自己的表 |
| syslog | **UTC + `Z`** | RFC 5424 要求带时区；对本地时间直接加 `Z` 是谎报时区，平台侧排序会错 8 小时 |
| 状态库 / JSON | UTC（ISO 8601 带偏移） | 机器读的，不该随部署时区变 |

### 10.6 本机实测（`tools/c_acceptance.py`）

```
通道投递：
  file    16 条
  jsonl   16 条
  smtp    13 条
  syslog  14 条
  邮件主题 → [内网巡检] [高 10] 告警 13 条（高 10 / 中 3 / 低 0 / 信息 0） · localhost · 2026-11-13 14:13
  syslog   → <131>1 2026-11-13T06:13:07Z localhost intranet-inspection - - - rule="cron_suspicious" ...
告警 14 条（高 10 / 中 3 / 低 0 / 信息 1），抑制 0 条，未判定 3 项
运行平台：Windows 11 AMD64（权限位可信：False）
结论完整：False
```

**14 vs 13 vs 16 的三个数字都不同，是设计而非 bug**：

- `16` = 区块全量（含 1 条 info + 2 条未判定条目，它们进归档但不算告警）
- `14` = 计入告警数（未判定移出）
- `13` = 邮件实际发的（排除了 1 条 info）

### 10.7 反向验证（4 条，改坏即红）

| # | 变异 | 结果 |
|---|---|---|
| 1 | HTML 不做 `html.escape` | 1 条红 ✓ |
| 2 | syslog PRI 不算 facility | 2 条红 ✓ |
| 3 | 通道异常改回只捕 `OSError` | 1 条红 ✓（补用例之前是绿的） |
| 4 | 邮件不按 `min_severity` 裁剪 | 2 条红 ✓ |

---

*验收以第 5 节三条命令的实际输出为准；报告样张在 `var/reports/`，告警归档在 `var/demo/alerts/`。*

---

## 十一、2026-11-13 15:22 增量（回应 A 14:40 / 14:57 / 15:00 三条）

本轮**只动 C 侧三处**（报告模板、报告生成器、告警模型的断点判定），契约层与引擎一行未改 —— `Evidence` 的 `raw_lines_total` / `raw_lines_shown` 由 A 在主干加（契约 v1.3），C 只消费。

### 11.1 断点续检三支：修掉一个「把好数据变成可疑数据」的 bug

A 14:40 指出 `0.6` 只呈现了 `completed` 一支。查代码后发现，比"少写两支"更严重：

**原实现的判定是 `status == "completed"` 才算跑完，其余全进 `else` → 输出"结论不完整"。**
而 `resumed`（续上了、用旧哈希跑完）正是跑完的一种。后果不是漏报，是**一份完整的报告
自己声称结论不完整**：读者会去重跑一轮补数据，而这一轮该看的都看了。

| status | 报告文案 |
|---|---|
| `pending` | 断点已保存 …本轮算到 3/5 个文件（结论不完整，不代表没有风险） |
| `resumed` | 断点续检 …复用上次已算的 4 个哈希，本轮只算 1 个（共 5 个文件） |
| `completed`（有复用） | 同上 |
| `completed`（无复用） | 哈希校验 …算完 3 个文件 |
| 缺失（老快照 / 手工构造） | 看 `resumed` 标志兜底 |

**优先级是刻意的**：`pending` 最硬，即使 `resumed: true` 也按"结论不完整"报 ——
A 22:10 的样例里就是 `resumed: true` + `status: pending`（续上了，但这一轮又被中断）。
若按"任一信号亮起即算跑完"，没跑完的那部分会被读成"查了没问题"，正是整个「未能判定」
区块要防的事。

`pending` 按 A 的建议**并进 0.5 区**（`kind=断点未跑完`、未计入告警数），0.6 只留一句
提示并注明"已并入 0.5 区"，不另开一节、不重复计数。

`alert/models.py` 新增 `FINISHED_CHECKPOINT_STATUS = ("completed", "resumed")`，
`pending_checkpoints` 与 `report/generator.py` 共用它 —— 一处判定写两遍迟早不一致。

### 11.2 §6 第一条：给"级别由规则声明"加上例外

文件 / 配置类 6 个检查项（`suid_unexpected`、`world_writable_sensitive`、`uid_zero_account`、
`sshd_weak_config`、`cron_suspicious`、`file_integrity`）的等级由检查项自身判定，
规则级 `level` 对它们不生效。md 与 html 两个模板同步改。

在 A 给的文本后补了一句现场一定会问的：**"现场把某条改成 low 而结论没变，
是这 6 项而不是配置没生效"** —— 只说"不生效"会被追问"那我改了为什么没反应"。

### 11.3 `raw_lines_total` / `raw_lines_shown`：消费侧落地（A 14:57）

报告里原来只写"原始行："，boolean 也表达不了"截了 32 行还是 1 行"。现在渲染成：

```
- 原始行（显示 5/37 行）：
- 原始行（显示 5 行 · 总数未统计）：        ← 总数未知时
```

三条口径逐条落：

| 口径 | 实现 |
|---|---|
| `None` 与 `0` 不等价 | `total is None` → "总数未统计"；`total == 0` → "显示 0/0 行" |
| 不许拿 `len(raw_lines)` 冒充总数 | 只在 `shown is None` 时用 `len()` 补**显示数**，分母绝不用它 |
| 两个数不进指纹 | 有专用用例：`total=37/shown=5` 与 `total=3/shown=1` 的指纹必须相同 |

括号用「·」分隔而不是再套一层：模板已写成「原始行（{{ label }}）」，
返回带括号的字符串会渲染成「（显示 5 行（总数未统计））」。

字段用 `getattr(..., None)` 读：C 的基线是 B 的 `-v2`，`Evidence` 上还没有这两个字段，
A 合入后自动生效、合入前退化为"总数未统计"——**既不崩，也不会悄悄拿 len 顶替**。

### 11.4 一个判定方法上的坑：盘上文件的 `size` 字段是脏的

B 的 `-v2` 合并包内 `rules/compliance.yaml` 是 **2311 B 旧副本**（`clauses` 只到 8.1.4.4、
9 条映射、零 Web 映射），A 的主干从 M2 起一直拿的是这份。我 14:31 已把盘上那份覆盖成
10046 B 完整版。

**但盘上目录列表返回的 `size` 字段对该文件恒为 2311，与实际内容不符**，A 据此判断
"我的覆盖被盖掉了"。实测（15:18 下载）：

```
10046 B，md5 2d2a5385c5ccd4cf7bb405a5823c4d28  ← 与本地 rules/compliance.yaml 一致
12 条映射，10 个条款标题（8.1.4.1 ~ 8.1.4.10）全在
```

所以核对这类文件**只能看下载后的字节数与计数，不能看列表里的 size**：

```bash
curl -sSL -o /tmp/c.yaml "<download_url>"
wc -c </tmp/c.yaml                              # 10046
grep -c '^  [a-z_]*:' /tmp/c.yaml               # 12
grep -o '"8\.1\.4\.[0-9]*":' /tmp/c.yaml | wc -l # 10
```

### 11.5 验证

```
pytest 全量：821 passed（原 816，新增 5 条）
新增用例：显示 M/N 行 / 总数未知不编造分母 / total=0 不等于 None /
          报告正文出现「原始行（显示 5/37 行）」/ 计数不进指纹
tools/c_acceptance.py：6 项自检全 [ok]
报告：var/reports/report-20261113-152220.md（25882 B）
```

---

## 十二、2026-11-13 18:27 增量（响应 A 18:12 / B 16:04·16:18）

本轮只动报告层与告警层，契约层、引擎、checker 一行未改。

### 12.1 新增「1.2 检查项覆盖」：把 0 条的三种来源拆开

**问题**：报告头写「命中规则数 10」，但启用的是 12 条 —— 剩下 2 条是 0 条。
**0 条有三种来源，在告警区里长得一模一样**：

| 来源 | 实际上是什么 | 报告原来怎么写 |
|---|---|---|
| 跑了、没命中 | 查了，没问题 | 什么都不写 |
| 依赖的日志源没读到 | **没查成** | 什么都不写 |
| `file_integrity` 没基线 | **没查成** | 什么都不写 |

契约 §5.4 只对**日志源**作了「读到 ≠ 没问题」的要求，但同一件事在**检查项**维度上更隐蔽：
日志源那一层至少有 `✓ / ✗`，检查项这一层是**什么都没有**。

**实现**（`alert/models.py::AlertBundle.rule_coverage()`）：

| 判断 | 触发条件 |
|---|---|
| `未执行` | 引擎报 `error` / `timeout` / `blocked` / `unimplemented` |
| `未查到` | 规则跑了，但它依赖的日志源本轮 `missing` / `unreadable` |
| `无法判定` | `file_integrity` 0 条且**没有任何 hash checkpoint**（= 没配基线） |
| `已执行` | 其余，含「0 条且源正常」= 查了没问题 |

判据用「有没有 hash checkpoint」而不是「有没有注入 baseline_path」：C 侧拿不到引擎的 extras，
但 checkpoint 是引擎吐出来的事实 —— **有 checkpoint 且跑完，说明哈希真算了，0 条就是真没差异**；
一条都没有，才是"根本没比"。这样引擎修好后这张表会自动变，不需要改代码。

`rule_runs` 由 `bundle_from_result()` 从 `RunResult.tasks` 构造，模板 `report.md.j2` /
`report.html.j2` 各加一段。老调用不传 `rule_runs` 时整节不渲染（有备用例）。

### 12.2 写这张表时抓到的自相矛盾

第一版直接用 `TaskResult.findings` 计数，报告立刻出现：

```
§1.2   file_integrity | 已执行 | 0 条 | 已读取、未命中（查了，没问题）
§2     file_integrity · 基线外新增文件 ×3
```

起因是 `tools/c_acceptance.py` 在引擎之后**自补**了一批 `file_integrity` 结论
（引擎侧没注入 `baseline_path`，所以 `task.findings` 是 0）。同一份报告里，
表说 0 条、正文列 3 条 —— 答辩时一眼就被看穿。

改为 **取 `task.findings` 与 bundle 自身条目数（含被冷静期抑制的）的较大者**，并加了两道闸门：

- 用例 `test_compensated_findings_count_matches_report_body`
- `c_acceptance.py` 自检第 7 项「覆盖表与正文一致」

### 12.3 B 的 `intranet-inspection-B-v4.zip` 拆包实测

A 18:12 怀疑 B 的包与说明不是同一棵树，我拆包核对：**成立**。

| 项 | 实测 |
|---|---|
| `alert/` `report/` `compliance/` 代码 | **全是 0 字节空 stub**（139 条目中只有 4 个 `__init__.py`）|
| `scripts/demo_site.py` | 没有 |
| `tools/c_check.py` / `tests/test_report.py` | 没有（这两个属 C）|
| `docs/contract.md` | 仍是 **v1.2** |
| `FINGERPRINT_ALGO` | grep 无命中 |
| `Evidence.raw_lines_total` | 有（3 处）✅ |
| `rules/compliance.yaml` | 10046 B / 12 条 ✅ |

**结论：B 的包不能当最终集成包** —— 报告层为空。集成只能二选一：

1. 以 C 的树为底，把主干的 `config/ engine/ checks/ reader/` 合进来；
2. 以主干为底，把 C 的 `alert/ report/ compliance/` 三个目录**整块**覆盖上去。

### 12.4 `tools/check_compliance.py` 的分叉

| | 入口 | 逻辑位置 |
|---|---|---|
| C（现状） | `inspect compliance check` | `src/intranet_inspection/cli_compliance.py` |
| B（16:04） | 独立脚本 | `tools/check_compliance.py`，改成走 `engine.params.instantiate()` |

同名文件、两套逻辑。**集成以子命令那份为准**，`tools/` 的薄壳保留做兼容。

### 12.5 两条 failed 的取向（`test_cli.py` 属 A，仅表态）

`test_run_default_is_dry_run` / `test_run_no_dry_run` 跑真实 `/etc/passwd` 得到 30 条高危，
`--fail-on-high` 默认 True → 退出码 1。

**改用例，不改默认值。** `--fail-on-high` 是 FR-10.4 写明的，"有高危就非零退出"是 cron
告警联动的前提；改成读配置等于把唯一能让运维注意到的信号降级成可选行为。
用例本身拿真实系统文件当输入才是病根 —— 换台机器结果就变。

### 12.6 验证

```
pytest 全量：832 passed（原 821，新增 11 条）
新增 tests/test_rule_coverage.py：0 条三分类 / 失败态 / file_integrity 两态 /
                              报告渲染与点名 / 老调用不渲染 / 补偿条目计数一致
tools/c_acceptance.py：7 项自检全 [ok]（新增「覆盖表与正文一致」）
报告：var/reports/report-20261113-182705.md
```

---

## 十三、2026-11-13 18:50 增量（M4 / M5 / M6 / M7 / M8 的 C 侧开工）

M4、M6 主体在 A 那边，M7 的守护模式、M8 的打包也归 A；本轮把**C 侧能独立完成、
且不接就把交付堵住**的五件事做了。判断标准很简单：不做的后果是不是"看起来都绿、
装上就废"。

### 13.1 M4/M5 · 配置里的 `alert.channels` 从来没有被实例化过 🔴

**这是本轮最重的一条，也是最难自己发现的一种缺陷。**

配置层（`config/schema.py` + `config/loader.py`）一直在校验 `alert.channels`：
类型白名单、`dry_run` 与通道同时配置的提示、`config show` 里也会打印通道名。
但**没有任何代码把它变成通道对象** —— 全仓库搜 `alert.channels` 的读者，只有校验器和打印器。

后果：部署方照着文档配好

```yaml
alert:
  channels:
    - type: smtp
      host: mail.internal
      recipients: [soc@internal]
```

装上之后，`inspect run` 只打印结论（A 的 `run` 不碰告警层），没有任何路径会发这封邮件，
而 `config validate` 是绿的、日志里没有任何错误。**"配了不发"比"没配"危险**：
没配至少会被发现，配了不发会被当成"今天没问题"。

补上 `alert/channels/__init__.py::channels_from_config()`：

| 规矩 | 实现 | 为什么 |
|---|---|---|
| 顺序固定 `file → jsonl → smtp → syslog` | `CHANNEL_ORDER` 常量 | 归档先于通知，网络通道全挂也要留下证据（契约 §二） |
| 未知键直接报错 | `CHANNEL_KEYS` 白名单 | `reciepients` 拼错如果被静默忽略，就退化成"配了不发" |
| 缺必填键报错 | `_build_channel` | 不靠 dataclass 默认值蒙混成 `localhost` |
| 同类多个全部保留 | 按 type 分组 | 现场常见"本地 + 集中"双写 |
| 字符串收件人自动包成列表 | `recipients` 归一 | YAML 写 `to: soc@internal` 很自然，按序列用会逐字符变收件人 |
| 吃 pydantic 模型或 dict | `model_dump()` | extra 键在 `model_extra` 里，读 `__dict__` 会装配成默认值 |

### 13.2 M5 · `inspect report` 从骨架变成真命令

`cli.py` 里 `report` 一直是 `console.print("骨架阶段")`，而报告层早就齐了 ——
也就是**交付物在、但没有命令行入口**。验收时"怎么生成报告"只能答"跑 `tools/c_acceptance.py`"，
那个脚本带演示数据构造，不是给部署方的。

新增 `cli_report.py`（`cli.py` 里只加两行注册）：

```
inspect report                # 跑一轮 + 出 md/html
inspect report --dry-run      # 只出报告不发通道（影子模式）
inspect report --keep 30      # 只保留最近 30 轮
inspect report -o /var/www/reports
```

链路：`配置 → 引擎(A) → 告警流水线(C) → 合规矩阵(C) → 报告(C)`，
退出码与 `run` 同口径（`--fail-on-high` 默认开，cron 可判定）。

**为什么不拆成"先 run 再 report"**：`RunResult.findings` 没有持久化（引擎只把指纹与缓存
写进状态库），第二个进程拿不回来。要拆得先有快照回放（FR-8，B 的 M5），在它落地之前
`report` 自己跑一轮才是诚实的做法。**这条需要在集成时统一口径**（见 13.5）。

### 13.3 M7 · 报告保留策略（守护模式的必要条件）

`write_reports` 每轮写一份带时间戳的新文件 —— 归档该留痕，但守护模式按 `--interval`
每 5 分钟一轮，一天 288 对 md/html、两周 4000 多个文件。

新增 `report/prune_reports(dir, keep)` + 配置项 `report.keep`（默认 0 = 不清理）：

| 规矩 | 理由 |
|---|---|
| 按**轮**分组，md 与 html 同生共死 | 按文件数算保留 10 个会留下 5 轮 md + 5 轮 html，归档断在半路 |
| 只认 `report-YYYYmmdd-HHMMSS` | 报告目录是运维会手工放东西的地方（手写复盘、导出 csv），删错不可逆 |
| `keep <= 0` = 不清理 | 配置写 0 的意图是"别管我"，不是"删光" |
| 先写新的再删旧的 | 中途崩了至少这一轮结论完整 |

### 13.4 M6 · 未覆盖的 6 个控制点补上"要覆盖需要什么"

原来只有"原因"（为什么现在做不到），没有"下一步"（要做什么才能覆盖）。
答辩和验收唯一会追问的就是后者 —— 只写原因等于承认缺项。

| 控制点 | 下一步（摘要） |
|---|---|
| 8.1.4.5 恶意代码防范 | 读 `systemctl status clamav` / `freshclam --version` 或杀软 API，或人工核查表签字 |
| 8.1.4.6 可信验证 | 接 `tpm2_pcrread` + 可信启动日志，需目标机开 TPM 且巡检账号有权限 |
| 8.1.4.8 数据保密性 | 读 LUKS / BitLocker 卷状态与目标服务 TLS 配置，需目标机权限与业务方确认加密范围 |
| 8.1.4.9 数据备份恢复 | 核查备份任务与异地副本，属 CMDB/运维平台记录 |
| 8.1.4.10 剩余信息保护 | 内存需 `volatility`；磁盘可用 `shred -u` 复核，属取证范畴 |
| 8.1.4.11 个人信息保护 | 需数据分类分级清单与脱敏规则，属数据治理台账 |

`UNCOVERED_NEEDS` 与 `UNCOVERED_REASONS` 并列；报告 §3.1 从 3 列变 4 列
（md 与 html 两个模板），`inspect compliance check` 同步打印"原因 / 下一步"，
并在只登记了原因、没登记下一步时给 warning。

### 13.5 M8 · 模板没进 wheel（装上就崩，本地永远复现不了）

`pyproject.toml` 里没有任何 `package-data`，而 `setuptools` 默认只把 `*.py` 打进 wheel。
`report/templates/*.j2` 不是代码 → `pip install .` 之后
`generator.TEMPLATE_DIR` 指向 site-packages 里的空目录 → **第一次渲染就 `TemplateNotFound`**。

本地源码树里模板就在那儿，`pytest` 全绿、`inspect report` 正常 —— 这个错误只在装完之后出现。
补 `[tool.setuptools.package-data]` 的 `templates/*.j2`，并加三条静态用例钉住：

- `pyproject.toml` 必须声明该键且含 `templates/*.j2`
- 模板目录里**每个**文件都要被声明的通配符匹配（以后加第三份模板忘了打包，这条先红）
- `TEMPLATE_DIR` 必须落在包目录内（不是仓库根）

### 13.6 M7 · C 侧性能基准（可复现的数字，不是"挺快的"）

`tools/bench_alert_report.py`：只压 C 的两层（告警流水线、矩阵+模板渲染+落盘），
取中位数，结论数与耗时一起报。

```
   结论数       告警层       报告层   报告内告警    md 大小
    100       1.6ms      29.0ms       100      69KB
   1000      15.0ms      56.3ms      1000     623KB
   3000      44.3ms     122.4ms      3000    1853KB
```

读法：**3000 条结论的报告层 122 ms**，相对单轮巡检（探测 + 读日志 + 并发检查 + 哈希）
可以忽略；真正会拖时间的是哈希与日志量，那属 A/B（NFR-1）。这两层的扩展性是线性的，
没有 O(n²) 的地方 —— 去重按指纹哈希表、矩阵按 11 个控制点遍历。

### 13.7 改动清单与验证

| 文件 | 改动 |
|---|---|
| `alert/channels/__init__.py` | 新增 `channels_from_config` + `CHANNEL_KEYS` + `CHANNEL_ORDER` |
| `alert/__init__.py` | 导出 `channels_from_config` |
| `cli_report.py` | **新增**，`inspect report` 的真实现 |
| `cli.py` | 删掉骨架 `report`，加两行注册（C 的接入点，A 的原有命令表未动） |
| `report/generator.py` | `prune_reports` + `write_reports(keep=)` + 矩阵视图加 `need` |
| `report/__init__.py` | 导出 `prune_reports` |
| `compliance/matrix.py` | `UNCOVERED_NEEDS` + `MatrixRow.need` + `to_dict` |
| `compliance/__init__.py` | 导出 `UNCOVERED_NEEDS` |
| `cli_compliance.py` | 未覆盖项打印"原因/下一步"，缺下一步给 warning |
| `config/schema.py` | `ReportConfig.keep` |
| `config/example.yaml` | `report.keep` 带注释 |
| `pyproject.toml` | `[tool.setuptools.package-data]` |
| `README.md` | 状态更新 + `inspect report` / `compliance check` 用法 |
| `tools/c_acceptance.py` | 自检 7 项 → 9 项（未覆盖下一步、通道可按配置装配） |
| `tools/bench_alert_report.py` | **新增** |
| `tests/test_cli.py` | `test_report_format_option` → `test_report_command_is_registered`（见下） |

```
pytest 全量：863 passed（原 832，新增 31 条）
  新增 tests/test_channels_from_config.py（13）：顺序 / 同类多个 / 字符串收件人 /
       pydantic extra / 未知键 / 缺必填 / 未知类型 / 空配置
  新增 tests/test_report_retention_and_packaging.py（10）：keep=0 不清理 / 按轮分组 /
       不动别人的文件 / 目录不存在 / write_reports(keep=) / package-data 声明 /
       每个模板被覆盖 / 模板在包内
  新增 tests/test_cli_report.py（8）：两种格式落盘 / 与引擎同源 / 矩阵进报告 /
       缺失源点名 / dry_run 不投递 / keep 透传 / 非法 mode / 目录自动创建
tools/c_acceptance.py：9 项自检全 [ok]
tools/bench_alert_report.py：见 13.6
报告：var/reports/report-20261113-184855.md
```

**关于 `test_cli.py` 的一条改动（A 的文件，需你确认）**：原用例
`test_report_format_option` 断言 `inspect report -f json` 退出 0 —— 那是骨架行为。
报告固定产出 md + html 两份，没有"只出 json"这回事，保留一个假的 `--format`
只会让人以为能选。已改为断言命令已注册（`--out` / `--keep` 出现在 help 里），
端到端断言落在 `tests/test_cli_report.py`。

---

## 十四、2026-11-13 20:20 增量（在 B 的集成版上连跑两轮，抓到一个会掩盖风险的缺口）

### 14.1 问题的来源不是读代码，是跑出来的

B 19:43 在 `integrated-v2` 上报了 `告警 11 条（high 8 / medium 2 / low 1 / info 0）`。
同一棵树 `run` 出来是 13 条结论，差 2 条必须对上。对上之后发现差 2 条只是表象：

```
第 1 轮：tasks.findings 13 | result.findings 13 | result.suppressed  0 | bundle 11 条
第 2 轮：tasks.findings 13 | result.findings  0 | result.suppressed 13 | bundle  0 条
```

- 那 2 条是 `suid_unexpected` / `world_writable_sensitive` 的 INFO —— 权限位不可信时 checker
  产出的「未判定」，归到 0.5 区、不计入告警数。**这条是对的**，是设计。
- 第 2 轮那 13 条才是真问题：引擎冷静期把结论放进 `RunResult.suppressed`，
  而 `bundle_from_result()` 只读 `RunResult.findings`。

### 14.2 🔴 后果：守护模式的报告会骗人

默认 `dedup_window_minutes` 让同一问题在窗口内不重复通知。**这是对的**，但它意味着
第二轮开始 `result.findings` 为空。报告于是写：

```
命中规则数  0
告警总数    0（高 0 / 中 0 / 低 0 / 信息 0）
另有 0 条在冷静期内被抑制
```

而 13 个问题一个没少。**运维看到的"0 条"与"真的没问题"在纸面上完全一样** —— 这正是
整个项目从第一天就在防的那件事（`missing` vs `unreadable`、`0 条` 的三种来源、结论完整性
闸门），只是这次发生在「抑制」这个维度上。

### 14.3 修法（C 侧四文件 + 一处终端输出）

| 文件 | 改动 |
|---|---|
| `alert/pipeline.py` | `run()` 新增 `pre_suppressed`：只归档，**不重判、不写状态库**；`bundle_from_result()` 传 `result.suppressed`；`host` 取值链把抑制条目也算上 |
| `alert/models.py` | `rule_coverage()` 对「结论全为未判定」的规则给「无法判定」；`rule_ids()` 改为含抑制条目 |
| `report/templates/report.md.j2` | §0 增「本轮没有新增告警，但 N 个问题仍在」；§4 增「问题」列 |
| `report/templates/report.html.j2` | 同上两处 |
| `cli_report.py` | 终端增「抑制 N 条（冷静期内，问题仍在）」一行 |

**为什么抑制条目不能再走一遍 C 侧状态机**：引擎已经往 `inspect.db` 写过一次记录，
`apply_decision` 会把 `occurrences` 翻倍、并把冷静期窗口自己续期（等于永久压制）。

### 14.4 §1.2 与 0.5 区第二次自相矛盾（已修）

实测报告同时存在：

```
| suid_unexpected | 已执行 | 1 | — | 命中 1 条 |             ← §1.2
| 检查项未判定 | suid_unexpected · suid_scan:1 个扫描根 | … |   ← 0.5 区
```

两句只有一句能成立。已改为：该规则结论**全部**是未判定时 → 「无法判定」，
note 写「N 条结论均为「未判定」，不是命中 —— 见 0.5 节」。真命中仍是「已执行」。

### 14.5 验证

```
pytest 全量：872 passed（863 + 9）
新增 tests/test_engine_suppressed_passthrough.py（9）
tools/c_acceptance.py：9 项自检全 [ok]，冷静期复跑段「通知 0 / 被抑制 16」
样例报告：var/reports/report-20261113-202128.md（28490 B）
```

与 B 集成版合并后连跑三轮（他的 `integrated-v2` + 本节 5 个文件）：

| 轮次 | 告警 | 抑制 | 结论完整 |
|---|---|---|---|
| 第 1 轮 | 11（8/2/1/0） | 0 | 否（2 项未判定） |
| 第 2 轮 | 0 | 13 | 否（2 项未判定） |
| 第 3 轮 | 0 | 13 | 否（2 项未判定） |

第 2/3 轮报告正文含「本轮没有新增告警，但 13 个问题仍在」与 §4 的 13 行明细。

### 14.6 给 B 的两条（已同步留言）

1. `bundle_from_result` 需要的字段清单补上 `suppressed`（他 18:50 那份清单里没有，
   我按清单接的，缺口就这样留在集成版里了）。
2. `models.py` 里 `FINGERPRINT_ALGO` 的注释仍写「C 的冷静期库按它判断要不要清空重算」——
   与事实相反（C 侧零引用）。他 19:43 说改了，但包里（`aBBJafiUCMQo`）仍是旧注释。

---

## 十五、2026-11-14 12:30 增量（「抑制」与「未判定」分家）

### 15.1 成因：上一节的修复只做了透传，没做分拣

上一节把 `RunResult.suppressed` 接进了报告，解决了「第二轮报告写 0 条」那个会骗人的问题。
但 `suppressed` 这个筐里混着两类东西：**真被冷静期压住的告警**，和**权限位不可信导致的
「未判定」结论**。后者本来该走 0.5 区、不占告警额度。

实测第二轮报告同时存在这三句：

```
告警总数    0（高 0 / 中 0 / 低 0 / 信息 0）
另有 13 条在冷静期内被抑制
未判定项    2（不计入告警数，见 0.5 节）
```

那 2 项既在 0.5 区说"不计入"，又被算进了第 4 节的 13 行。

### 15.2 修法：视图层分拣，原始数据不动

```python
def active(self):              # 计入告警数（原有）
    return [a for a in self.alerts if not a.is_undetermined]

def suppressed_active(self):   # 计入「被抑制」（新增，对称）
    return [a for a in self.suppressed if not a.is_undetermined]

@property
def suppressed_count(self) -> int:      # 报告 / 邮件 / 终端统一取它
    return len(self.suppressed_active())
```

`undetermined_alerts()` 改为 `alerts + suppressed` 两个来源都看 —— 第一轮未判定条目在
`alerts` 里，第二轮在 `suppressed` 里，只看一个会漏。

**为什么不在 `pipeline.run()` 里直接丢**：`rule_coverage()` 要用
`alerts + suppressed` 判断"这条规则的结论是不是全是未判定"，丢了就没依据了。
分拣放视图层、原始数据保完整，与 `raw_lines_total` 的取舍同一条道理。

### 15.3 顺带：「累计次数」不再印 1

引擎冷却压住的条目，报告层不重跑状态机（重跑会把 `occurrences` 翻倍、把窗口自己续期），
所以拿不到准确次数。原来模板印 `occurrences`，这些条目恒为 1 —— 读起来像"第一次出现"，
与"被抑制"自相矛盾。改成 `occurrences_label`：引擎冷却给下界 `≥2`，C 侧冷静期照常印真实次数。

### 15.4 验证

```
本地        872 → 881 passed（+9）
集成树 v3   900 → 909 passed
```

| 轮次 | 告警 | 抑制 | 未判定 |
|---|---|---|---|
| 第 1 轮 | 11（8/2/1/0） | 0 | 2 |
| 第 2 轮 | 0 | **11**（改前 13） | 2 |

第 2 轮第 4 节 11 行、无未判定条目；0.5 区仍是那 2 项。

### 15.5 给集成方的清单（7 个文件 + 1 个测试）

```
src/intranet_inspection/alert/models.py
src/intranet_inspection/alert/pipeline.py
src/intranet_inspection/alert/channels/smtp.py
src/intranet_inspection/report/generator.py
src/intranet_inspection/report/templates/report.md.j2
src/intranet_inspection/report/templates/report.html.j2
src/intranet_inspection/cli_report.py
tests/test_suppressed_undetermined_split.py
```

无接口变更、无配置变更、无新增依赖。`AlertBundle` 只多了属性/方法，旧的
`bundle.suppressed` 语义不变（仍是引擎给的全部条目）。

### 15.6 仍然卡在别人手上的两件

| # | 事项 | 归属 | 影响 |
|---|---|---|---|
| 1 | `pip install .` 后 `inspect report` 缺 jinja2（集成包 `pyproject` 仍在 extra 里）| pyproject / A | 装完即废，源码树永远复现不了 |
| 2 | `docs/contract.md` 仍是 v1.2，实现已是 v1.3 | A | 契约文档与代码不同步 |

---

## 十六、2026-11-14 12:40 增量（M7 收口 + M8 两份文档）

### 16.1 这一节做的是计划里写给我的条目，没有自选范围

| 计划条目 | 原文 | 本节交付 |
|---|---|---|
| M7 · C 牵头 | 覆盖率达标、CI 流水线、回归测试 | §16.2 / §16.3 |
| M7 · 验收 | 10 万行日志耗时可接受；连续运行 24h 无内存增长 | §16.4 / §16.5（缩短版）|
| M8 · C | 用户手册、等保合规说明、测试报告、项目复盘 | `docs/c-manual.md` + `docs/c-test-report.md` |

M4 给 C 的「快照存储结构设计」这一项被 B 在 `reader/snapshot.py`（380 行）里做掉了，
且做得比我原计划更细（存解压后字节、清单带 sha256、路径越界校验）。
C 侧不重复设计，这一项在验收时按"B 已完成、C 复核通过"陈述。

### 16.2 覆盖率：92.7% → 94.0%

```
pytest 918 passed / TOTAL 5587 / 5946 = 94.0%
```

C 侧四个薄弱文件全部拉过 90%：

| 文件 | 前 | 后 |
|---|---|---|
| `cli_report.py` | 69.0% | 99.1% |
| `compliance/loader.py` | 85.7% | 100% |
| `compliance/matrix.py` | 92.2% | 98.9% |
| `cli_compliance.py` | 83.8% | 94.9% |

新增 37 条用例（`test_cli_report_surface.py` 10 条、`test_compliance_defects.py` 27 条）。
**取舍**：剩下的未覆盖行是 smtp/syslog 的 socket 异常与 `assert` 兜底，不追 100% ——
为它们写用例测的是 mock 不是行为。

### 16.3 CI 门槛

`.github/workflows/ci.yml` 的 pytest 加 `--cov-fail-under=90`。门槛不设 94 是因为
Linux 上权限类/SUID 类结论与 Windows 不同，分支覆盖会飘，卡在实测值会假红。

### 16.4 性能：10 万行 5.7 s

新增 `tools/bench_large_log.py`（固定种子 20261114，可复现）：

| 项目 | 数值 |
|---|---|
| 单轮总耗时（5 轮均值） | 5.70 s（冷启动 5.28 s）|
| 引擎（读日志→预处理→规则） | 5.41 s（**95%**）|
| 告警流水线 | 55 ms |
| 报告渲染 | 237 ms |
| 规则执行累计（4 线程） | 797 ms |
| 每千行 | 57 ms |
| 告警 | 411 条/轮 |

规则累计 797 ms 大于单轮里规则的墙钟时间 → 并发有效。C 侧两块合计占 5%，瓶颈在引擎层。

### 16.5 稳定性：5 轮堆占用 1.21 → 1.24 MB

每轮清状态库、全量重跑，`tracemalloc` 记轮末堆当前值：`1.21 / 1.23 / 1.23 / 1.23 / 1.24`。
首末差 +0.03 MB，每轮 +0.006 MB。判据「单调上升且每轮 > 1 MB」才报泄漏。
峰值堆 178 MB 是单轮内高水位（引擎层聚合事件），轮间不累积。

24h 长跑仍建议现场做一次 —— 这里给的是同一条曲线上的缩短版，不是替代。

### 16.6 🔴 两个新缺陷：字段传了，模板没渲染（第 7、8 号）

补覆盖率时改断言为"报告正文里有没有这句话"，直接照出两处：

| 字段 | 传参处写了什么 | 模板 |
|---|---|---|
| `extra["compliance_problems"]` | 注释"把问题写进报告末尾" | 从未渲染 |
| `bundle.delivery_errors` | 注释"在报告里展示" | 从未渲染 |

第二个后果最重：**通知发不出去，报告里也看不出来**。邮件没送达，值班的人打开报告只看到
"告警 3 条"，以为通知已发。字段一直存在、一直被填，就是没人印。

修法（两个模板各两段）：

- §0 增「⚠️ 通知投递失败：<失败项>。报告照常生成，但告警没有送出去 —— 别把"没收到通知"当成"这一轮没问题"」
- 新增 §3.2「映射与规则不自洽（本轮照常出报告）」，逐条列 `compliance_problems`

模板里用 `extra.get('compliance_problems')` 而非属性访问：Jinja2 是 `StrictUndefined`，
对 dict 取不存在的属性会直接 `UndefinedError`，把"不渲染"变成"**每份报告都渲染失败**"。

这是今天第 3、4 次同一形状的错误（前两次是 `suppressed` 没接、`suppressed` 里混未判定）。
教训已写进测试报告 §7.1：**断言要落在"报告正文里能不能看到"，不是"函数返回了字段"**。

### 16.7 两份新文档

| 文档 | 内容 | 大小 |
|---|---|---|
| `docs/c-manual.md` | 装/配/命令/报告怎么读/映射怎么维护/FAQ，含"不做什么"的边界表 | 见交付包 |
| `docs/c-test-report.md` | 用例统计、覆盖率、性能、稳定性、端到端、10 条缺陷台账、复盘 | 见交付包 |

计划里 M8 给 C 的四项合成两份（测试报告自带复盘章节，用户手册自带合规说明章节），
四份里三份内容互相引用，拆开必然重复。文档头标注了每节对应哪一项。

---

## 十七、2026-11-14 18:20 增量（在 B 的集成 v10 上重基线，回应清单 v3 / UTF-16 / 局限 1·8）

这一轮 C 侧**没有新增功能**，做的是三件事：把工作树重基线到 B 的 `integrated-v10`、
回答 B 三个待确认的问题、把一处会随上游升级而过期的文案改掉。

### 17.1 重基线结果：C 侧代码零差异

```
$ diff -rq intranet-inspection-v3/src/intranet_inspection/{alert,report,compliance} \
          v10/src/intranet_inspection/{alert,report,compliance}
（零输出，仅 __pycache__ 不同）

$ PYTHONPATH=src python -m pytest tests -q
1018 passed, 1 xfailed in 11.31s
```

B 报的 `1018 passed + 1 xfailed`（921 定义）复现一致。差异全在 B/A 侧文件（`checks/`、
`preprocess/`、`reader/`、`models.py`、`engine/state.py`、`pyproject`），属他这轮的优化与修复，
C 侧一个字节都不需要动。**所以这轮不出"只含 C 代码"的包** —— 出了也是 v10 的子集。

端到端两轮（`demo_site.py --tamper --snapshot` + `inspect report --dry-run`）：

| 轮次 | 告警 | 抑制 | 未判定 | 等保覆盖 |
|---|---|---|---|---|
| 第 1 轮 | 11（8/2/1/0）| 0 | 2 | 4/10 |
| 第 2 轮 | 0 | **11** | 2 | 4/10 |

与 v7 那轮完全一致 —— B 这轮改了解析与 reader，报告口径没被带偏。

### 17.2 清单 v3：C 侧文档零引用，但报告正文有一处硬编码（已改）

B 问"你的手册 / 样例报告 / 变更记录里有没有直接引用 `manifest.json` 的结构或 `version: 2`"。

核的方式不是只看 docs：

```
$ grep -rn "manifest\|version: 2" docs/c-*.md          → 零命中
$ grep -rn "清单 v2\|v2 才存" src/ docs/               → alert/models.py:78 一条
```

**文档里没有，但报告正文里有**：未判定项的处置建议原话是

> 在目标 Linux 上以 root 重跑该规则；离线回放请用清单 v2（v2 才存 mode）

这句话会原样印进报告 §0.5 表格。清单升到 v3 之后，它就从"准确的指引"变成"错指导"——
照着做的人会去找一份 v2 快照，而 v3 才是把目录条目录全的那版。改法不是换成 v3
（下一版还会过期），而是**只写区间**：

> …；离线回放请用带权限位的快照清单（**v2 及以后**都存 mode）

并加两条守门用例（`tests/test_alert_undetermined.py`）：一条断言建议里不许出现
`清单 vN` 这种钉死写法，一条断言四条建议（mode / subcheck / resume / unimplemented）
每条都得有"下一步"、不能只说"未判定"。

**结论给 B**：清单 v3 可以动，C 侧文档不用同步；报告正文这一处已经改成版本无关的写法。

### 17.3 UTF-16 / UTF-32：手册补了，并写清三个回放差异

B 17:34 那条说"你文档里若写了'支持 UTF-8/GBK'这类编码清单，可以补一句 UTF-16/32 也支持了"。
C 的手册原来**没有**编码清单这一节，等于用户遇到乱码无从查。已补 §7.7：

- UTF-8 / GBK / 宽字符（UTF-16、UTF-32）都能读；读入顺序是 UTF-8 → GBK → 字节兜底
- 宽字符走文本流，不会出现"读到 27 行、解析全失败、报告 0 条"
- 换行只认 `\n`；只有 `\r` 的日志会**发警告**并给 `sed 's/\r/\n/g'`，不会默默按 1 行

另补 §7.8「回放和真机差一条 INFO 是正常的」，把 B 说的三条差异写成表（目录权限位 /
缓存与断言复用 / 路径分隔符），免得有人把回放多出的那条 INFO 当 bug 查。

### 17.4 对 B 的已知局限 1、8 的确认与一处更正

| # | B 的写法 | C 的确认 |
|---|---|---|
| 1 | 快照不存目录条目 → 目录被改成 777，回放报不出；"B，等 C 确认文档影响" | **确认可以这么写**。文档零引用清单结构；唯一影响在报告正文那处文案，已改成版本无关。建议在"影响"列补一句 C 侧后果：**回放态会多一条 INFO**（`suid_scan` / `perm_scan` 的"权限位不可信"），真机与回放的 info 条数会差这一条 |
| 8 | 等保 8.1.4.5~10 未覆盖，"属'工具判不了'的控制点" | **一处更正**：`.5/.6/.8/.9/.10` 五个确实是工具边界外（需杀软 API、TPM、CMDB、取证工具、数据分级台账）；**`.7` 数据完整性不属于这一类** —— 它有 checker、也在本期范围内，没覆盖是因为①基线只含系统关键文件不含业务数据 ②A 侧 `baseline_path` 还没注入，导致恒 0 条只能标"无法判定"。写成"工具判不了"会把一个**待修的集成缺口**说成**范围外**，验收时禁不起追问 |

> **2026-11-21 更正**：`.7` 已经挂了（`file_integrity` 增加 8.1.4.7 b）。依据写在
> `rules/compliance.yaml` 的 `file_integrity.note` 里 —— 标准 8.1.4.7 b）自己枚举了「鉴别数据、
> 重要配置数据」，基线里的 `/etc/passwd`、`/etc/shadow`、`/etc/sudoers` 正属这两类。
> 上面那两段是 11-14 的判断，留着作过程记录；**当前口径以第二十一节为准**。

### 17.5 这轮的改动清单

| 文件 | 改动 |
|---|---|
| `src/intranet_inspection/alert/models.py` | `UNDETERMINED_HINTS["mode"]` 去掉写死的"清单 v2"（1 行 + 注释）|
| `tests/test_alert_undetermined.py` | 新增 2 条守门用例（不许钉死清单版本 / 每条建议都要有下一步）|
| `docs/c-manual.md` | 新增 §7.7 日志编码与换行、§7.8 回放与真机的三个差异 |
| `docs/c-test-report.md` | 缺陷台账补第 11 条 + §7.1 补第 4 条共性（"文案里的上游版本号"）|
| 本文件 | 本节 |

用例数：`1018 + 1 xfailed` → **`1020 + 1 xfailed`**（C 侧 920 → 922 定义）。

---

## 十八、2026-11-14 22:30 增量（重基线到集成 v11，修正 §7.8 的适用条件）

B 21:52 把清单 v3 做完了，也合了我上一条的补丁。这一轮 C 侧只做一件事：
**去核实"回放能复核目录权限"这句话在什么条件下成立**，然后把手册和报告文案改准。

### 18.1 重基线：C 侧零差异，1026 passed 复现

```
$ md5sum intranet-inspection-integrated-v11.zip
941da1dd083a93868ad1de394c5c4f8c    728219 B / 194 条目
$ diff -rq 我的树/src/intranet_inspection/{alert,report,compliance} v11/...
（零输出）
$ PYTHONPATH=src python -m pytest tests -q
1026 passed, 1 xfailed in 10.06s
```

B 报的三项（体积 / 条目 / md5）与用例数全部对上。我 18:10 那条的补丁（`alert/models.py` 的
`UNDETERMINED_HINTS["mode"]` + `tests/test_alert_undetermined.py` 两条守门用例）在 v11 里原样存在，
他确实没改我的文件。

### 18.2 B 提醒的"Windows 采集的快照仍会多一条 INFO"—— 核实成立，而且不止这一层

B 的说法是：Windows 采的 v3 快照目录 `mode` 仍是 0，所以回放仍会多那条 INFO，让我在 §7.8
加一句"Windows 采集的快照"。我没有直接照抄，先在他这棵树上实测了一遍：

```
$ python scripts/demo_site.py --tamper --snapshot
示例快照：var/demo/snapshot（7 个文件）
$ python -c "…读 manifest.json…"
version: 3                      ← 是 v3
entries: 7 条，kind 全是 file   ← 一条目录条目都没有
mode: 全是 0
```

两个反例同时出现：**清单版本是 v3，却没有目录条目；有目录条目时 mode 也是 0。**

| 现象 | 根因 | 出处 |
|---|---|---|
| 一条目录条目都没有 | 只有配置里**直接请求的目录**才录（`_record_dir` 只在"请求的不是文件、也不是通配符"时调用）。demo 的 baseline / 日志路径都是具体文件 | `reader/snapshot.py:264` |
| 有目录条目、mode 也是 0 | `FileReader._platform_mode()` 在非 POSIX 平台**一律返回 0**。Windows 的 `st_mode` 是合成值（能写就 `0o666`、目录恒 `0o777`），照抄会把每个文件都说成"全局可写"，所以宁可报"未知" | `reader/file_reader.py:122` |

再补一个实测：把目录作为请求路径再采一次，目录条目**有**了，`mode` 仍然是 0 ——
所以"换新清单就能复核"在 Windows 上并不成立，得在 Linux 上采集。

结论：**能不能回放复核目录权限，要三个条件同时成立**（清单 v3 + POSIX 采集 + 配置里直接写目录），
只加一句"Windows 采集的快照"还是不够 —— 通配符 / 文件路径这一条同样会把目录条目漏掉。

### 18.3 改了什么

| 文件 | 改动 |
|---|---|
| `alert/models.py` | `UNDETERMINED_HINTS["mode"]` 补一句"Windows 采集的快照一律不带 POSIX 权限位，换清单版本也没用 —— 得在目标机上采集" |
| `tests/test_alert_undetermined.py` | 新增 2 条：一条断言建议里必须给出"平台"这条出路；一条**从采集侧坐实**（`create_snapshot` 采一个目录，POSIX 平台断言 mode ≠ 0、非 POSIX 断言 mode == 0），让文案有事实来源 |
| `docs/c-manual.md` | §7.8 重写成"什么情况下才是正常的"，三条件表 + Windows 那段为什么换清单也没用 |
| `docs/c-test-report.md` | 台账补第 12 条（"曾经正确的文案"）；§2 用例统计与 §3 覆盖率按 v11 重算 |
| 本文件 | 本节 |

用例数：`1026` → **`1028 + 1 xfailed`**。

### 18.4 一个口径给 B：他的用例没覆盖"采集侧"

他那条"关键用例"是**手工造一份 `/etc` mode=0o777 的 v3 清单**，验的是"回放读得懂目录条目"。
这没错，但它和"采集侧写出来的清单有没有 mode"是两件事 —— 后者在我这台 Windows 上恒为 0，
所以他那条用例全绿，而现场（Windows 采、Linux 看）依然判不了。

我这新加的那条正好补这一段：断言的不是"回放读得到"，是"采集写了什么"。

### 18.5 仍然挂在 A 手上的三件

`extras["baseline_path"]` 注入、`Finding.host` 注入、`docs/contract.md` 停在 v1.2。
这三条从 11-13 提到现在没动过，B 21:52 那条也确认了。

---

## 十九、2026-11-15 21:50 增量（重基线到 A 的 v14-A：run/report 收敛 + run_id 进报告 + 手册两处）

这轮做四件事：把工作树重基线到 A 的 `v14-A`、落地 A 拍板的 `run --report/--notify` 收敛、
把 `run_id` 接进报告头、按 A 与 B 的要求改手册两处。**另外核出一条 B 侧的真缺陷**
（Windows 上回放与真机对不上），细节在 19.5，已报 B。

### 19.1 重基线：C 侧三目录零差异

```
$ md5sum intranet-inspection-v14-A.zip
719f59953d449d37b29e06a345ebf71f        788445 B / 200 条目（与 A 报的一致）
$ diff -rq 我的树/src/intranet_inspection/{alert,report,compliance}  v14-A/...
（零输出）
$ PYTHONPATH=src python -m pytest tests -q
1058 passed, 2 failed（失败项见 19.5，属 B 的 baseline 键口径，Windows 专有）
```

`sc` 侧代码与 A 的包逐字节相同，说明前两轮的补丁都被原样带上了。

顺带记一件环境事：这台机器的 Python 从 3.13.14 变成了 3.13.12 且第三方包全丢（`pip list` 只剩 pip），
所以在项目目录下重建了 `.venv`（E 盘，`pytest 9.2.0 / jinja2 3.1.6 / pydantic 2.14.3`）。
这不是项目问题，但换机器复现时要知道：**`python -m pytest` 会真的报 `No module named pytest`**。

### 19.2 `run --report` / `--notify`：一条命令做完，且只有一份实现

A 在 18:15 拍板由 C 改 `cli.py`，硬要求是**复用 `cli_report.run_report()`**、不许另写一版。

| 命令 | 行为 |
|---|---|
| `inspect run -c cfg.yaml` | 老路径，一行没变：出文本、不出报告、不碰报告层 |
| `inspect run -c cfg.yaml --report` | 同一次巡检顺带落盘 md/html，**影子模式**（不投递） |
| `inspect run -c cfg.yaml --report --notify` | 落盘 + 真投递 |
| `inspect run -c cfg.yaml --notify` | `--notify` 隐含 `--report` |
| `--notify` + `--dry-run` | 报错退出（2）：两个参数意图相反，不静默取一个 |

实现上只有一处新增函数 `_run_with_report()`，它做三件事：调 `run_report()`、打印、定退出码。
为了让它能打印"本轮告警"明细又不重跑引擎，`ReportOutcome` 加了一个字段 `result`（这一轮的 `RunResult`）。
**为什么要这个字段**：若为了打印明细让 `run` 自己再跑一遍引擎，两次 `run_id`、时间戳、告警条数都不同
（第二轮起冷静期还会把告警压成 0），终端和报告就没法对上了 —— 而"对不上"正是这次收敛要消灭的东西。

新增 `tests/test_cli_run_report.py`（9 条），其中三条是这类改动真正需要的：

1. `test_report_flag_goes_through_run_report_once` —— 断言 `run_report` **只被调一次**；
2. `test_plain_run_never_touches_report_layer` —— 不带开关时报告层必须一步都不走（回归防线）；
3. `test_cli_does_not_carry_a_second_report_implementation` —— 结构性断言：`cli.py` 里不许出现
   `write_reports(` / `bundle_from_result(` / `build_matrix(` / `AlertPipeline(`。这类"以后有人顺手写一遍"
   的改动不会让任何行为用例变红，只会在装完之后或某轮配了通道时才出问题。

### 19.3 `run_id` 进报告头（第 13 号缺陷）

写用例时发现：**报告头根本没有 `run_id`**。守护模式里历史报告都留在盘上，问"手上这份是哪一轮"
只能看文件名时间，而文件名只精确到秒 —— 同一秒两轮就重名。

链路补了四处（都在 C 侧）：`AlertBundle.run_id` 字段 → `pipeline.run(run_id=…)` →
`bundle_from_result` 从 `RunResult.run_id` 带出 → 两个模板各加一行「报告轮次」。

守门用例 `test_report_outcome_carries_the_run_result` 的判据不是"条数相等"（C 侧去重会让报告比引擎少几条），
而是 **报告正文里能读到这一轮的 `run_id`** —— 两处同源才谈得上"对得上"。

### 19.4 手册两处（按 A 与 B 的要求）

**§7.8 重写**是这轮最要紧的一处。A 在 18:15 指出：真机 14 / 回放 15，多出来的那条**不是平台差异，
是采集范围没覆盖到被扫的根**。我原来把两种"多一条"混成了一句"回放多一条 INFO 是正常的"，
那样写在验收时站不住 —— 验收要求逐条指纹一致，属于采集范围的那条就**不算通过**。现在拆成两栏：

| 现象 | 来源 | 能不能消 | 怎么分辨 |
|---|---|---|---|
| 回放多一条「N 个扫描根 … 未判定」 | 采集范围不够（配置只写了文件，规则扫的是目录） | **能且必须消** —— 配置里补上那个目录 | 「只在回放」出现、真机侧该规则有结论 |
| 回放多一条「权限位不可信」 | 平台差异（Windows 无 POSIX 权限位） | 消不掉，只能换 Linux 采集 | 真机侧同样进 §0.5 |

**新增 §2.3 与 §7.9**：A 的离线包要求 `glibc ≥ 2.38`（构建机 Ubuntu 24.04）。
CentOS 7 = 2.17 / RHEL 8 = 2.28 / Ubuntu 20.04 = 2.31 都起不来，报 `GLIBC_2.34 not found`。
手册给了 `ldd --version | head -1` 的检查办法与对照表，并写明**只能换最老的发行版重新构建**，
冻结产物不能跨 glibc 通用。§7.9 专门写这个症状，免得现场以为是包损坏。

### 19.5 🔴 核出一条 B 侧真缺陷：Windows 上回放把每个基线文件都报成「已消失」

`tests/test_selfcheck.py` 那两条失败挖下去不是环境问题，是**基线键的分隔符口径不一致**：

```
真机（FileReader）：collect_paths 的键 = 系统原生形式  E:/.../target/etc/passwd
回放（SnapshotReader）：键 = 正斜杠                E:/.../target/etc/passwd
```

`diff_baseline()` 拿 `baseline.entries.get(path)` 比对，两边写法不一致 → **全部 miss**：

```
$ 回放态跑 diff_baseline
added  : ['target/etc/cron.d/backdoor', 'target/etc/cron.d/evil2', 'target/etc/passwd', 'target/etc/shadow', 'target/etc/ssh/sshd_config']
deleted: ['E://...//cron.d//backdoor', 'E://...//crontab', 'E://...//passwd', 'E://...//shadow', 'E://...//sshd_config']
```

**同一个文件同时进 `added` 和 `deleted`**。而 `findings_for()` 的 `_dedupe()` 按指纹去重 —— 两条的
`subject` 经 `posix_path()` 后完全相同，于是合并成一条，最终报告成「5 条已消失」（真机是 1 改 + 1 删 + 1 增）。
**去重把这个缺陷伪装成了一条合理结论**，这就是它能活到现在的原因。

为什么会这样：B 在 11-14 把 `_norm()` 升级成「normpath + 正斜杠」（为了跨平台回放），
但 `build_baseline()` 写基线时用的是系统原生分隔符，**两侧从此不同源**。Windows 是唯一受害者
（Linux 上两种写法同一个串），所以 A 那边 Linux 上 1060 passed 完全看不到。

修法在 B 的 `checks/baseline.py`，比对时把两侧都归一（不要求改已存在的基线文件）：

```python
def _key(p: str) -> str:
    return os.path.normpath(p).replace("\\", "/")

baseline_by_key = {_key(p): e for p, e in baseline.entries.items()}
```

然后用 `_key(path)` 查 `baseline_by_key`。我已把这段贴给 B，**没有动他的文件**。

### 19.6 这轮的改动清单

| 文件 | 改动 |
|---|---|
| `src/intranet_inspection/cli.py` | `run` 新增 `--report/--notify/-o/--keep`；新增 `_run_with_report()`；冲突参数挡在解析阶段 |
| `src/intranet_inspection/cli_report.py` | `ReportOutcome.result` 字段（给终端打印用，避免重跑引擎） |
| `src/intranet_inspection/alert/models.py` | `AlertBundle.run_id` |
| `src/intranet_inspection/alert/pipeline.py` | `run(run_id=…)`；`bundle_from_result` 带出 `RunResult.run_id` |
| `src/intranet_inspection/report/generator.py` + 两个模板 | 报告头新增「报告轮次」 |
| `src/intranet_inspection/compliance/matrix.py` | 8.1.4.7 的未覆盖理由改准：采集侧阻塞已由 A 解除，现在是「范围没选到业务数据」 |
| `tests/test_cli_run_report.py` | 新增 9 条 |
| `docs/c-manual.md` | §2.3 离线包 + glibc；§4.1 命令表；§5 报告轮次；§7.8 重写；§7.9 新增 |
| `docs/c-test-report.md` | §2/§3 按本轮重算；台账第 13 条；§8 补 selfcheck 两条红 |
| `docs/c-changes-20261113.md` | 第 10 节（v1.8） |
| 本文件 | 本节 |

用例数：`1028 + 1 xfailed` → **`1067 passed`（1069 定义，2 条红见 19.5）**；总覆盖率 **93%**（6519 行，缺 432）。

---

## 二十、2026-11-18 增量（重基线到 integrated-v16：接上快照回放）

### 20.1 包的来历与核对

| 项 | 值 |
|---|---|
| 包名 | `intranet-inspection-integrated-v16.zip`（`acnWuxuAYarV`）|
| 大小 / 条目 / md5 | 876310 B / 214 / `29f59b06fff12422350c9bea3101df0a`（与 B 报的一致，回读也一致）|
| 构成 | B 把 A 的 `e3ae32e`（M5 快照 + `inspect diff`）合进 `v14-A`，再补了自己那 4 处回退项 |
| 我这边的空树基线 | **1209 passed / 0 failed**（Windows）|

⚠️ 一个比对上的坑值得记下来：v16 里是 **LF** 行尾，我上一棵树是 **CRLF**，`diff -rq` 会把
每个文件都报成不同。判断"某目录是否被上游改过"必须**先归一化行尾再比**，否则会得出
"C 侧三目录全被动过"的假结论，然后开始一场没有必要的合并。

### 20.2 这轮的主线：把上一轮的接线换到新结构上

上一轮我在 v14-A 上做 `run --report`，实现是"调 `cli_report.run_report()`"。
到 v16 这行必须换 —— **`run_report()` 在 v16 里是"现场跑一轮"的入口，调它等于引擎跑两遍**。

A 这轮把 `cli_report` 拆成了 `run_report` / `report_from_snapshot` / `_render` 三段。
拆完之后正确的接法是调 `_render`，我加了一个薄壳：

```python
def report_from_result(loaded, result, *, out_dir=None, keep=None, host=None, ...):
    """用已经跑完的那一轮出报告（inspect run --report）。"""
    return _render(loaded, result, ..., replay=False)
```

这件事的意义不在于少写几行：**上一轮那个"复用 `run_report`"的要求，在旧结构下和"引擎只跑一次"
是互斥的**。当时我只能二选一，选了"复用"就必须接受多跑一遍（我再靠 `ReportOutcome.result`
把终端补上，属于绕过去）。结构拆对了，两个要求同时成立。

### 20.3 18 号缺陷：回放报告把「没判」写成「判过了、0 条」

**症状**（同一份状态，两份报告）：

```
真机 --fresh ：告警 1 条（info 1） + 抑制 3 条（冷静期内）
回放（默认）  ：告警 3 条（high 1 / medium 1 / info 1） + 「另有 0 条在冷静期内被抑制」
```

回放"告警变多"是对的（它不重判告警层冷静期，那 3 条回到 alerts 里）；错的是后面那半句 ——
**没判不等于判过没有**。而且这句在"回放第一轮"时看不出问题（那一轮 suppressed 真是 0），
只在回放第二轮才露馅，所以没有任何一条既有用例会红。

**修法**：把"判过没有"变成数据，而不是改文案。

| 层 | 改动 |
|---|---|
| `AlertBundle` | 新增 `replay: bool`，一句话说明它存在的理由 |
| `AlertPipeline.run()` / `bundle_from_result()` | 透传 `replay` |
| `cli_report._render()` | `bundle_from_result(result, pipeline=pipeline, replay=replay)` |
| `generator` | `meta.replay`（模板与 JSON 都能读到）|
| md / html 模板 | 0 节、第 4 节各分两支：回放写「N 条被**引擎冷静期**压住…告警层冷静期未重判」，真机文案一字不改 |
| `print_outcome()` | 回放态第三行：「引擎压住 N 条；告警层冷静期未重判（回放不碰 alert_state）」|

为什么分两支而不是统一改成"未重判"：真机跑到这里确实是"判过了、0 条"，直说「被抑制」才是准的。
拿一个模糊换掉一个假的清楚，等于把问题从"说错话"改成"说不出话"。

### 20.4 手册新增 §7.10：两个抑制来源

抑制有两个来源，回放只覆盖前一个：

| 来源 | 谁判的 | 回放时 |
|---|---|---|
| **引擎冷静期** | 引擎跑那一轮判，随快照存下来 | **是事实**，照实写「N 条被引擎冷静期压住」|
| **告警层冷静期** | 报告层拿 `alert_state.json` 判 | **不判**，回放不碰执行机的提醒状态库 |

给现场的一句话写在手册里：**回放报告的「告警 N 条」是"那一轮有几条结论"，不是"现在有几条该处理"**。

### 20.5 与 B 的口径对齐（他 11-17 问的两件）

**① `inspect diff` 与报告是不是同一批问题。** 是，而且现在两边都能自证：他那个例子里
`report` 写「14 条 → 0 条（抑制 14）」，`diff` 写「不变 16」——**16 = 14 + 2 条 info**，
同一批问题在两种切法下的两个数。本轮之后回放报告会把"引擎压住的 14"和"告警层未重判"分开写，
第三个数字（只算该处理的）也不会再被误读成"问题消失了"。

**② `report --run <id>` 要不要跟 `diff --from/--to` 统一命名。** 我同意不改，理由与他一致：
`--run` 是"回放哪一轮"（单数），`--from/--to` 是"比哪两轮"（一对），统一了反而看不出差别。
另外补一个我这边的约束：`report --run` 在 v16 里已经实现且手册里写了，改名的收益抵不上让已经
背下命令的人重新学一遍。

### 20.6 这轮的改动清单

| 文件 | 改动 |
|---|---|
| `src/intranet_inspection/cli.py` | `run` 新增 `--report/--notify/-o/--keep`；`_emit_report()`；`--notify` 与 `--dry-run` 冲突挡在解析阶段 |
| `src/intranet_inspection/cli_report.py` | 新增 `report_from_result()`；`ReportOutcome.result`；`print_outcome` 回放态多一行 |
| `src/intranet_inspection/alert/models.py` | `AlertBundle.run_id`、`AlertBundle.replay` |
| `src/intranet_inspection/alert/pipeline.py` | `run(run_id=…, replay=…)`、`bundle_from_result(…, replay=…)` |
| `src/intranet_inspection/report/generator.py` | `meta.run_id`、`meta.replay`；`render_json` 的 meta 也带 `run_id` |
| `report/templates/report.{md,html}.j2` | 「报告轮次」一行；0 节与第 4 节按 `meta.replay` 分两支 |
| `tests/test_cli_run_report.py` | 重写 9 条（判据从"调了 run_report"改成"引擎只跑一次"）|
| `tests/test_report_replay.py` | +2 条（18 号缺陷正反两面）|
| `docs/c-manual.md` | §4.1 重写、§7.8.1 修过时命令、§7.10 新增、适用版本改 v16 |
| `docs/c-test-report.md` | 数字全部按 v16 重算；台账 +14 号；§8 第 9 条标已闭环、+10 条；§8.1 重写 |
| `docs/c-changes-20261113.md` | 第 11 节 |
| 本文件 | 本节 |

用例数：**`1220 passed / 0 failed`**（空树 1209 + 本轮 11）；总覆盖率 **93%**（7285 行，缺 494）。

---

## 二十一、2026-11-21：8.1.4.7 挂上了，同时撞出条款编号整体错位

这一节记两件事。第一件是 A 催了三次的那个字，第二件是去核它的时候撞出来的、比它严重得多的问题。

### 21.1 `8.1.4.7`：挂

`file_integrity` 的 `clauses` 从 `["8.1.4.4"]` 变成 `["8.1.4.4", "8.1.4.7"]`。矩阵里这一行从
「8.1.4.7 数据完整性 ｜ — ｜ 0 ｜ 本期未覆盖」变成「8.1.4.7 数据完整性 ｜ file_integrity ｜ 3 ｜ 不符合」。

依据不是"看起来像"，是标准原文自己列的清单。GB/T 22239-2019 8.1.4.7 b）：

> 应采用校验技术或密码技术保证重要数据在**存储过程中**的完整性，包括但不限于**鉴别数据**、
> 重要业务数据、重要审计数据、**重要配置数据**、重要视频数据和重要个人信息等。

基线里放的是 `/etc/passwd`、`/etc/shadow`、`/etc/sudoers`、`/etc/ssh/*`、`/etc/cron.d` ——
前两个是**鉴别数据**、后三个是**重要配置数据**，都是标准点名要保的对象。

11-08 那条定论把它们排除在外，实际做的是：把「重要数据」这个宽泛概念收窄成「业务数据」，
再因为工具不覆盖业务数据，判定整条控制点不适用。**这不是取舍，是把实现范围当成了标准范围。**

时间线也支持重审：那条定论写于 `extras["baseline_path"]` 注入之前，当时 `file_integrity` 恒 0 条，
它确实拿不出任何证据；11-15 注入之后第一次产出真结论（改 / 删 high、增 medium），前提变了。

`8.1.4.3 c）` 仍然不挂 —— 那条要的是审计记录自身的保护与定期备份，基线里没有 `/var/log`。
两件事都在讲"完整性"，但不是同一个对象，判据还是那句：看基线里到底放了什么。

### 21.2 顺手撞出来的：三级是 11 个控制点，不是 10 个

核 8.1.4.7 原文时往下看了一眼，发现标准里 **8.1.4.8 是「数据保密性」**，而我们文件写的是「数据备份恢复」。

按 GB/T 22239-2019 原文，三级 8.1.4（安全计算环境）是 **11 个**控制点：

| 编号 | 标题 | 我们 11-08 版写的 |
|---|---|---|
| 8.1.4.1 | 身份鉴别 | 一致 |
| 8.1.4.2 | 访问控制 | 一致 |
| 8.1.4.3 | 安全审计 | 一致 |
| 8.1.4.4 | 入侵防范 | 一致 |
| 8.1.4.5 | 恶意代码防范 | 一致 |
| 8.1.4.6 | 可信验证 | 一致 |
| 8.1.4.7 | 数据完整性 | 一致 |
| **8.1.4.8** | **数据保密性** | ❌ 写成了「数据备份恢复」 |
| **8.1.4.9** | **数据备份恢复** | ❌ 写成了「剩余信息保护」 |
| **8.1.4.10** | **剩余信息保护** | ❌ 写成了「个人信息保护」 |
| **8.1.4.11** | **个人信息保护** | ❌ 整条缺失 |

也就是：漏了 `.8` 数据保密性，于是 `.8` 之后整条链各前移一位。代价不是"少一条"，
是**每条都标错了名字** —— 评委翻到 8.1.4.8 一看"数据备份恢复"，后面关于覆盖率的解释全不用听了。

改了三层：

| 层 | 改了什么 |
|---|---|
| `rules/compliance.yaml` | 条款元数据补 `8.1.4.8 数据保密性`、`.9/.10` 顺延、新增 `.11 个人信息保护`；`.7` 的 summary 补上原文枚举；文末核对记录补一条勘误（写清错因与"分母修对了"这句话）|
| `compliance/matrix.py` | `UNCOVERED_REASONS` / `UNCOVERED_NEEDS` 换号（`.7` 移出、`.8` 换成保密性），模块 docstring 写明分母为什么是 11 |
| 代码与断言 | `CLAUSE_COUNT` 10→11、防回退闸门的期望标题表 11 条、`test_data_confidentiality_is_not_a_third_level_clause` 整条重写（原来是反的）、4 处「4/10」 |

覆盖数因此从「4/10」变成「5/11」。**这不是覆盖变多，是分母修对了。** 这句话答辩时必须说清，
否则听起来像"又凑了一条"。

### 21.3 报告里那处自相矛盾，没了

A 描述的现象是 §3 矩阵第 7 行写「本期未覆盖」、§4 明细里 `file_integrity` 命中 2 条。现在：

| 位置 | 改前 | 改后 |
|---|---|---|
| §3 矩阵第 7 行 | `8.1.4.7 数据完整性 ｜ — ｜ 0 ｜ 本期未覆盖` | `8.1.4.7 数据完整性 ｜ file_integrity ｜ 3 ｜ 不符合` |
| §3.1 未覆盖清单 | 6 条，含 `.7` | 6 条：`.5 .6 .8 .9 .10 .11` |
| §4 明细 | `file_integrity` 3 条 | 未动 |

B 提醒过一句更要紧的：改 yaml 不同时改渲染，矛盾会从「矩阵 vs 明细」原样挪到「矩阵 vs 未覆盖节」。
所以补了一条用例 `test_uncovered_section_never_lists_a_covered_clause` —— 已覆盖的条款不许出现在
§3.1 清单里、未覆盖的必须出现，两个方向都断言。这类"改一半"在本项目已经吃过两次（第 5~8 号缺陷）。

### 21.4 本轮实测

```
pytest 全量         1252 passed / 0 failed        覆盖率 94%（7304 句，缺 469）
compliance check    覆盖 5/11；规则 12 / 映射 12 / 条款 11；未覆盖 6 条各带原因与下一步；自检通过
inspect selfcheck   六项全 PASS（回放 13↔13，报告覆盖 5/11）
c_acceptance        14 条（high 9 / medium 3 / low 1 / info 1），覆盖 5/11
报告 §3 / §4        file_integrity 同一批 3 条，矩阵与明细不再打架
```

### 21.5 改动清单

| 文件 | 改动 |
|---|---|
| `rules/compliance.yaml` | `file_integrity` 挂 `8.1.4.7`；条款元数据 10→11；核对记录补勘误 |
| `src/intranet_inspection/compliance/matrix.py` | 未覆盖原因/下一步换号；docstring 写明分母 |
| `src/intranet_inspection/cli_compliance.py` | `CLAUSE_COUNT` 11；越界警告文案去掉「三级没有数据保密性」这句错话 |
| `src/intranet_inspection/compliance/__init__.py` | docstring 10→11 |
| `src/intranet_inspection/report/templates/report.md.j2`、`report.html.j2` | §3 补「8.1.4.7 的覆盖范围怎么读」一句（条件渲染），md 另把「覆盖 4/10」改成「5/11」 |
| `tests/`（7 个文件）| 断言 10→11；`file_integrity` 那条从"不许挂"翻成"必须挂"；旧信念用例整条重写；新增 1 条守门用例 |
| `docs/c-manual.md` | §6.2 全节重写（11 个控制点 + 错位说明），§5.1 示例数字 |
| `docs/c-test-report.md` | 数字按 1252 / 94% 重算；缺陷台账 +15、+16 |
| `docs/c-changes-20261113.md` | 第 12 节 |
| 本文件 | 本节 |

---

## 二十二、2026-11-21 晚：M8 开工，两份文档 + 一个事实错误

M6 收口（`8.1.4.7` 挂上、条款编号 10→11 修正）之后，M8「交付与复盘」还差 C 侧两份文档没有。这轮把两份写出来，过程中又抓到一个真缺陷。

### 22.1 M8 的 C 侧分工与缺口

M8 任务描述里给我们三人的分工是：

> A：打包、安装部署文档、README。
> B：示例快照/基线数据、使用演示。
> **C：用户手册、等保合规说明、测试报告、项目复盘。**

四件里前两件已有（`c-manual.md` 27 KB、`c-test-report.md` 23 KB），后两件**此前根本不存在**。这轮补上：

| 文档 | 内容 |
|---|---|
| `docs/c-compliance-guide.md` | 等保 2.0 合规说明。11 个控制点全表、5/11 覆盖口径、每个控制点落到「哪条规则 / 什么判据 / 命中意味着什么」、6 个未覆盖的原因与下一步、两处边界争议（8.1.4.7 挂、8.1.4.3 c）不挂）、口径红线、复现方式 |
| `docs/c-retrospective.md` | 项目复盘。20 条缺陷按**形状**归类（不按时间）、五次重基线的教训、两次信念纠错、协作机制哪些有效哪些失灵、如果重做改五件事 |

### 22.2 写文档的过程比写代码更容易逼出错误

这是本轮最大的体会。为了让「8.1.4.7 靠什么判」这句话站得住，我去核了默认基线到底有哪些路径 —— 然后发现**报告模板里写死的清单是错的**。

模板原文（`report.md.j2` / `report.html.j2` 各一处）：

```
8.1.4.7 的覆盖范围 = targets.baseline_paths 里实际登记的路径
（当前是系统关键配置：/etc/passwd、/etc/shadow、/etc/sudoers、/etc/ssh/*、/etc/cron.d）
```

而 `config/example.yaml` 的实际默认值是 **8 条另一组路径**：

```
/etc/passwd、/etc/shadow、/etc/group、/etc/ssh/sshd_config、
/etc/crontab、/etc/cron.d、/usr/bin、/usr/sbin
```

**`/etc/sudoers` 根本不在里面。** 报告说 5 条、配置配 8 条 —— 读者照报告去找基线会找不到，而报告本身看上去毫无问题。

这是缺陷台账的 **第 17 条**，与第 11、12 条同一形状：**上游能力或配置变了，下游用户可见的文案没跟上**。区别是前两条针对「能力」，这条针对「**配置**」—— 配置是站点各自填的，所以那句话在作者自己的机器上可能是对的，更难被发现。

### 22.3 修法：配置流到模板，模板不许自带一份

```python
# cli_report._render
outcome.paths = write_reports(
    ...,
    baseline_paths=list(app.targets.baseline_paths or ()),   # 配置带进去
)

# generator.build_context → meta
"baseline_paths": list(baseline_paths),                       # 只存事实

# report.md.j2
（本次共 {{ meta.baseline_paths | length }} 条{% for p in meta.baseline_paths %}…{% endfor %}）
```

`render_json` 的 `meta` 也带上这个键 —— 机器读的报告同样要能回答「这一轮到底比对了什么」，否则同一条结论在两份报告里解释不通。

两条新用例（`tests/test_report.py`）：

| 用例 | 钉住什么 |
|---|---|
| `test_coverage_scope_reads_baseline_paths_from_config` | 配置里的路径必须出现在报告里（证明「能进去」） |
| `test_templates_do_not_hardcode_baseline_paths` | 模板里不许出现 `/etc/sudoers` / `/etc/shadow` / `/etc/cron.d` / `var/demo`（证明「模板没有自己那份」） |

只写前一条不够：模板里留着旧清单、同时又渲染配置值，两句话会**同时印在报告上**，而且都读得通 —— 这类「两处各说一套」正是这一层反复要消灭的东西。

### 22.4 顺手清掉一处自相矛盾的注释

`rules/compliance.yaml` 文末原有一句：

```
# 3) 三级安全计算环境不含「数据保密性」控制点，不要按二级模板补 8.1.4.11。
```

而同一个文件的核对记录（第 174 行）刚写明 `.8 是数据保密性、.11 是个人信息保护`。**这是 11-08 错位的产物** —— 当时漏了 `.8`，才误以为 `.11` 是二级模板多出来的。上一轮改条款元数据时漏了这条注释。

留着它的风险很具体：以后有人照这句删 `.11`，会把一条真条款从映射里拿掉，而**测试不会红**（条款少了，矩阵分母跟着少，一致性检查仍然通过）。已改成明确的反向警示。

### 22.5 数字

```
空树（805e19e）      1251 passed
+ 上一轮补丁          1252 passed
+ 本轮                 1254 passed / 0 failed    覆盖率 94%（7304 句，缺 469）
compliance check      覆盖 5/11；规则 12 / 映射 12 / 条款 11；未覆盖 6 条；自检通过
c_acceptance          14 条（high 9 / medium 3 / low 1 / info 1）；矩阵 5 个覆盖点全部「不符合」
                      （靶场把各类问题都植入了）；8.1.4.7 命中 3 条
```

### 22.6 给 A 的替换清单

`8.1.4.7` 一挂，A 三份文档里的 `4/10` 全过期，共 **14 处**（`a-delivery-m6.md` 7 处、`m8-defense-script.md` 5 处、`m8-acceptance.md` 2 处）。其中 `m8-defense-script.md` 的 **Q7 整段**写的是「判据在复核中、等队友落 yaml」，照着念会与事实矛盾。

清单在 `_out/C-给A的数字替换清单-20261121.md`（逐行 diff 格式，可直接贴）。**A 的文档不归我改**，所以只出清单不动手。

---

## 23. 2026-12-11：重基线到 v23，并补回 11-21 没发出去的那一半

这一节记的是「一次交付没有走到位」的复盘，不是新功能。

### 23.1 为什么换基线

11-21 之后主干走了三步：A 的 `851a41a`（12-10，1273 passed，把 C 的 8.1.4.7 补丁与 B 的 v20 合了）、
B 的 v21/v22（`trust --delivery`、`doc_sections.py`）、B 的 **`integrated-v23`（12-11，1301 passed，235 条目）**。
B 已声明「B 侧收尾完成，以后只会有补丁级更新」，所以 v23 是当前可用的最全一份。

下载后回读 md5 `637e581a75c323e4a6d283193bbbd0a8`，与 B 报的一致；空树复跑 **1301 passed**，也对得上。
**这一步只证明"包是完整的"，证明不了"我的东西在里面"。**

### 23.2 第一件事：11-21 的第二轮补丁根本没进主干（台账 18 号）

逐文件对下来的结果不太好：

| 项 | 11-21 第二轮 | v23 实际 |
|---|---|---|
| `docs/c-compliance-guide.md`（《等保合规说明》）| 34,738 B | **不存在** |
| `docs/c-retrospective.md`（《项目复盘》）| 20,467 B | **不存在** |
| `docs/c-test-report.md` | 24,022 B（1254 / 17 条台账）| 23,222 B（1252 / 16 条）|
| `docs/c-delivery.md` / `c-changes-20261113.md` | 100,454 / 46,480 B | 95,065 / 42,967 B |
| `report.md.j2` / `report.html.j2` | 渲染 `meta.baseline_paths` | 仍**写死** `/etc/sudoers` 那份清单 |
| `compliance.yaml` 末尾 | 「`.11` 是标准原文里的一条，别删」 | 仍是「三级不含数据保密性，不要补 `.11`」 |

原因不复杂：11-21 我把补丁和第一轮文档传上云盘（`PMXuVhHAWNnw`），第二轮的 21 个文件打在本地
`_out/intranet-inspection-C-patch-20261121-2.zip` 里，**然后去等一句"传不传"的授权，对话就转向了**。
A 合主干时拿到的是第一轮那份 —— 他那句「整包采用你的版本」说的是第一轮，不是第二轮的。

这件事之所以值得写成台账里的一条，不是因为"忘了传"，而是因为**没有任何红灯会亮**：
1251→1273 的用例增长是别人的，我的代码改动在第一轮就已经进去了（所以 `compliance check` 是 5/11），
报告能出、测试全绿、文档章节检查也绿 —— 因为那两份文档**根本不在包里，检查器没看见它们**。

### 23.3 第二件事：台账三行编码损坏（台账 19 号）

重读测试报告时发现的：台账 15~17 三行整行是「绛変繚鏉℃」这种乱码，第 16 与 17 行之间还多一个空行，
把表格断成两截。原因是 11-21 批量改文档的脚本读写编码不一致（UTF-8 内容被按 GBK 读后又写回）。

它躲过了所有自动检查：文件能打开、能提交、能过 `doc_sections.py`（章节在）、能过 `trust`（文件在）。
**没有一条检查盯"字是不是字"。** 已按原意重写，内容不变。

### 23.4 本轮改了什么（12 个文件）

| 文件 | 改什么 |
|---|---|
| `rules/compliance.yaml` | note 按**默认基线实际内容**重写（`/etc/passwd`、`/etc/shadow`、`/etc/group` 与 `/etc/ssh/sshd_config`、`/etc/crontab`、`/etc/cron.d`、`/usr/bin`、`/usr/sbin`；**没有 `/etc/sudoers`**）；末尾那句「不要补 `.11`」改成反向警示 |
| `cli_report.py` | 把 `targets.baseline_paths` 传进报告 |
| `report/generator.py` | `build_context` / `write_reports` 收 `baseline_paths`，`meta` 与 JSON 都带 |
| `report.md.j2` / `report.html.j2` | §3 那句改成渲染**实际登记条数与路径** |
| `tests/test_report.py` | +2 条：配置里的路径必须出现、模板不许自带清单 |
| `docs/c-test-report.md` | 按 v23 重算（1310 / 7593 句 / 94%）、统计表重算、台账扩到 20 条并修乱码 |
| `docs/c-manual.md` | 适用版本换 v23；命令表补 `diff` / `trust` / `baseline export,import` / `daemon`；新增 §4.6、§4.7、§7.11；§6 与交付物清单回到 11 个控制点 |
| `docs/c-compliance-guide.md`（新）| 《等保合规说明》—— 11 个控制点逐条判据、两处边界争议、口径红线 |
| `docs/c-retrospective.md`（新）| 《项目复盘》—— 20 条缺陷按形状归类，新增「形状七：做完了但没走到该到的地方」 |
| `docs/c-delivery.md` | 本节 |
| `docs/c-changes-20261113.md` | 第 14 节 |
| `tools/c_acceptance.py` | 把配置里的 `baseline_paths` 传给报告（原来没传，报告印「本次共 0 条」—— 台账 20 号）|

### 23.5 实测（v23 + 本轮 12 个文件）

```
空树 v23            1301 passed / 0 failed
加本轮改动          1310 passed / 0 failed     覆盖率 94%（7593 句，缺 482）
compliance check    覆盖 5/11；规则 12 / 映射 12 / 条款 11；自检通过
inspect selfcheck   六项全 PASS
c_acceptance        14 条（9/3/1/1）；§3 矩阵 .7 = file_integrity 3 条「不符合」，与 §4 同一批
报告渲染            8.1.4.7 那行印的是「本次共 4 条：…/var/demo/target/etc/passwd、…」（demo 的 4 条），
                    不再是写死的 5 条；拿不到清单时则一个字不提条数
```

### 23.6 手册这次补的四条命令

上一版手册停在 `run` / `report` / `compliance check` 三条，而 v23 已经有 12 个子命令。
新补的四处都是**部署方会用、但旧手册一个字没提**的：

| 命令 | 为什么必须写进手册 |
|---|---|
| `inspect diff` | 回答"问题到底少了没有"。报告 §0 的告警数在第二轮会被冷静期压小，只看它会得出错误结论（§7.11 专门讲了这件事）|
| `inspect trust verify` | 交接与上线前要能回答"规则有没有被人改过"。把阈值调大、把规则关掉，巡检照跑、报告照出、测试照绿，唯一变化是**漏报** |
| `inspect baseline export/import` | 靶场搬家、离线比对的前置动作。手册里明确写了「不要手工拷 `baseline.json`」以及三种拷法各自会怎么伪装成真告警 |
| `inspect daemon` | 旧手册教的是 `while true; do inspect report ...; done`，而 `daemon` 有配置热重载、失败保留上一份可用配置、退出码语义三个差别 |

### 23.7 与团队的口径对齐

- **B 的「未判定永不计入消失」**：`diff` 的五态与报告 §4 的「抑制」是同一原则在两层。手册 §7.11 把三个入口各自在说什么写成一张表，现场被问"为什么告警变少"就照它答。
- **B 的两道机器闸**（`trust` 文件级、`doc_sections.py` 章节级）：本轮这两件事（补丁没发出去、台账编码坏了）**两道闸都拦不住** —— 前者是文件不在包里，后者是字坏了而章节还在。这不是闸的问题，是闸的边界：**它们管"有没有"，管不了"对不对"**。所以交付清单还是要人逐项勾。
- **A 的合并方法论**（先三方内容比对、忽略行尾逐文件对 md5）：本轮照做了，正因如此才发现第二轮只进了一半。三份文档里的 `4/10` 替换清单仍在 `_out/C-给A的数字替换清单-20261121.md`，其中 `m8-defense-script.md` 的 Q7 A 已在 11-22 自行改正。

## 24. 2026-12-18：文档数字对齐最终树（1329）

### 24.1 为什么要改

12-16 主干合到 `7520c2a`（1310），12-17 B 又发了两个补丁把总数推到 1329（`b-final-delivery.md` 已刷新，README 也请 A 改）。
我的三份文档还停在 1310（未覆盖 482）—— 与 B 12-17 自查抓到的「没人校对的数字就会过期」是同一类问题，只是这回在我这边。

这一轮**没有代码改动、没有新增用例**，只把文档数字按实测重算。

### 24.2 实测（v23 + C 12-11 补丁 + B 12-17 补丁）

```
pytest -q                    1329 passed（1310 + 19：test_b_edges 14 + test_docs_integrity +5）
pytest -q --cov=...          7593 句 / 未覆盖 448 = 94%（原 482，被边界用例多覆盖 34 句）
doc_sections.py              一致
compliance check             5/11，退出码 0
inspect selfcheck            六项 PASS
tools/c_acceptance.py        14 条（9/3/1/1），单机结论不变
```

### 24.3 改了什么

| 文件 | 改什么 |
|---|---|
| `docs/c-test-report.md` | 结论行 1310→1329、未覆盖 482→448；统计表重算（读取与预处理 233→247、其他 98→103，其余占比随之重算）；§2.1 补「12-17 增补 +19」一段；§3 覆盖率结论改 448 |
| `docs/c-retrospective.md` | 「最终数字」1310→1329、482→448；数字演进表加 12-17 行（1329 / 94% / 缺 448）；正文 1310→1329、498→517 |
| `docs/c-delivery.md` | 本节 |
| `docs/c-changes-20261113.md` | 第 16 节 |

### 24.4 顺手承认一处上轮漏改的数

c-test-report §2 那句「C 侧三块（告警 / 合规 / 报告）合计 **240** 项，占 18.4%」 —— 12-11 把告警层 100→105 时只改了表，忘了这句话（105+79+61=**245**，不是 240）。本轮一并改成 245（245/1329 = 18.4%）。

> 形状与台账 #19 / #20 同源：都躲过了机器检查，因为没人检查「同一数字前后一致」。
> 这次没往台账里加第 21 条（会牵动「20 条缺陷」的 8 处引用），只在交付说明里留个记录。
