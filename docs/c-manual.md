# 内网安全巡检系统 · 用户手册（C 侧交付 · M8）

| 项目 | 内容 |
|---|---|
| 对应计划 | **M8 第 8 周 · 交付与复盘** 中的「用户手册」「等保合规说明」两项 |
| 适用版本 | 与 B 的 `intranet-inspection-integrated-v16` 同版（C 侧 `alert/` `report/` `compliance/` 三个目录在该包基础上增补，见《变更记录》第 11 节）；本手册描述的行为均有对应用例（见《测试报告》）|
| 读者 | 部署方（要装、要配、要看报告的人），不是改代码的人 |
| 平台 | 开发与实测在 Windows 11 + Python 3.13 完成；Linux 上除权限类结论更可信外，行为一致 |

> 这份手册只讲**怎么用**。每条设计取舍的"为什么"在《交付说明》里，这里不重复；
> 想改代码的人看源码注释，想问"为什么这么判"的人看《变更记录》。

---

## 1. 这个工具做什么、不做什么

**做**：读一台主机的日志与关键文件状态 → 按规则判定 → 去重后产出告警 → 映射到等保三级控制点 → 生成一份可归档的 Markdown + HTML 报告。

**不做**（这一节比上一节重要 —— 边界不清，报告就会被当成"系统安全证明"）：

| 不做 | 原因 | 在报告里如何体现 |
|---|---|---|
| 不代替漏扫/渗透测试 | 只读日志与文件，不发包、不探测端口 | 报告不出现"漏洞"字样，只有"命中规则" |
| 不判断"系统是否安全" | 只能给"本轮命中了什么""哪些项没查成" | 0 条告警 ≠ 安全，见 §5.1 |
| 不覆盖等保三级全部 10 个控制点 | 本期能拿到证据的只有 4 个（8.1.4.1~.4） | 报告 §3.1 逐条写明"为什么做不到 + 要覆盖需要什么" |
| 不自动处置（不封 IP、不改配置） | 只读工具，越权写会带来比漏报更大的风险 | 报告给"处置建议"，执行由人做 |

---

## 2. 安装

### 2.1 从源码（推荐，本项目的验收形态）

```bash
# 需要 Python 3.10+
pip install -e ".[dev]"          # 开发/验收：带 pytest
# 或只要运行
pip install .                    # jinja2 已在主依赖里，装完即可生成报告
```

装完自检：

```bash
inspect version                  # 打印版本
inspect checkers                 # 列出已注册的检查项（12 条规则，见 §4.5）
inspect config validate -c config/example.yaml
```

> **踩过的坑**：如果 `pip install .` 之后 `inspect report` 报 `ModuleNotFoundError: jinja2`，
> 说明安装的是旧包（当时 `jinja2` 还在 `[project.optional-dependencies] report` 里）。
> `report/generator.py` 顶层就 import jinja2，它必须是主依赖。源码树里 `pytest` 全绿也发现不了这个错 ——
> 只有"装完之后"才出现。v6 已修正，`dist/` 里旧包请勿使用。

### 2.2 离线部署（无外网机器）

```bash
# 有网机器上
pip download -d wheels -r requirements-offline.txt
# 目标机器上
pip install --no-index --find-links wheels -r requirements-offline.txt
```

### 2.3 用 A 的离线包（目标机连 Python 都没有）

A 出了一份冻结包 `intranet-inspection-0.1.0-linux-x86_64.zip`，自解压即用，不需要 Python、不需要外网。

**装之前先看一行 glibc 版本**，这步别跳：

```bash
ldd --version | head -1        # 输出形如 ldd (Ubuntu GLIBC 2.39-0ubuntu8) 2.39
```

| 目标机 | glibc | 能不能跑 A 的包 |
|---|---|---|
| Ubuntu 24.04 | 2.39 | 能 |
| Ubuntu 22.04 | 2.35 | 能 |
| Ubuntu 20.04 | 2.31 | **不能** |
| RHEL 8 / Rocky 8 | 2.28 | **不能** |
| CentOS 7 | 2.17 | **不能** |

包是在 Ubuntu 24.04 上构建的，产物要求 **glibc ≥ 2.38**。低于这个版本，`./bin/inspect` 一起来就是
`version 'GLIBC_2.34' not found` —— 这不是包坏了，是版本对不上。绕法只有一个：在**最老的目标发行版**
上重跑一遍 `build_offline.py`（比如用 `centos:7` 容器构建），冻结产物不能跨 glibc 版本通用。

装完自证：

```bash
./bin/inspect selfcheck        # 六项：运行环境 / 规则装配 / 端到端 / 报告生成 / 回放一致 / 目录可写
```

退出码 **0 = 六项全 PASS，1 = 有 FAIL，2 = 有 SKIP**。SKIP 单独一个码是有意的：
少跑一项却说"通过"，和契约里"`0 条` 与没查同形"是同一个坑。每一条 FAIL 怎么处置见包里
`docs/m8-offline-deploy.md` 的故障对照表。

---

## 3. 配置

### 3.1 最小可跑配置

```yaml
tool:
  version: "0.1.0"
  dry_run: true                 # 首次部署必须 true：只记录、不发通知

engine:
  max_workers: 4                # 并发上限；内网老机器 8 已偏激进
  task_timeout: 60              # 单个检查项超时（秒）
  incremental: true             # 日志没变就复用上轮结论
  resume: true                  # 大范围哈希被打断后从断点继续

cache:
  db_path: var/inspect.db       # 相对路径按配置文件所在目录解析

targets:
  host: web01                   # 受检主机名（进报告头与指纹）
  log_sources:
    - name: auth
      format: syslog
      candidates:               # 按序探测，第一个存在的即采用
        - /var/log/auth.log
        - /var/log/secure
  whitelist: []                 # 白名单（绝对路径或 IP/账号），见 §7.3

rules:
  files:
    - rules/builtin.yaml        # 检测规则（A 维护）
    - rules/compliance.yaml     # 等保映射（C 维护）

alert:
  dedup_window_minutes: 60      # 冷静期：同一问题窗口内不重复通知
  channels:
    - type: file
      path: var/alerts
    - type: jsonl
      path: var/alerts/alerts.jsonl
    - type: smtp
      host: mail.example.com
      port: 25
      mail_from: inspect@example.com
      mail_to: [secops@example.com]
      min_level: medium         # 只发 medium 及以上
    - type: syslog
      host: 10.0.0.10
      port: 514
      min_level: info           # 关联分析不砍低危

report:
  output_dir: var/reports
  keep: 30                      # 只留最近 30 轮（守护模式一天 288 轮，不设会堆成山）
```

### 3.2 关键字段的三个约定

1. **`candidates` 而不是 `path`**（契约 §5.3）：不同发行版的日志路径不一样，写死一条必然在另一半机器上"读不到"。
   按序探测，探测结果进报告 §1（"读到/没读到"必须一眼可分）。
2. **`keep` 一定要设**。默认 `0` = 不清理。守护模式 `--interval 300` 一天 288 对文件，两周 4000 多个。
3. **`dry_run` 首次必须 `true`**。影子模式出报告但不投递通道，先看告警质量再决定接不接通知。

### 3.3 四个通道的取舍

| 通道 | 作用 | 建议 |
|---|---|---|
| `file` / `jsonl` | 归档：这一轮到底报了什么 | **必开**，投递顺序第一 |
| `smtp` | 通知人 | `min_level: medium`，别把 info 灌进邮箱 |
| `syslog` | 汇入 SIEM 做关联 | `min_level: info`，别砍低危 —— 关联分析靠的正是低危拼图 |

> 通道失败不会让这一轮白跑：报告照常生成，正文 §1 会出现「⚠️ 通知投递失败」一行。
> 这一行是刻意加的 —— 否则"没收到邮件"会被读成"没有问题"。

---

## 4. 命令

### 4.1 主命令

| 命令 | 做什么 | 谁用 |
|---|---|---|
| `inspect run -c cfg.yaml` | 跑一轮：探测源 → 并发检查 → 去重 → 打印结论。不出报告 | 日常看结论 |
| `inspect run -c cfg.yaml --report` | 同上，并把报告也落盘（md/html/json） | 一条命令搞定的时候 |
| `inspect run -c cfg.yaml --notify` | 上面那条 + 真的投递告警通道（隐含 `--report`） | 巡检完要发出去 |
| `inspect report -c cfg.yaml` | **回放最近一轮快照**出报告：不重跑、不投递 | 看历史那一轮、演示 |
| `inspect report -c cfg.yaml --fresh` | 现场跑一轮再出报告（要投递也走这条） | 现在就想要一份新报告 |
| `inspect report -c cfg.yaml --run <id>` | 回放指定轮次 | 复盘某一次 |
| `inspect compliance check` | 映射与规则双向核对，打印合规覆盖矩阵 | 改完映射后自检 |

**几条命令的判定逻辑完全同源**：`run --report` 内部调的是 `cli_report.report_from_result()`，
它只是报告链路共用的那个 `_render()` 的薄壳 —— 报告层的正文只有一份实现。
这里有个坑值得说明：**不能让它去调 `inspect report` 用的那个函数**，那个会再构造一次引擎，
于是引擎跑两遍、出现两个 `run_id`，终端和报告又对不上了。

`run --report` 与 `report` 的差别在默认值：**`run --report` 默认影子模式**（出报告、不投递），
要投递得显式加 `--notify`；`report --fresh` 是否投递沿用配置里的 `tool.dry_run`。这个差别是刻意的 ——
先看报告、再接通道，比"跑一次就发出去"安全。

```bash
inspect run -c cfg.yaml --report            # 出报告，不投递（影子）
inspect run -c cfg.yaml --report --notify   # 出报告 + 投递（一条命令做完）
inspect run -c cfg.yaml --notify            # --notify 隐含 --report
inspect run -c cfg.yaml --report --dry-run  # 报错：两个参数意图相反，不静默取一个
inspect report -c cfg.yaml --fresh          # 现场跑一轮再出报告
```

⚠️ **`inspect report` 不带 `--fresh` 时不会去跑引擎**。状态库里还没有任何快照时它会直接报错
（退出码 2）—— 这是刻意的：顺手跑一轮出来的结论会被冷静期压成「0 条」，比报错危险得多。

### 4.2 `inspect report` 常用参数

```bash
inspect report -c cfg.yaml                     # 正常一轮
inspect report -c cfg.yaml --dry-run           # 影子模式：只出报告，不投递
inspect report -c cfg.yaml --keep 30           # 只留最近 30 轮（覆盖配置）
inspect report -c cfg.yaml -o /data/reports    # 临时换输出目录
inspect report -c cfg.yaml --mode full         # 全量重跑（不吃增量缓存）
inspect report -c cfg.yaml -s engine.max_workers=8   # 临时覆盖单个配置项
inspect report -c cfg.yaml --no-fail-on-high   # 有高危也返回 0（手工跑时用）
```

退出码：`0` 正常 / `1` 有高危（配 `--fail-on-high` 时，便于 cron 判定）/ `2` 配置或运行错误。

### 4.3 守护模式

```bash
# 每 5 分钟一轮；keep 在配置里设了 30
while true; do inspect report -c cfg.yaml --no-fail-on-high; sleep 300; done
```

**守护模式要看的两件事**（第一次跑一定会遇到）：

1. **第 2 轮开始告警数是 0**，这是正常的：同一问题在冷静期内不重复通知。
   报告 §0 会写「本轮没有新增告警，但 N 个问题仍在」，§4 列出这 N 条明细。
   **别把"0 条新增"读成"已经处理"**。
2. **报告文件名是本地时间**，正文的"生成时间"也是本地时间；只有 syslog 报文用 UTC 带 `Z`。
   混时区会导致"按今天下午那份去翻，结果挑到凌晨那个"。

### 4.4 状态库与基线

```bash
inspect state show                        # 看去重记忆与增量缓存
inspect state reset                       # 清空（清完下一轮会把老问题当新问题重发一遍）
inspect baseline show -c cfg.yaml         # 看当前基线
inspect baseline accept -c cfg.yaml       # 确认变更并重置（文件完整性校验用）
```

`file_integrity` 依赖基线。**没有基线时它恒为 0 条** —— 报告 §1.2 会把这种 0 标成
「无法判定」而不是「已执行」，因为"没配基线"和"文件没被改"在数字上完全一样。

### 4.5 检查项清单

```bash
inspect checkers
```

12 条规则：`ssh_brute_force` `ssh_root_login` `sudo_failure` `suid_unexpected`
`world_writable_sensitive` `uid_zero_account` `sshd_weak_config` `cron_suspicious`
`file_integrity` `web_scan_detect` `sql_injection` `web_login_bruteforce`。

---

## 5. 报告怎么读

报告有 5 个"必须先看"的位置，顺序就是这个顺序：

> 报告头表格里有一行 **报告轮次**（`run_id`）。它和终端 `inspect run --report` 打印的是同一个值 ——
> 守护模式里历史报告都留在盘上，靠它才能确认"手上这份是哪一轮"。只看文件名时间不够：
> 文件名精确到秒，同一秒的两轮会重名。

### 5.1 §0 结论摘要（第一眼）

```
- 告警：高 8 条、中 2 条、低 1 条、信息 0 条；另有 11 条在冷静期内被抑制
- ⚠️ 本轮结论不完整：2 项没有取得结论（详见 0.5 节）
- 合规：GB/T 22239-2019 三级 安全计算环境，覆盖 4/10 个控制点；判定「不符合」2 个
- 数据源：3/4 个日志源读到
```

**出现 ⚠️ 就说明这一轮的结论要打折看。** 两种 ⚠️ 的含义完全不同：

- 「本轮没有新增告警，但 N 个问题仍在」→ 问题**没修**，只是不重复通知了
- 「本轮结论不完整」→ 有项**没查成**，不是查了没问题

### 5.2 §0.5 未能判定（不计入告警数）

这里放"跑了但没结论"的条目，例如 Windows 上 SUID 扫描报的「权限位不可信，本轮未判定」。
它们**既不是告警，也不是通过**，所以单列一区、不占告警额度。把它们算进"巡检了 N 项"会让报告显得比实际干净。

### 5.3 §1 数据源覆盖 / §1.2 检查项覆盖

- §1 回答"日志读到了吗"：`读到 / 未找到 / 不可读`，逐源列出路径与行数。
- §1.2 回答"每条规则跑成什么样"：`已执行 / 未执行 / 未查到 / 无法判定`。

**0 条结论有三种来源，§1.2 就是用来区分它们的**：

| 判断 | 含义 | 该做什么 |
|---|---|---|
| 已执行 0 条 | 查了，真没问题 | 不用管 |
| 未查到 | 依赖的日志源没读到 | 修路径 / 补权限 |
| 无法判定 | 没拿到基线（`file_integrity`） | 先建基线 |
| 未执行 | 规则报错 / 超时 / 没有 checker | 看 message |

### 5.4 §3 等保合规矩阵 + §3.1 未覆盖

矩阵逐控制点给「判定」：`high` 命中 → 不符合，`medium` 命中 → 部分符合，`low/info` 不计入。
**未覆盖 ≠ 不合格** —— §3.1 对每个未覆盖控制点写两件事：为什么现在做不到、要覆盖需要什么。
只写原因等于承认缺项，写了下一步才是"有计划地划范围"。

若 §3.2 出现，说明映射文件与规则文件对不上（`inspect compliance check` 会红）。报告照出，但§3 的结论要打折看。

### 5.5 §4 被抑制的告警

冷静期内重复出现的问题。表里 5 列：规则 / **问题** / 对象 / 等级 / 原因 / 累计次数。

- 「问题」列不能省：`uid_zero_account` 对同一个账号可能同时报「UID 为 0」和「账号无口令」，
  只印对象会出现两行一模一样的记录，看着像重复计数的 bug。
- 「累计次数」标 `≥2` 的条目来自**引擎**冷静期：报告层刻意不重跑状态机（重跑会把次数翻倍、把窗口自己续期），
  所以只知道"至少第二次"，不知道准确次数。C 侧冷静期的条目次数是准的。

---

## 6. 等保映射怎么维护

### 6.1 两份 YAML 的分工

| 文件 | 归属 | 写什么 | 不写什么 |
|---|---|---|---|
| `rules/builtin.yaml` | A | 检测逻辑：`id/name/enabled/level/checker/params` | 不写条款映射 |
| `rules/compliance.yaml` | C | `clauses`（控制点）+ `mapping`（规则→控制点 + 依据）| 不写正则、阈值 |

`Finding.compliance` 由配置层**赋值**注入，不是 checker 自己填的 —— checker 里写死条款号一律以 YAML 为准，
否则改了映射却不生效。

### 6.2 本期范围

系统定级 **三级**，范围是 GB/T 22239-2019 第 8 章 → 8.1.4 安全计算环境，共 **10 个控制点**：

```
8.1.4.1 身份鉴别    8.1.4.2 访问控制    8.1.4.3 安全审计    8.1.4.4 入侵防范
8.1.4.5 恶意代码防范 8.1.4.6 可信验证    8.1.4.7 数据完整性  8.1.4.8 数据备份恢复
8.1.4.9 剩余信息保护 8.1.4.10 个人信息保护
```

**三级没有「数据保密性」控制点**（那是二级的提法），编号只到 .10。

本期覆盖 **4/10**（.1~.4），12 条规则全部挂上。其余 6 个控制点在 `UNCOVERED_REASONS` /
`UNCOVERED_NEEDS` 里逐条写明原因与下一步，报告 §3.1 与 `compliance check` 都会打印。

### 6.3 加一条规则之后要做什么

```bash
# 1. A 在 builtin.yaml 加了规则之后，先跑自检 —— 它会告诉你缺什么
inspect compliance check
#    → [ERROR] 已启用的规则 xxx 没有等保映射
#    → [WARN]  条款 8.1.4.5 既无规则覆盖、也没登记未覆盖原因

# 2. 在 compliance.yaml 的 mapping 里补一条
#    xxx:
#      clauses: ["8.1.4.4"]
#      note: "依据 8.1.4.4 f)「检测入侵并报警」—— 具体到条，不写'相关要求'"

# 3. 再跑一次，直到 0 error
inspect compliance check
#    → 打印覆盖矩阵 + 本期未覆盖清单（含原因与下一步）
```

三条硬规矩（`compliance check` 会强制）：

1. 已启用的规则**必须**有映射；未启用的规则不强制（否则会逼着人给没上线的规则编条款）。
2. **不能硬挂**：拿不到证据的控制点宁可登记"未覆盖"，也不许凑数 —— 报告里"未覆盖"是可解释的，硬挂是失真。
3. 登记了原因的条款，必须同时登记"下一步"，否则 warn。

---

## 7. 常见问题

### 7.1 报告说 0 条告警，是不是就没事了

看三个地方再下结论：

1. §0 有没有 ⚠️（结论不完整 / 有新抑制）
2. §1 数据源 `读到/总数`，有没有"未找到"
3. §1.2 有没有"未查到""无法判定""未执行"

三处都干净，才可以说是"这一轮没发现问题"。**"没查到"和"查了没问题"在数字上长得一样，在风险上完全相反。**

### 7.2 第二轮开始告警一直是 0

冷静期生效了，不是故障。看 §4 的明细条数；要立刻重发就 `inspect state reset`（会把老问题当新问题重发一遍）。

### 7.3 白名单怎么配

`targets.whitelist` 收绝对路径或 IP/账号。合理用法是"已知的正常业务行为"（例如某个部署账号每天 sudo 重启服务），
**不要**用来消掉看不懂的告警 —— 看不懂的应该进 §0.5 未判定区让人确认，不是塞进白名单。

### 7.4 Windows 上权限类结论为什么都是"未判定"

Windows 没有可信的 POSIX 权限位。`suid_scan` / `perm_scan` 会产出一条 INFO 结论说明这一点，
它们进 §0.5、不计入告警。报告头有「平台口径」一行写明。**换 Linux 靶机结论会变，这一点必须和报告一起看。**

### 7.5 报告里出现 `E:\...\var\demo\target\etc\...` 这种本机路径

那是演示靶场的绝对路径（`demo_site.py` 把靶场根写进了配置），不是工具的行为。
真实部署里 `subject` 是日志里的真实路径（`/etc/cron.d/backdoor:1`）。答辩演示时建议用 Linux 靶机或说明这一点。

### 7.6 报告堆太多

配置里设 `report.keep: 30`。只清理本工具命名的 `report-YYYYmmdd-HHMMSS` 文件，目录里别人的文件不动。

### 7.7 日志是什么编码才能读

`auth.log` / `secure` / Web 访问日志一般是 UTF-8，国产系统和部分老业务导出的是 GBK；
Windows 上另存的日志常见 **UTF-16 / UTF-32**（记事本"Unicode"就是这个）。

这几种都能读：读入时先按 UTF-8 试，失败转 GBK，仍失败再按字节兜底（会保留原文不丢行）；
识别到 UTF-16/32 这类宽字符编码时改走文本流，不会出现"读到 27 行、解析全失败、报告 0 条"的情况。

换行只认 `\n`。只有 `\r` 的旧 Mac 风格日志会被当成一整行，工具会**发一条警告**并给出转换命令
（`sed 's/\r/\n/g'`），不会默默按 1 行处理。

### 7.8 回放出来的结论和真机不一样，什么情况下才是正常的

先说结论：**多出来的那一条有两种完全不同的来源，一种必须消掉，一种消不掉。**

| 现象 | 来源 | 能不能消 | 怎么分辨 |
|---|---|---|---|
| 回放多一条 `suid_scan` / `perm_scan` 的「`N` 个扫描根 … 未判定」 | **采集范围不够**：配置里只写了文件，而这条规则扫的是目录，快照因此没采到那个根 | **能，而且必须消** —— 配置里把那个目录也写上（或在 `baseline_paths` 里补一项） | 「只在回放」出现，且真机侧对应规则**有结论** |
| 回放多一条「权限位不可信」 | **平台差异**：Windows 采集的快照没有 POSIX 权限位 | 消不掉，只能换 Linux 采集 | 真机侧同样进 §0.5，两边都是"判不了" |

这两条以前被我混成一句"回放多一条 INFO 是正常的"，那样写在验收时站不住：验收要求的是
**真机与回放逐条指纹一致**，属于第一类的那条多出来就算是**没通过**，不能拿"正常"糊过去。

#### 7.8.1 采集范围这一条（能消）

`suid_unexpected` 的 `roots`、`world_writable_sensitive` 的 `paths` 指向的是**目录**时，
快照必须把那个目录本身也采进去。判断办法很直接：

```bash
# 真机跑一轮，记下 suid_scan 说了几个扫描根
inspect run -c site.yaml | grep -i 扫描根
# 回放同一轮的快照，条数多于真机 → 就是采集范围不够，不是平台问题
inspect report -c site.yaml --run <真机那一轮的 run_id>
```

补的办法：配置里把这个目录显式写进 `targets.baseline_paths`（或直接写在规则的 `roots` 里），
重采一次快照。demo 配置之前就是漏了这一项，补上之后是 **14 / 14 逐条一致**。

#### 7.8.2 目录权限位这一条（消不掉）

能不能复核**目录的权限位**，要三件事同时成立：

| 条件 | 满足时才可能复核 | 不满足会怎样 |
|---|---|---|
| 清单版本 | v3 起目录条目也进清单（`kind=dir`，不存字节只存 mode/mtime/inode） | v2 及更早的快照根本不知道目录存在 → 回放进 §0.5「未能判定」 |
| 采集平台 | Linux（有真实 POSIX 权限位） | **Windows 采集的一律不行**，见下面那条 |
| 配置写法 | 配置里**直接写那个目录**（如 `/etc`） | 写的是文件路径或通配符（`/etc/*`）→ 不录目录条目 |

**Windows 采集的快照为什么换清单版本也没用**：Windows 的 `st_mode` 是合成值 —— 能写就报
`0o666`、目录恒 `0o777`，照抄进清单会把每一个文件都说成"全局可写"。所以采集侧在非 POSIX
平台上一律写 `mode=0`（未知），宁可报"判不了"，也不编一个假权限位。实测在 Windows 上采一份
v3 清单：目录条目有，`mode` 全是 0。

> 反过来说：在 Windows 上**真机和回放都不判**，两边一样，所以本机跑演示时你根本看不到
> "差一条"。想在验收时演示目录权限这类结论，得在 Linux 靶机上跑。

#### 7.8.3 另外两个一直存在的差异

| 差异 | 真机 | 回放 |
|---|---|---|
| 增量缓存 / 哈希断点 | 会复用 | 一律重算（宁可慢，不能把"没读"说成"没变"）|
| 路径分隔符 | Windows 上是 `\` | 清单里统一 `/` |

回放态主动放弃缓存是刻意的：快照里是 A、断点里是 B 的时候，复用会得出"文件未被修改"——
这条比慢一点危险得多。

### 7.9 离线包装上了，一启动就报 `GLIBC_2.34 not found`

包是在 Ubuntu 24.04 上构建的，要求目标机 **glibc ≥ 2.38**。先确认版本：

```bash
ldd --version | head -1
```

低于 2.38（Ubuntu 20.04 = 2.31、RHEL 8 = 2.28、CentOS 7 = 2.17）就起不来，这不是包损坏，
是版本对不上，`unzip` 再多次也一样。绕法只有一条：在**最老的目标发行版**上重新构建冻结包
（`build_offline.py` 已经在 `centos:7` 容器里跑得通）。详见 §2.3。

---

### 7.10 回放报告里的「抑制」条数和真机不一样，哪个是真的

**两个都是真的，但它们说的不是同一件事。** 这一条是 2026-11-18 改的，之前报告在这件事上
印过一句假话（回放时写「另有 0 条在冷静期内被抑制」，把"没判"写成了"判过、没有"）。

抑制有两个来源，回放只覆盖前一个：

| 抑制来源 | 谁判的 | 回放时 |
|---|---|---|
| **引擎冷静期** | 引擎跑那一轮时判，结论写进 `RunResult.suppressed`，**随快照存下来** | **是事实**，报告照实写「N 条被引擎冷静期压住」 |
| **告警层冷静期** | 报告层拿 `alert_state.json` 判 | **不判** —— 回放只读快照，不碰执行机的提醒状态库 |

所以同一轮的真机报告与回放报告会这样：

| | 现场跑（`--fresh`） | 回放（默认） |
|---|---|---|
| 终端第三行 | `抑制 3 条（冷静期内，问题仍在）` | `冷静期 引擎压住 3 条；告警层冷静期未重判（回放不碰 alert_state）` |
| 报告 0 节 | 「另有 3 条在冷静期内被抑制」 | 「另有 3 条被**引擎冷静期**压住…**告警层冷静期未重判**」 |

**为什么不在回放里也判一遍**：那一轮已经发过了。再发一轮是重复打扰，而动 `alert_state.json`
会把冷静期窗口自己续期，真正的告警反而发不出去。

**看回放报告时只记住一句**：它的「告警 N 条」是"那一轮有几条结论"，不是"现在有几条该处理"。
要现在的处置清单，用 `inspect run --report` 或 `inspect report --fresh`。

## 8. C 侧交付物清单

| 交付物 | 形态 | 说明 |
|---|---|---|
| `src/intranet_inspection/alert/` | 代码 | 分级、去重、分拣、四类通道（file/jsonl/smtp/syslog）|
| `src/intranet_inspection/compliance/` | 代码 + YAML | 映射加载、双向校验、合规矩阵、未覆盖登记 |
| `src/intranet_inspection/report/` | 代码 + 2 模板 | 证据链报告（md/html）、保留策略 |
| `src/intranet_inspection/cli_report.py` | 代码 | `inspect report` 入口 |
| `src/intranet_inspection/cli_compliance.py` | 代码 | `inspect compliance check` |
| `rules/compliance.yaml` | 配置 | 10 控制点 + 12 条映射 + 未覆盖原因/下一步 |
| 本手册 | 文档 | 怎么装、怎么配、怎么读报告、映射怎么维护 |
| 《测试报告》 | 文档 | 用例、覆盖率、性能、稳定性、缺陷台账、复盘 |
| 《交付说明》《变更记录》 | 文档 | 每条设计取舍的理由与逐轮增量 |
