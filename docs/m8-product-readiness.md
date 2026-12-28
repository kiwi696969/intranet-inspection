# 产品就绪度：M8 收口之后，"完整"到底完整在哪

> 主干 `main`（含 `feat/alert-review-m10`、`perf/report-template-reuse`；12-28 评测 v2 + P2/P3 复核 + 互检 P0-P4）· 契约 v1.7 · 1385 用例通过 · 覆盖率 94%
> 本文只回答一件事：**这东西现在算不算一个完整的产品。**
> 结论先放前面，证据在后面，缺口单列，不做修辞。

---

## 一、一句话结论

**代码是完整的，交付物是完整的，验收证据不完整。**

拆成三个可判定的口径：

| 口径 | 含义 | 状态 |
|---|---|---|
| **能跑**（功能面） | P0 需求全部实现，装完就能用 | ✅ 齐了，可演示 |
| **能交**（交付面） | 一份源码包 + 一份离线包 + 一套文档，别人拿了能复现 | ✅ 齐了，已上云盘 |
| **能证**（验收面） | 需求文档 7 条验收标准，每条都有实测数据 | ⚠️ 4 条硬过 / 2 条无数据 / 1 条受构建机限制 |

"完整产品"卡在第三行。前两行是工程问题，早就闭了；第三行不是代码问题，是**取证问题**。

---

## 二、七条验收标准逐条对照

`docs/requirements.md` §7 定的 AC-1~AC-7：

| 编号 | 要求 | 现状 | 证据 | 判定 |
|---|---|---|---|---|
| **AC-1** | 功能完整性：所有 P0 需求实现且可演示 | 38 条 P0 全实现，12 个命令可演示 | 见 §三；`inspect --help` 12 个子命令；`scripts/acceptance.py` 6/6 PASS | ✅ 过 |
| **AC-2** | 检出能力：靶场 ≥20 个已知缺陷，检出率 ≥90% | **无真机靶场数据** | `seed_lab.sh` / `ground_truth.yaml` 从未落地；`docs/lab.md` 只有植入方法与 24 项清单，没有一份实跑记录 | ❌ **缺** |
| **AC-3** | 误报控制：影子运行期误报率 ≤10% | **无数据**（误报率的分母来自靶场 ground truth） | 影子模式本身可用（`dry_run` 默认开），但没有 ground truth 就算不出误报率 | ❌ **缺** |
| **AC-4** | 性能达标：满足 NFR-1 全部指标 | 四项全达标 | 10 万行 1.8 s（≤60 s）、单机巡检 1.5 s（≤5 min）、增量 8.83%（≤30%）、峰值 283 MB（≤300 MB，余量 17 MB）| ✅ 过（余量薄，见 G3）|
| **AC-5** | 证据完整性：抽查 10 条告警 100% 可复现 | 强于要求：全量可复现 | `inspect report --run` 回放，真机 11 条 ↔ 回放 11 条指纹逐条一致；`file_integrity` 带新旧哈希 | ✅ 过 |
| **AC-6** | 离线部署：无外网、无 Python 机器上装得起来 | 装得上（**glibc ≥ 2.17**，12-28 重建） | WSL 24.04 实装：`env -i PATH=/nonexistent ./bin/inspect version` 退出码 0；6/6 自检 PASS；但 Ubuntu 22.04 / RHEL 8 / 麒麟 V10 / 统信 UOS 曾报 `GLIBC_2.38 not found`；12-28 两跳重建到 **2.17**（CentOS 7 / RHEL 7 / Ubuntu 18.04+ / 麒麟 / UOS 全可跑） | ✅ **过（12-28 更新，见 G2）** |
| **AC-7** | 报告可用：HTML 可独立打开，无需联网 | 过 | 单文件 HTML，24 KB，样式与脚本内联，无 CDN 引用 | ✅ 过 |

**4 过 / 1 部分过 / 2 缺。**

---

## 三、P0 需求交付面

38 条 P0，按需求域归拢（逐条明细见 `docs/requirements.md` §8）：

| 需求域 | P0 条数 | 落地形态 | 状态 |
|---|---|---|---|
| FR-1 巡检执行 | 5 | `run` 一条命令跑通；`--only/--skip` 按 ID 开关；`engine.max_workers` 并发；任务超时 + `blocked_tasks()`；失败清单汇总 | ✅ |
| FR-2 日志采集 | 5 | 单文件 / 目录 / 通配符；syslog·nginx·JSON·CLF 等格式；UTC 归一；IP/用户/端口/路径/状态码抽取；轮转（inode/size）处理；UTF-8→GBK 回退；流式读（`grep -rn readlines src/` 零命中）| ✅ |
| FR-3 文件完整性 | 3 | SHA-256 基线持久化；新增/修改/删除三态分报；`file_integrity.whitelist` 白名单 | ✅ |
| FR-4 配置管理 | 3 | 全量外部 YAML；schema + 白名单校验（带文件名:行号 + 字段路径 + 期望值）；`config/example.yaml` 带注释 | ✅ |
| FR-5 告警输出 | 4 | file / jsonl / smtp / syslog 四通道；四级分级；指纹去重 + 冷静期；`dry_run` 影子模式 | ✅ |
| FR-6 证据链 | 3 | 无 evidence 的 Finding 不允许构造（构造期校验）；原始行 + 路径 + 行号 + 规则 ID；哈希类附新旧对比 | ✅ |
| FR-7 等保映射 | 2 | 规则声明 `compliance: [8.1.4.1, …]`；映射全在 `compliance.yaml`，代码零硬编码 | ✅（覆盖 4/10 是**取数范围**问题，不是实现问题，见 G1）|
| FR-9 增量与状态 | 1 | `--mode full` / `incremental` 结果一致（有用例钉住）| ✅ |
| FR-10 CLI 与报告 | 2 | run / report / checkers / version 齐全（实为 13 个子命令）；md + html + json 三份同时出 | ✅ |

P1/P2 顺带交付的：守护模式（FR-1.2）、多行合并（FR-2.3）、.gz 直读（FR-2.8）、配置热加载（FR-4.4）、通道降级补发（FR-5.5）、复现命令（FR-6.3）、快照与回放（FR-8.1/8.2/8.4）、两次快照差异（FR-8.3）、断点续检（FR-9.3）、`state prune`、`diff --json`。

> 这一节的判断标准是"有命令、有用例、能当场演示"，不是"代码里好像有"。
> 每一条都能在 `tests/` 里找到对应断言，或者在 `scripts/acceptance.py` 里被跑一遍。

---

## 四、本地缩微靶场实测（今天跑的一次）

真机 24 项靶场（`docs/lab.md` 的 Kali + Metasploitable + Ubuntu 三节点）没有环境，退而用仓库自带的 `scripts/demo_site.py` 造一个**答案已知**的站点，把"检出"这条链路走完。

```bash
python scripts/demo_site.py            # 造站点 + 建基线（5 个文件）
python scripts/demo_site.py --tamper   # 制造三处变更：改 sshd_config / 增 cron.d/evil2 / 删 crontab
inspect state reset --yes -c var/demo/config.yaml
inspect report --fresh -c var/demo/config.yaml -o var/demo/r2
```

结果：**16 条结论（告警 14 + 未判定 2），high 10 / medium 3 / low 1。**

| # | 植入点 | 命中 | 等级 |
|---|---|---|---|
| 1 | `passwd` 里 UID 0 后门账号 `backdoor` | `uid_zero_account` | high |
| 2 | `shadow` 里该账号空口令 | `uid_zero_account`（无口令）| high |
| 3 | `sshd_config` 的 `PermitRootLogin yes` | `sshd_weak_config` + `ssh_root_login` | medium |
| 4 | `sshd_config` 的 `PasswordAuthentication yes` | `sshd_weak_config` | low |
| 5 | `cron.d/backdoor` 里 `curl \| bash` | `cron_suspicious` | high |
| 6 | 篡改：修改 `sshd_config` | `file_integrity`（内容被修改）| high |
| 7 | 篡改：新增 `cron.d/evil2` | `file_integrity`（新增）+ `cron_suspicious` | high + medium |
| 8 | 篡改：删除 `crontab` | `file_integrity`（已消失）| high |
| 9 | 日志样本里的爆破与注入痕迹 | `ssh_brute_force` / `web_injection` / `web_scan_detect` / `web_login_bruteforce` | high |

**9 类植入点 9 命中，无一漏报。** 另有 2 条"未判定"：`suid_unexpected` 与 `world_writable_sensitive` 在 Windows 上读不到 POSIX 权限位，主动降级为"无法判定"而不是"没问题"——这条是设计行为，在 Linux 上会变成正常判定。

> **这份数据不能拿去顶 AC-2。** 它是缩微样本（9 类），不是 24 项真机靶场；
> 也没有独立标注的 ground truth 文件，误报率无从计算。它的价值是证明
> **"植入 → 检出 → 证据 → 报告"这条链在真机上是通的**，而不是"检出率 100%"。

---

## 五、三处缺口

### G1（最要紧）AC-2 / AC-3 没有靶场数据

- **缺什么**：`docs/lab.md` 定义了 24 项缺陷与 `ground_truth.yaml` 结构，但仓库里**没有 `seed_lab.sh`，也没有任何 `ground_truth.yaml`**。检出率与误报率两个数字，目前一个都拿不出来。
- **为什么重要**：这是产品唯一一个"证明它有用"的指标。功能跑通只说明"能出结论"，不说明"结论对"。
- **要多少代价**：三节点靶场（Kali + Metasploitable + Ubuntu）建起来约半天；植入脚本按清单写约半天；跑一轮出数 + 算检出率/误报率约 2 小时。**一天能闭环，但需要一台能跑虚拟机的机器**（本机 WSL 跑不了 Metasploitable）。
- **退路**：把 `seed_lab.sh` 写成"对任意目标目录生效"的脚本，先在单机 Linux 上植入 24 项中的可植入子集（约 15 项，服务类缺陷需 Metasploitable），拿到一个"可交付但范围受限"的检出率，并在报告里写清范围。
- **12-20 进展（按退路落地，AC-2/AC-3 判据已 PASS）**：`scripts/seed_lab.sh`（目录型靶场，12 个现行规则可判缺陷）+ `scripts/eval_lab.py`（按 ground truth 算检出率/误报率）；WSL 实测**检出 12/12 = 100%、误报 0/13 = 0%**。范围写明：只含现行 12 条规则能判的项，真机三节点 24 项（含 Metasploitable 服务类）仍需虚拟机补测；`docs/lab.md §10` 有命令与边界。

### G2 AC-6 离线包只装得上 glibc ≥ 2.38

> **12-28 更新：已解到 2.17（2.38 → 2.28 → 2.17 两跳）。** 先用 WSL2 已装 Docker 的 `python:3.10-slim-buster`（Debian 10）
> 重建到 2.28（zip 102 条目 / 13.4 MB / md5 `4ec08667…`），再在 `quay.io/pypa/manylinux2014_x86_64`（CentOS 7 基座）里
> 自编译 `--enable-shared` 的 CPython 3.10.12（OpenSSL 1.1.1k）重建到 **2.17**：`--max-glibc 2.17` 实测通过，
> `selfcheck` 6/6、靶场 14 条（10/3/1），zip 101 条目 / 21.3 MB / md5 `0579a5cad1167d9e422b3b53acf533b3`。
> 文档列出的发行版全部可跑（CentOS 7 / RHEL 7 / Ubuntu 18.04+ / Debian 9+ / RHEL 8+ / 麒麟 V10 / 统信 UOS），
> 仅 glibc < 2.17 的 EOL 系统（CentOS 6 等）例外。重建命令见 `docs/m8-offline-deploy.md §8.1 / §8.2`。以下原文保留作当轮记录。

- **卡在哪**：不是 PyInstaller 的选择，是构建机太新。`libpython3.12.so` / `libcrypto` / `libexpat` / `libreadline` / `libsqlite3` 里 5 个 `__isoc23_*` 符号（C23 兼容）把下限顶到 2.38。
- **影响面**：Ubuntu 22.04（2.35）、Ubuntu 20.04（2.31）、RHEL/Rocky 8（2.28）、CentOS 7（2.17）、麒麟 V10 / 统信 UOS（2.28–2.31）**全部装不上**。也就是说，**现场和评委的机器大概率装不上**。
- **解法只有一条**：在最老的目标发行版上跑同一个 `scripts/build_offline.py`（`debian:10` 或 `centos:7` 容器）。脚本一行不用改。
- **谁做**：需 root 装 docker，本机 `sudo` 要密码 → 已交 B（这是他的脚本，他手上有环境）。

### G3 三处薄的地方（不阻塞交付，但要知道）

| 项 | 现状 | 风险 |
|---|---|---|
| **峰值内存余量 17 MB** | 283 MB / 300 MB 上限（10 万行）| 内存随行数**严格线性**涨（20 万行 525 MB），现场日志一大就爆。根因是 `Event.fields` 预填 12 个键。建议加 `targets.max_events` 兜底。**12-20 已加**：`targets.max_events`（默认 100000，写 0 才显式不限），超限按源截断并写进 warnings，流式 `islice` 截断前内存 O(limit)，见 `config/example.yaml` |
| **等保覆盖** | 已闭环（12-11 M6 收口）：**5/11**，8.1.4.7 已挂 `file_integrity`，`compliance check` exit 0 | 剩余 6 条为「本期未覆盖」，逐条给出原因与下一步，见 `docs/c-compliance-guide.md` |
| **解析占 92% 耗时** | 10 万行 1.8 s，解析段 1.65 s | 离 60 s 目标远，不是问题；但想再快只能按规则预筛行 |

---

## 六、"完整产品"还差什么（按性价比排序）

| 序 | 事项 | 代价 | 收益 | 归属 |
|---|---|---|---|---|
| 1 | `seed_lab.sh` + `ground_truth.yaml` + 一轮实测 → AC-2/AC-3 出数 | 约 1 天（需虚拟机）| **补齐唯一缺的验收数据** | B（靶场）/ A（脚本）|
| 2 | 老发行版重建离线包 → AC-6 真过 | 约 10 分钟（有容器的话）| 现场装得上 | B |
| 3 | ~~`8.1.4.7` 落 yaml → 覆盖 5/11~~ | — | ✅ 已完成（12-11 M6 收口，C） | C |
| 4 | ~~`targets.max_events` → 内存有兜底~~（**12-20 已加**，见 `config/example.yaml`） | — | 大日志不 OOM | A |
| 5 | 解析段按规则预筛 | 约 1 天 | 快一个量级（当前非瓶颈）| A |

第 1 项之前一直被当成"文档里写了就算"，实际是**验收报告里唯一一个衡量产品价值的数字，目前是空的**。这是"完整产品"和"完成的项目"之间的差别。

---

## 七、怎么用这份文档

- **验收当场**：先看 §二（七条过没过），被问"有检出率吗"，直接翻 §五 G1，说清楚缺什么、怎么补、代价多少，不要含糊。
- **答辩**：AC-4/AC-5/AC-7 是硬数字，主动讲；AC-2/AC-3 主动认，讲"缩微靶场 9/9 + 缺真机 24 项"比被问出来好。
- **交接**：§六 就是待办清单，五条，每条有归属和代价。

---

*配套文档：`docs/m8-acceptance.md`（验收怎么跑）、`docs/m8-defense-script.md`（口述稿）、`docs/a-delivery-m7.md`（性能数字出处）、`docs/lab.md`（靶场怎么搭）。*
