# 内网安全巡检与日志告警系统

运行于内网的轻量级安全巡检工具，零外网依赖。对主机日志、文件完整性、配置合规做周期性巡检，
输出**可解释告警（证据链）**与**等保 2.0 合规证据**，支持**快照回放**与**增量巡检**。

> 当前状态：契约 **v1.7** 已冻结 · **1385 用例通过** · 三方成果已合成一条主干：
> B 的 M1–M6（reader / preprocess / checks / baseline / 输入快照 / **两次快照差异对比** /
> 装机自证），C 的 M5–M6 报告层（alert / report / compliance / **一轮出报告**），
> A 的 M4–M5（FR-1 全七条 + 守护模式 + **结果快照与报告回放**）。
>
> **`inspect report` 的默认语义在 v1.5 变了**：以前是"现场跑一轮再出报告"，现在是
> "回放最近一轮"。报告要写的是"当时发生了什么" —— 重跑会拿到新的 run_id 与时间戳，
> 冷静期还会把告警压下去，报告最终写成「0 条告警」。要现场跑请加 `--fresh`；
> 一轮跑完顺手出报告用 `inspect run --report`（引擎只跑一次，终端与报告是同一次运行）。


## 文档索引

| 文档 | 内容 | 什么时候看 |
|---|---|---|
| [docs/contract.md](docs/contract.md) | 三条铁律、四个数据模型、Reader / Checker 协议 | **动手写代码前必读** |
| [docs/requirements.md](docs/requirements.md) | 需求分析：FR-1~10、NFR-1~6、验收标准、需求追踪矩阵 | 确认自己负责哪几条需求 |
| [docs/lab.md](docs/lab.md) | 靶场三节点搭建、24 项缺陷植入清单、检出率验证方法 | 需要真机验证时 |
| [docs/event-fields.md](docs/event-fields.md) | `Event.fields` 键名契约（核心 5 键 + 7 可选） | 写解析器或 checker 时 |
| [docs/log-sources.md](docs/log-sources.md) | 各发行版日志路径与格式调研表 | 部署到新系统时 |
| [docs/a-delivery-m4.md](docs/a-delivery-m4.md) | M4 引擎交付说明：调度 / 去重 / 增量 / 状态库的六个决定 | 接引擎、写报告、做答辩时 |
| [docs/a-delivery-m5.md](docs/a-delivery-m5.md) | M5 引擎交付说明：结果快照与报告回放，以及 `report` 为什么不再重跑 | 想知道「报告里的数从哪来」时 |
| [docs/a-delivery-m6.md](docs/a-delivery-m6.md) | **M6 集成交付说明**：抑制计数为什么只能有一个数、契约 v1.7、还差哪一处覆盖 | 解释「run 和 report 的数为什么一样」时 |
| [docs/a-delivery-m7.md](docs/a-delivery-m7.md) | **M7 性能与长稳**：五项 NFR 的实测数字、复跑命令、内存为什么随行数线性涨 | 答辩被问「10 万行多快、会不会 OOM」时 |
| [docs/a-m6-compliance-proposal.md](docs/a-m6-compliance-proposal.md) | **8.1.4.7 应挂 `file_integrity` 的判据提案**（已挂，5/11） | 等保覆盖被问住时 |
| [docs/m8-acceptance.md](docs/m8-acceptance.md) | **验收怎么当场跑、5 分钟演示、已知局限全清单、复盘** | 验收 / 答辩 / 交接时先看这份 |
| [docs/m8-defense-script.md](docs/m8-defense-script.md) | **答辩口述稿**：八模块主线、数字出处、12 条预设问答、别说什么 | 上台前半小时念一遍 |
| [docs/m8-offline-deploy.md](docs/m8-offline-deploy.md) | 断网现场怎么装：离线包构建、依赖清单、失败回退 | 去客户机房之前 |
| [docs/m8-product-readiness.md](docs/m8-product-readiness.md) | **产品就绪度**：AC-1~AC-7 逐条判定、P0 交付面、三处缺口与补齐代价 | 被问「这算不算完整产品」时 |
| [docs/review-guide.md](docs/review-guide.md) | **评审与互检指南**：15 分钟读代码顺序、5 分钟验完命令、对抗探针、已知局限清单 | 别组来互检 / 我们去审别组之前 |
| [docs/b-final-delivery.md](docs/b-final-delivery.md) | **B 交付总表**：八模块映射 + 22 条需求逐条（实现→用例→证据命令） | 核对 B 域需求落点时 |
| [docs/c-compliance-guide.md](docs/c-compliance-guide.md) | **等保合规说明**：控制点判据、覆盖口径与未覆盖原因 | 等保覆盖被追问时 |
| [docs/c-retrospective.md](docs/c-retrospective.md) | **项目复盘**：踩过的坑与流程改进 | 答辩讲「怎么发现问题」时 |
| [docs/a-delivery-v13.md](docs/a-delivery-v13.md) | v13 集成说明：三方分支怎么合的、冲突怎么裁 | 怀疑「功能是不是被合丢了」时 |
| [docs/a-merge-v16.md](docs/a-merge-v16.md) | **v16 + C 补丁的合并说明**：谁带来什么、契约 v1.6 补了哪五条、第 2 次静默回退 | 合并后核对、或想知道「这条命令谁家的」时 |

## 团队与分工

| 代号 | 负责模块 |
|---|---|
| A · 架构与核心引擎 | 项目框架 · 配置解析 · 多线程巡检引擎 · 增量巡检与状态缓存 · 系统集成与测试 |
| B · 数据采集与完整性 | 文件日志读取 · 日志数据预处理 · 哈希校验 · 巡检快照回放 |
| C · 告警、合规与质量 | 告警输出 · 可解释告警（证据链） · 等保 2.0 映射 · 测试与文档 |

## 开始之前必读

**[docs/contract.md](docs/contract.md)** —— 接口契约。三条铁律、四个数据模型、Reader 与 Checker 协议都在里面。
第 2 周起不接受"接口对不上"作为延期理由。

三条铁律速览：

1. **Checker 内禁止直接读文件**，一律走 `ctx.reader`（快照回放的前提）
2. **每条 Finding 必须带非空 evidence**（可解释性的前提）
3. **对被巡检系统只读**，除状态库与报告外不写任何东西

## 目录结构

```
intranet-inspection/
├── docs/
│   ├── contract.md              # 接口契约（入口文档，第 1 周冻结）
│   ├── requirements.md          # 需求分析说明书 v1.0
│   └── lab.md                   # 靶场搭建与验证手册（24 项缺陷）
├── config/
│   └── example.yaml             # 主配置示例（目标、引擎、规则开关、告警、报告）
├── rules/
│   ├── builtin.yaml             # 检测规则定义（A 主，全员可加）
│   └── compliance.yaml          # 等保映射（C 独占）
├── src/intranet_inspection/
│   ├── models.py                # A · Event / Evidence / Finding / Snapshot
│   ├── context.py               # A · Reader 协议与 Context
│   ├── registry.py              # A · Checker 注册表
│   ├── cli.py                   # A · Typer 入口
│   ├── config/                  # A · 配置解析（errors / yamlio / schema / rules / loader / reload）
│   ├── engine/                  # A · params / coverage / task / state / runner（并发+去重+增量）
│   ├── reader/                  # B · FileReader / SnapshotReader
│   ├── preprocess/              # B · 清洗、归一化、字段抽取
│   ├── checks/                  # B 主 · 各检查项
│   ├── alert/                   # C · 多通道输出、分级、去重
│   ├── compliance/              # C · 等保条款映射
│   └── report/                  # C · Jinja2 模板、报告生成
└── tests/                       # 全员 · conftest 提供 FakeReader 与 config_factory
```

包名用 `intranet_inspection` 而非 `inspect`：后者与 Python 标准库同名，会遮蔽 stdlib 导致三方库崩溃。CLI 命令仍是 `inspect`。

## 配置怎么用

规则文件路径写在主配置里，规则内容不写（契约 §5.1）；主配置只放目标、开关与覆盖值。

```bash
inspect config validate              # 校验：schema + format 白名单 + 规则 + 覆盖合并
inspect config show                  # 打印生效配置（默认值/文件/环境变量/命令行合并后）
inspect checkers                     # 列出已注册的检查项（导入 checks 包时自动发现）
inspect baseline show                # 查看哈希基线：文件数、创建时间、被跳过的路径
inspect baseline accept --roots /etc --dry-run   # 升级后先预览会接受哪些变更
inspect baseline accept --roots /etc --reason "apt upgrade openssh" --operator kiwi
inspect run                          # 执行一轮巡检：探测数据源 → 并发检查 → 去重 → 结论
inspect run --mode full              # 忽略增量缓存，全部重跑（FR-9.4）
inspect run -q --no-fail-on-high     # 只输出结论；即使有高危也返回 0（给看板用）

inspect run --only ssh_brute_force   # 只跑指定规则（--skip 反之；写错 ID 直接报错）
inspect run --timing                 # 附每类检查项的耗时分布（默认开，--no-timing 关）
inspect daemon --interval 5m         # 守护模式：按周期反复巡检，改配置不用重启
inspect daemon --max-rounds 2 -q     # 自检：只跑两轮就退出，确认能起来再常驻

inspect run --report                 # 跑一轮顺手出报告（引擎只跑一次；默认影子模式）
inspect run --report --notify        # 同上，但本轮按正式模式投递告警通道
inspect diff                          # 对比最近两轮快照：新增 / 消失 / 等级变化 / 未判定（FR-8.3）
inspect diff --json -o diff.json      # 同一份差异的机器可读版本
inspect selfcheck                     # 装机自证：六项（环境/规则/端到端/报告/回放一致/目录可写），不需外网
inspect report                       # 回放最近一轮快照，出 md + html + json（默认，不重跑）
inspect report --fresh               # 现场跑一轮再出报告（要投递告警就加它）
inspect report --run 20261115-1932-a1b2  # 回放指定一轮（state show 里标了"可回放"的）
inspect report --fresh --dry-run     # 影子模式：出报告但不投递告警通道
inspect report --keep 30             # 只保留最近 30 轮报告（守护模式下必须配）
inspect report --redact              # 脱敏导出：md/html/json 同步遮盖原文行、IPv4、邮箱、家目录用户名
inspect compliance check             # 等保映射自检 + 覆盖矩阵（CI 里跑这条）

inspect state show                   # 状态库：记住多少指纹、缓存哪些源、哪几轮可回放
inspect state prune --days 7 --dry-run   # 预览会清掉多少过期会话（未完成的断点永不删）
inspect state prune --snapshots 20       # 只留最近 20 份快照（日常由 cache.snapshot_keep 自动裁）
inspect state reset --yes            # 清空记忆（下一轮会把老问题当新问题重发一遍）
```

> **退出码**：`run` —— `0` 无高危 / `1` 存在高危（含被冷静期拦下的）/ `2` 引擎起不来。
> `daemon` —— `0` 正常停止 / `3` 连续失败到上限 / `130` 被强制中断；**"有高危"不进退出码**，
> 否则 systemd 会把它当故障反复重启。
> 被冷静期拦下也算高危，是因为"一小时前通知过"不等于"问题没了"——
> 每 5 分钟跑一次的定时任务若因此返回 0，监控面板会显示"恢复正常"。

> `baseline accept` 是**运维唯一的安全出口**：包管理器升级后 `/usr/bin` 下几十个文件哈希全变，
> 没有"确认这批变更是合法的"的命令，运维只会把规则关掉。所以它默认要 `--dry-run` 预览，
> 真写时追加一行审计（谁 / 何时 / 为什么 / 旧新哈希）。

## 性能与长稳怎么复跑

四个脚本都不进 CI 做数值断言（共享 runner 会抖），进 CI 的只有「脚本本身还能跑」的冒烟用例
（`tests/test_perf_smoke.py`）。实测数字见 [docs/a-delivery-m7.md](docs/a-delivery-m7.md)。

```bash
python scripts/bench_stages.py --lines 100000   # 分段落耗时：瓶颈在解析段（占 92%）
python scripts/bench_memory.py --lines 100000   # 引擎真跑一遍的峰值内存（NFR-1.4）
python scripts/soak.py --rounds 400 --lines 10000 --json var/soak-400.json   # 长稳（NFR-2.2）
python -m pytest tests -q --cov=intranet_inspection --cov-report=term        # 覆盖率
```

## 三条约定

1. **优先级**：命令行 `-s` > 环境变量 > 配置文件 > 内置默认值。环境变量名形如
   `INSPECT_ENGINE__MAX_WORKERS=4`（双下划线分隔"节"与"键"），配置文件路径用 `INSPECT_CONFIG`。
2. **相对路径基准是配置文件所在目录**，不是启动时的当前目录。
3. **报错带位置**：`配置文件:行号 + 字段路径 + 期望值`，一次把所有问题报全。例如

   ```
   配置校验失败（2 处）
     1) config/prod.yaml:26  targets.log_sources[0].format
          未知日志格式 'syslog2'，可选 apache, app, auth, clf, ...
          期望：合法取值
   ```

   写错 `format` 会解析出 0 条事件、报告显示"0 高危"，所以这一项用白名单卡死。


## 本地运行

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]" -i https://pypi.tuna.tsinghua.edu.cn/simple   # 国内镜像；官方源去掉 -i 段
# 与实测版本完全一致（评审复现用）：pip install -r requirements.lock && pip install -e . --no-deps

inspect --help
inspect config validate          # 先确认配置能被正确理解
inspect checkers
pytest -q
python scripts/cross_review.py   # 互检一键：6 项检查 + 文档数字对账（详见 docs/review-guide.md）
python scripts/adversarial_probes.py   # 对抗探针：6 项故意破坏必须红，测完自动还原
```

离线环境请先在有网机器上 `pip download` 后拷贝 wheel，参考《部署文档》（第 8 周产出）。

## 分支与协作

- `main` 可发布 · `dev` 集成主线 · `feature-<模块>-<简述>` 个人分支
- PR 至少一人 review，**契约层改动由 A 终审**
- 每日站会 15 分钟，每周一次进度复盘
