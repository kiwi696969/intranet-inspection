# 评审与互检指南（Review Guide）

> 用途：给外组评审 / 老师 **15 分钟读完、5 分钟验完**；第 8 节也是我们审别组时的对照表。
> 所有命令在干净 clone 上可复现；数字以 `python scripts/cross_review.py` 的输出为准，本文与 README、`docs/b-final-delivery.md` 同时维护。

## 1. 十五分钟读代码顺序

| 顺序 | 文件 | 读什么 | 为什么先看它 |
|---|---|---|---|
| 1 | `docs/contract.md` | 三条铁律、四个数据模型、Reader / Checker 协议 | 所有模块的接口都从这里出发；「对不上」先怪契约 |
| 2 | `src/intranet_inspection/models.py` | `Event` / `Evidence` / `Finding` / `Snapshot` 与指纹 | 「可解释告警」的载体：证据链与稳定指纹 |
| 3 | `src/intranet_inspection/engine/runner.py` | 任务调度、并发、增量、去重、未判定升级 | 引擎主流程（FR-1 / FR-4 / FR-9） |
| 4 | `src/intranet_inspection/alert/pipeline.py` | 分级、抑制/冷静期、`total` 与 `suppressed_count` 口径 | 解释「run 与 report 的数为什么对得上」 |
| 5 | `src/intranet_inspection/report/generator.py` | 三格式渲染、回放约束、`render_json` 脱敏分支 | 报告层（FR-7）与脱敏导出 |
| 6 | `src/intranet_inspection/web/__init__.py`、`web/review.py` | 只读看板、趋势摘要缓存、处置台账哈希链 | 演示面与 P2 / P3 加固 |

读完这 6 份，其余模块（`reader/`、`preprocess/`、`checks/`、`config/`、`compliance/`）都是按契约填进去的零件。

## 2. 八个模块一句话

| 模块 | 主责 | 一句话 |
|---|---|---|
| 配置解析 `config/` | A | YAML + 环境变量 + 命令行合并，报错带「文件:行号 + 字段路径 + 期望值」，一次报全 |
| 文件日志读取 `reader/` | B | 编码链容错、超长行截断、`manifest.missing` 不毁整次快照 |
| 日志预处理 `preprocess/` | B | 多格式解析成 `Event`，核心 5 键 + 7 可选键（`docs/event-fields.md`） |
| 哈希校验与基线 `checks/baseline`、`checks/file_integrity` | B | 三态输出（修改 / 新增 / 消失），基线未建时给「未判定」而不是「没问题」 |
| 多线程巡检引擎 `engine/` | A | 线程池、单任务超时、SQLite 状态库、增量缓存、`hash_progress` 断点续检、快照回放 |
| 告警输出 `alert/` | C | 分级 + 指纹去重 + 冷静期抑制，抑制数只有一个权威来源 |
| 等保映射 `compliance/` | C | 11 条控制点映射 12 条规则，未覆盖 6 条逐条登记原因与下一步 |
| 报告与质量 `report/`、`scripts/` | C / 全员 | md / html / json 三格式；`acceptance`、`doc_sections`、`trust`、`cross_review` 靠失败非零退出说话 |

## 3. 容易被误判为 bug 的三处设计

- **抑制计数只有一个数**：`bundle.total` 与 `bundle.suppressed_count` 由同一处（`alert/pipeline.py` + 报告口径）计算；`inspect run` 与 `inspect report` 打印的数必须相等，违反就是 bug。
- **趋势摘要按版本缓存 + 自动回退**：`save_snapshot` 同时写 `run_summary`（schema v5，`SUMMARY_VERSION`、`payload_bytes`）；`/api/trend` 只在校验通过时用摘要，版本不符 / 缺摘要 / 老库无表 / 字节数不符一律回退逐轮回放；快照坏掉时 `total=null` 是**断点**，不是 0 告警。
- **处置台账哈希链的边界**：`prev_hash` / `entry_hash`（SHA-256 链）只能「发现被改」并定位到第一条断链，挡不住有写权限的人整链重算；旧台账首次写入自动补列，旧条目不参与链；脱敏导出（`redact=1`）把 `raw_lines` 换占位并遮 IPv4 / 邮箱 / 家目录用户名，自定义敏感串仍需人工复核。

## 4. 实测数字（以 `cross_review.py` 输出为准）

| 项 | 值 | 怎么得到 |
|---|---|---|
| 测试 | **1385 passed / 1272 定义 / 93 个测试文件** | `python -m pytest -q`、`python tools/check_tests_unique.py` |
| 覆盖率 | **8132 句 / 未覆盖 484 / 94%** | `python -m pytest -q --cov=intranet_inspection --cov-report=term` |
| 打包复检 | **373 条目、0 编译产物** | `python scripts/acceptance.py --quick` |
| 文档快照 | **21 份 / 586 节**（只增不减） | `python scripts/doc_sections.py` |
| 离线评测 | `synthetic-v2`，24 例合成样本（TP 11 / FP 1 / TN 11 / FN 1） | `inspect evaluate` |
| 装机自检 | 6/6 PASS | `inspect selfcheck` |

## 5. 已知局限（自己先说，不等人挖）

| # | 项 | 状态 | 说明 |
|---|---|---|---|
| 1 | 评测样本是合成的 | 局限 | 24 例只直接覆盖 `file_integrity`；12 条内置规则其余 11 条未纳入盲测。真实标注请走 `inspect evaluate --dataset <json>`（格式见 `frontend/README.md`） |
| 2 | 离线包 glibc 下限 | 已解决至 **2.17**（12-28 两跳重建：Debian 10 → 2.28，CentOS 7 基座 → 2.17） | CentOS 7 / RHEL 7 / Ubuntu 18.04+ / Debian 9+ / RHEL 8+ / 麒麟 V10 / 统信 UOS 全部可跑；仅 glibc < 2.17 的 EOL 系统例外。重建命令见 `docs/m8-offline-deploy.md §8.1 / §8.2` |
| 3 | Windows 采不到目录权限位 | 边界 | 权限类规则在 Windows 上产出「未判定」，不当「没问题」 |
| 4 | 只认 `\n` 换行 | 边界 | 旧 Mac 风格 `\r` 会合并成一行，发警告不自动转（转了就改字节、哈希失效） |
| 5 | 断点复用信 `size+mtime(+inode)` | 边界 | 中断窗口内 `cp -p` 改文件可能漏报，可关闭续检 |
| 6 | 等保覆盖 5/11 条款 | 边界外 | 其余 6 条需杀软 API / TPM / CMDB / 取证 / 数据分级，逐条登记原因 |
| 7 | Web 本机单用户 | 局限 | 只监听 `127.0.0.1`、无登录；写处置靠 `--review-token` 与同源校验；多用户共用主机需自行隔离 |
| 8 | `targets.max_events` 默认 100000 | 取舍 | 超限截断会写进本轮 `warnings`，结论只覆盖部分日志，绝不悄悄截断 |
| 9 | 台账 / 哈希链只检测不阻止 | 边界 | 有写权限者能改文件，也能重算整链；用于「事后发现」，不是访问控制 |
| 10 | 脱敏只覆盖常见格式 | 边界 | 导出前仍建议人工过一眼自定义敏感串 |

## 6. 五分钟自己验

```bash
git clone https://github.com/kiwi696969/intranet-inspection.git && cd intranet-inspection
python -m venv .venv
# Windows: .venv\Scripts\python -m pip install -e ".[dev]" -i https://pypi.tuna.tsinghua.edu.cn/simple
# 与实测版本完全一致：python -m pip install -r requirements.lock && python -m pip install -e . --no-deps
python -m pip install -e ".[dev]"
python scripts/cross_review.py          # 一键：6 项检查 + 文档数字对账（约 1 分钟；--quick 跳过 pytest）
python scripts/adversarial_probes.py    # 对抗探针：6 项「故意破坏必须红」，自动还原
```

分步就是 `cross_review.py` 跑的 6 条：`pytest -q`、`scripts/doc_sections.py`、`scripts/acceptance.py --quick`、`inspect selfcheck`、`inspect trust verify --delivery`、`inspect evaluate`。

三十秒看产出：

```bash
python scripts/demo_site.py
inspect run -c var/demo/config.yaml --report --no-fail-on-high
# 报告在 var/demo/reports/（md / html / json 三份）；期望 10 条告警（high 7 / medium 2 / low 1）、2 项未判定、等保 5/11
```

两轮差异（`--tamper` 保留 `state/`，所以上一轮快照还在）：

```bash
python scripts/demo_site.py --tamper
inspect run -c var/demo/config.yaml --no-fail-on-high
inspect diff -c var/demo/config.yaml
```

转交前脱敏：`inspect report --redact`（md / html / json 三份同步：`raw_lines` 换占位，IPv4 / 邮箱 / 家目录用户名遮盖，`extra.redacted=true`）。

## 7. 对抗探针（会红才算有守卫）

一条命令全跑并逐字节还原：`python scripts/adversarial_probes.py`（期望 6/6 PASS）。

| 探针（脚本内名） | 故意做什么 | 期望 |
|---|---|---|
| 删文档小节 `deleted_doc_section` | 删 `docs/contract.md` 一个 `## ` 标题 | `doc_sections.py` 退出 1，报出被删章节名 |
| 改交付文件 `delivery_file_changed` | 往 `README.md` 追加一行 | `trust verify --delivery` 退出 2，列 modified `README.md` |
| 规则名写错 `bad_rule_id` | `inspect run --only no_such_rule` | 退出 2，「规则 ID 不存在」并列 12 条可用规则 |
| 盲测文件坏 `bad_dataset` | `inspect evaluate --dataset nope.json` | 退出 1，「无法读取标注样本」 |
| 篡改台账 `manifest_tampered` | 把台账里 `docs/contract.md` 的哈希改成 64 个 0 | 退出 2，指出该文件与台账不符 |
| 只读看板写处置 `readonly_web` | 不开 `--review` 直接 POST `/api/reviews` | HTTP 403 |

> 注意：`--delivery` 台账覆盖的是 `README.md` + `docs/` + `scripts/`，不含 `rules/`；改规则文件不会被它在 `--delivery` 口径下报出（规则完整性走 `inspect trust verify` 代码面台账）。

## 8. 我们审别组时的七条对照

| # | 查什么 | 判定 |
|---|---|---|
| 1 | 30 分钟内能否自己装上并跑出第一个产出 | 卡住 = 交付不合格 |
| 2 | 有没有「失败就非零退出」的自证入口（脚本 + CI），而不是文档写「已通过」 | 只有文档不算 |
| 3 | 抽 README 里 3 条命令当场敲，数字与文档一致 | 对不上 = 口径不清 |
| 4 | 边界：空数据、坏配置、坏输入、只读、并发、权限 | 看退出码与报错文案，不看正常路径 |
| 5 | 演示能否复跑（无写死路径、无时间/随机依赖） | 跑两遍结果一致 |
| 6 | 检出率 / 准确率的样本来源、覆盖几条规则、误报漏报有没有列 | 只说百分比不说是合成样本 = 压分 |
| 7 | 已知局限有没有自己写出来 | 自己写加分，被挖出来减分 |
