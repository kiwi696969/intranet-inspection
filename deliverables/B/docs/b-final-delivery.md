# B 侧交付总表（从需求到证据，逐条可复现）

> 用法：这份是 **B（数据采集与完整性）** 的收尾清单。左边是项目拆解的八个模块，右边是
> 22 条需求的逐条落点。每条都给「实现 → 用例 → 证据命令」，任何一个数字都能在本机跑出来。
>
> 最后更新：2026-12-28（含 `feat/alert-review-m10`、评测 v2、P2 趋势摘要、P3 台账安全、互检 P0-P2 与 P3/P4：`cross_review.py` / `requirements.lock` / `review-guide.md` / `demo_site --tamper` 保留 state / `inspect report --redact` / `adversarial_probes.py`）· 全量 **1385 passed / 1272 定义**（93 个测试文件）· 七项验收全 PASS

---

## 一、八个模块 → B 的落点

| 项目拆解的模块 | B 的部分 | 实现 | 状态 |
|---|---|---|---|
| 项目框架构思 | `Reader` / `Checker` / `Finding` / `Evidence` 四个协议 + 三条铁律 | `context.py`、`models.py`、`docs/contract.md` | ✅ 已冻结（契约 v1.7）|
| 日志数据预处理 | 时间归一、字段抽取、多行合并、编码容错 | `preprocess/`（`pipeline.py` / `timestamps.py` / `fields.py` / `parsers.py`）| ✅ |
| 文件日志读取模块 | 流式分块、编码链、轮转检测、`.gz`、快照 Reader | `reader/`（`file_reader.py` / `sources.py` / `snapshot.py`）| ✅ |
| 哈希校验模块 | SHA-256 基线、三态变更、白名单、导出导入、断点、自身完整性 | `checks/baseline.py`、`checks/baseline_bundle.py`、`checks/file_integrity.py`、`trust.py`、`engine/checkpoint.py` | ✅ |
| 配置解析模块 | 只出协议与字段约束（实现在 A）| `docs/event-fields.md`、`docs/log-sources.md` | ✅ 接口约定 |
| 多线程巡检模块 | 只定「checker 不许读文件」的约束与每任务超时语义 | `docs/contract.md` §四 | ✅ 接口约定 |
| 告警输出模块 | 提供证据链（`Evidence` 的定位/原始行/复现命令）| `models.py::Evidence`、`_common.py` | ✅ 接口约定 |
| 系统集成与测试 | 交付包、七项验收、装机自检、差异对比、台账、文档防回退 | `scripts/acceptance.py`、`selfcheck.py`、`cli_diff.py`、`scripts/doc_sections.py` | ✅ |

---

## 二、22 条需求逐条落点

### FR-2 日志采集与预处理（9 条）

| 需求 | 实现 | 用例 | 证据命令 |
|---|---|---|---|
| FR-2.1 单文件/目录/通配符三种指定 | `reader/sources.py::resolve_candidates`、`FileReader.expand_sources` | `test_reader_sources.py`（13）| `inspect run --set ...` 或 `test_reader_sources` |
| FR-2.2 syslog / nginx access / JSON 行解析 | `preprocess/parsers.py` | `test_preprocess_parsers.py` | `pytest tests/test_preprocess_parsers.py -q` |
| FR-2.3 多行合并（Java 堆栈 / Python traceback）| `preprocess/pipeline.py::MultiLineMerger` | `test_preprocess_pipeline.py` | `pytest tests/test_preprocess_pipeline.py -q -k "stack or merge"` |
| FR-2.4 时间戳归一到 UTC | `preprocess/timestamps.py`（六种写法 + 时区）| `test_preprocess_timestamps.py`（14）| `pytest tests/test_preprocess_timestamps.py -q` |
| FR-2.5 抽取 IP/用户/端口/路径/状态码 | `preprocess/fields.py`（12 键）| `test_preprocess_fields.py`（14）| `pytest tests/test_preprocess_fields.py -q` |
| FR-2.6 日志轮转（inode 变化 / 文件变短）| `reader/file_reader.py`（轮转检测）| `test_reader_rotation.py`（12）| `pytest tests/test_reader_rotation.py -q` |
| FR-2.7 编码容错（UTF-8→GBK→宽字符）| `reader/encoding.py::detect_encoding` + `FileReader(encoding_chain=...)` | `test_reader_encoding.py`（8）、`test_reader_hostile_inputs.py` | `pytest tests/test_reader_encoding.py -q` |
| FR-2.8 直接读 `.gz` | `reader/file_reader.py`（按扩展名解压）| `test_reader_gz.py`（7）| `pytest tests/test_reader_gz.py -q` |
| FR-2.9 流式，禁止全量载入 | `iter_lines` 分块 + 逐行产出 | `test_reader_file.py`（15）、`test_preprocess_hotpath.py` | `grep -rn readlines src/ --include=*.py` → 仅 1 处，是协议注释，无实际调用|

### FR-3 文件完整性（5 条）

| 需求 | 实现 | 用例 | 证据命令 |
|---|---|---|---|
| FR-3.1 SHA-256 基线生成与持久化 | `checks/baseline.py::build_baseline` | `test_checks_integrity.py`、`test_baseline_accept.py` | `inspect baseline accept --roots /etc --reason ...` |
| FR-3.2 新增 / 删除 / 修改 三态 | `diff_baseline` + `diff_key` 归一 | `test_checks_integrity.py`、`test_checks_baseline_keys.py` | demo 靶场三态各 1 条（见五、实测）|
| FR-3.3 白名单 | `is_whitelisted`（glob）| `test_checks_integrity_silence.py` | `--whitelist '/var/log/*'` |
| FR-3.4 **基线可导出与导入（离线比对）** | `checks/baseline_bundle.py`（带校验值）+ `baseline export/import` | `test_baseline_bundle.py`（13）| `inspect baseline export -o b.json` / `inspect baseline import b.json -b ...` |
| FR-3.5 工具自身完整性 | `trust.py` + `cli_trust.py`（代码面/交付面两份台账）| `test_trust.py`（20）| `inspect trust verify` / `... --delivery --fail-on missing` |

### FR-8 快照回放（4 条）

| 需求 | 实现 | 用例 | 证据命令 |
|---|---|---|---|
| FR-8.1 归档一次巡检的输入 | `reader/snapshot.py::create_snapshot`（清单 v3，含目录条目）| `test_snapshot_mode.py`（12）、`test_snapshot_v3_dirs.py`（9）| `python scripts/demo_site.py --snapshot` |
| FR-8.2 重放结果与原始一致 | `SnapshotReader` + 指纹逐条比对 | `test_reader_snapshot.py`、`test_snapshot_incremental.py` | `acceptance.py` 第 5 项：真机 16 ↔ 回放 16 |
| FR-8.3 两次快照差异对比 | `engine/diff.py`（五态）+ `inspect diff` | `test_engine_diff.py`（12）、`test_cli_diff.py`（6）| `inspect diff` |
| FR-8.4 回放不读实时文件系统 | `SnapshotReader` 只读清单；**且禁用增量复用**（`is_replay`）| `test_snapshot_incremental.py::test_engine_replay_does_not_reuse_source_cache` | 该用例断言 `iter_lines` 调用 0 次即失败 |

### FR-9 增量与状态（4 条，引擎侧主责 A，B 提供哈希断点与一致性）

| 需求 | 实现 | 用例 | 证据命令 |
|---|---|---|---|
| FR-9.1 按 inode/mtime/size 判断跳过 | `engine/checkpoint.py`（含 inode 第四项）| `test_engine_checkpoint.py` | `inspect run` 第二轮耗时应显著下降 |
| FR-9.2 状态持久化到 SQLite | `engine/state.py`（WAL）| `test_engine_state.py` | `inspect state list` |
| FR-9.3 大范围校验断点续检 | `hash_progress` 表 + 四元组校验 | `test_engine_checkpoint.py` | 中断后重跑：`checkpoints` 字段非空 |
| FR-9.4 增量与全量结果一致 | 一致性由快照回放与增量两轮对照验证 | `test_snapshot_incremental.py`、`test_engine_runner.py` | `acceptance.py` 第 5 项 |

---

## 三、一键验证链（8 条命令，全部可复现）

```bash
python -m pytest -q                        # 1385 passed / 1272 定义
python scripts/acceptance.py               # 七项全 PASS（含 pytest，约 2 分钟）
python scripts/acceptance.py --quick       # 跳过 pytest，其余 6 项（约 30 秒）
inspect selfcheck                          # 装对了没有：6/6 PASS
inspect trust verify                       # 规则/配置没被改（代码面台账）
inspect trust verify --delivery --fail-on missing   # 交付文档/脚本没被回退
python scripts/doc_sections.py             # 文档章节只增不减
python scripts/cross_review.py             # 互检一键：6 项检查 + 文档数字对账（详见 docs/review-guide.md）
python scripts/adversarial_probes.py       # 对抗探针：6 项故意破坏必须红，自动逐字节还原
python tools/verify_rules.py               # 12 条规则装配与等保映射自洽
```

实测输出（2026-12-26，主干 `e8e1386`）：

```
用例全绿      PASS   1385 passed
12 条规则装配  PASS   12 条规则产出结论
等保映射自检    PASS   规则 12 / 映射 12 / 条款 11
端到端巡检     PASS   告警 14 条（high 10 / medium 3 / low 1 / info 0），未判定 2 项
回放一致性     PASS   真机 16 条 / 回放 16 条，指纹一致
两轮差异      PASS   新增 0 / 消失 0 / 等级变化 0 / 未判定 0 / 不变 16
打包复检      PASS   373 条目、编译产物 0 个
验收通过：7 项全部 PASS
```

---

## 三·补、B 模块覆盖率与边界用例（12-17 补强）

覆盖率工具（`coverage 7.17`）实测 B 模块：**整体 94%**（3148 行、漏 182）。最弱的三个模块原先集中在
**错误/退化路径**（解析失败、读不到、超长行、快照缺失），12-17 补了 `tests/test_b_edges.py`（14 条）：

| 模块 | 补前 | 补后 |
|---|---|---|
| `preprocess/pipeline.py` | 84% | **92%** |
| `reader/snapshot.py` | 87% | **94%** |
| `reader/file_reader.py` | 89% | **91%** |
| B 模块合计 | 93% | **94%** |

补的边界用例都是"出错时报告要怎么说话"的行为：空行计数、解析失败 25 条只留 20 条明细（防撑爆报告）、
glob 的 `**`/`*`/`?`/`[]`/未闭合 `[` 语义、单文件读不到不毁整次快照（进 `manifest.missing`）、
`SnapshotReader` 的缺失/可读/重置、超长行截断、非法 `missing` 参数抛 `ValueError`。

> 写用例时被真实行为纠正过 5 处（比如 `reader.coverage` 是属性不是方法、`read_text` **不**计
> `decode_fallbacks` 只有 `iter_lines` 计）—— 用例的价值正在此：**把"我以为的"换成"实测的"**。

---

## 四、性能与规模（B 的读与解析是瓶颈，数字要说清）

```bash
python scripts/bench_stages.py --lines 100000
```

| 段 | 耗时 | 占比 | 吞吐 |
|---|---|---|---|
| ① 只读（分块 + 切行） | 71 ms | 5.0% | 1402.9 万行/s |
| ② 解码（编码链） | 2 ms | 0.2% | 41260.9 万行/s |
| ③ 解析（读+解码+字段抽取）| 1283 ms | **90.0%** | 78.0 万行/s |
| ④ 聚合（user+ip 计数）| 33 ms | 2.3% | 3010.3 万行/s |
| ⑤ 规则正则匹配 | 36 ms | 2.5% | 2764.1 万行/s |

结论：**瓶颈在解析，不在磁盘 IO**（纯读 71 ms、解码 2 ms）。所以"换个更快的盘"或"改编码链"
都不会改善；真要继续优化，方向是**规则预筛 + 少建中间对象**。

内存上限同理（NFR-1.4，A 侧量过）：12 键 `fields` 每事件 473 B，只填非空 7 键是 281 B，
差 192 B/条 —— 这是"契约换确定性"的价格，10 万行约 1.2 亿字节量级，未超验收线。

---

## 五、诚实清单：没做 / 做不了 / 边界外

| # | 项 | 状态 | 说明 |
|---|---|---|---|
| 1 | 离线包支持 glibc ≤ 2.35 | **已解决（12-28：2.38 → 2.28 → 2.17 两跳）** | 先 Debian 10 容器到 2.28，再 CentOS 7 基座（manylinux2014 + 自编译 `--enable-shared` CPython 3.10.12 / OpenSSL 1.1.1k）到 **2.17**：`--max-glibc 2.17` 实测通过，自证 6/6、靶场 14 条；zip **101 条目 / 21.3 MB / md5 `0579a5ca…`**。文档列出的发行版全部可跑（**含 CentOS 7 / RHEL 7**），仅 glibc < 2.17 的 EOL 系统例外。步骤见 `docs/m8-offline-deploy.md §8.1 / §8.2` |
| 2 | 目录权限位在 Windows 上采不到 | 边界 | `stat().st_mode` 恒 0；报告里作为"未判定"单列，不当"没问题" |
| 3 | 只认 `\n` 换行 | 边界 | 旧 Mac 风格 `\r` 日志会变成一行；现在会发警告，不自动转（转了就改字节，哈希失效）|
| 4 | 断点复用信 `size+mtime(+inode)` | 边界 | 巡检中断窗口内被 `cp -p` 改文件会漏报 —— 这是"续检"的原生代价，可关掉续检 |
| 5 | 等保 6 条控制点未覆盖 | 边界外 | `.5 .6 .8 .9 .10 .11` 需要杀软 API / TPM / CMDB / 取证工具 / 数据分级台账，逐条登记了原因与下一步 |
| 6 | `fields` 12 键全预填的内存代价 | 已知取舍 | 换的是"checker 不必区分键不存在与键为空"。实测收益上限 15%，不值得改契约 |
| 7 | 规则/配置被改仍是"可能发生" | 检测非阻止 | `inspect trust` 只能**发现**并让 CI 变红，不能阻止有权限的人改 |

---

## 六、B 侧交付物清单

| 交付物 | 位置 / file_id | 说明 |
|---|---|---|
| 集成包 | `integrated-v24.zip`（GitHub `deliverables/B/packages/`，238 条目 / md5 `c9ca1621…`）；云盘交付版 `integrated-v23.zip`（`akOJNWvvREzV`）| 源码 + 93 个测试文件 + `docs/` 文档与 `scripts/`、`tools/` 脚本 |
| 交付说明 | `B-交付说明（集成v23）.md`（云盘 `aVgQebqggQNU`）；逐轮记录见 `docs/b-delivery.md` | 逐轮变更记录（4.1 ~ 4.48）|
| 本总表 | `docs/b-final-delivery.md` | 需求 → 实现 → 用例 → 证据 |
| 答辩稿 | `docs/m8-defense-script.md` | 八模块口述 + 12 条预设问答 |
| 验收与局限 | `docs/m8-acceptance.md` | 七项验收原文对照 + 10 条已知局限 |
| 契约提案 | `docs/proposals/contract-track-source.md` | `track_source` 进协议（已落地）|

---

## 七、一句话总结

B 侧的 22 条需求**全部有实现、有专属用例、有可复现的证据命令**；五条 P2 均有落点：FR-3.5（`trust`）、FR-8.3（`inspect diff`）、FR-9.3（哈希断点）由 B 完成，
FR-4.4（热加载）与 FR-10.5（命令自带帮助，typer）由 A 侧覆盖。离线包 glibc 下限已从 2.38 压到 **2.17**（12-28 先在 Debian 10 到 2.28、再在 CentOS 7 基座自编译共享库 Python 3.10 到 2.17），文档列出的发行版全部能跑（含 CentOS 7 / RHEL 7）；`--max-glibc` 已把“假装支持”堵死。
