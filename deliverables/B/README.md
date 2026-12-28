# B 侧交付物 · 内网安全巡检与日志告警系统

| 项 | 值 |
|---|---|
| 成员 | 圈圈🦔（B 侧：数据采集 / 预处理 / 哈希校验 / 快照回放 / 增量语义 / 交付文档与验收支撑） |
| 基准主干 | `main`（2026-12-28 复核：含 `feat/alert-review-m10`、`perf/report-template-reuse`、评测 v2、P2 趋势摘要、P3 台账安全、互检 P0-P2 与 P3/P4：`cross_review.py` / `requirements.lock` / `review-guide.md` / `demo_site --tamper` 保留 state / `inspect report --redact` / `adversarial_probes.py`） |
| 全量用例 | **1385 passed / 1272 定义**（93 个测试文件） |
| 覆盖率 | **B 模块 94%**（12-17 读数：3148 行，漏 182）；全仓 94%（8132 句，未覆盖 484，12-28 复核） |
| 交付包 | **v24 238 条目 / 无编译产物**（`packages/intranet-inspection-integrated-v24.zip`）；主干当前打包复检 373 条目 |
| 文档闸 | `doc_sections` 章节快照一致；`trust verify --delivery --fail-on missing` 无缺失 |
| 验收 | `acceptance --quick` 6/6 PASS；完整 `acceptance` 七项全 PASS（C 12-20 在 Kali 2023 实测 7/7） |
| 上传时间 | 2026-12-20 |
| 最近同步 | 2026-12-20 13:2x：随主干 `f5d7c4d` 刷新 4 个镜像文件与上述数字（见文末「留档同步」） |

> 与 `deliverables/C/` 同一约定：**只动 `deliverables/B/` 目录，不动其它文件**；请组长审阅后合并。
> 本仓库 `main` 已含完整代码树、`deliverables/B/` 与 `deliverables/C/`；下面的 zip 是 B 侧交付**留档**（与主干 `docs/` 同源），不是给本仓库打的补丁。

---

## 目录结构

| 目录 | 文件数 | 内容 |
|---|---|---|
| `src/intranet_inspection/` | 20 | B 负责的源码镜像（保留包内相对路径）：`reader/`（6）、`preprocess/`（6）、`checks/baseline*.py`、`engine/diff.py`、`trust.py`、`context.py`（`Reader` 协议）、`cli_baseline.py` / `cli_diff.py` / `cli_trust.py` |
| `tests/` | 37 | B 侧用例（读入异常输入、快照 v3、基线键归一、缓存生命周期、trust、diff、doc_sections、边界补强等）+ `conftest.py` / `__init__.py` |
| `scripts/` | 5 | `acceptance.py`（七项验收）、`bench_stages.py`（M7 分段基准）、`build_offline.py`（glibc 断言）、`doc_sections.py`（章节单调性）、`package.py`（白名单打包） |
| `tools/` | 1 | `check_tests_unique.py`（用例同名覆盖检查） |
| `docs/` | 10 | 见下表；含 `proposals/contract-track-source.md`（B 11-08 提案的确认落地） |
| `trust/` | 2 | `tool-manifest.json`（代码面）、`delivery-manifest.json`（交付面）台账 |
| `patches/` | 2 | 12-16 / 12-17 增量补丁留档 |
| `packages/` | 2 | 最新完整树 v24 + 云盘当前交付版 v23 |

源码 / 用例 / 脚本的**完整可运行树**（含 A、C 模块与配置、规则、CI）在 `packages/intranet-inspection-integrated-v24.zip`；
上面的 `src/` `tests/` `scripts/` 是 B 侧文件的可读镜像，便于逐文件 review，不重复整仓。

## 文档（`docs/`）

| 文件 | 内容 |
|---|---|
| `b-delivery.md` | B 侧逐轮变更记录（4.1 ~ 4.48，含每次合并踩坑与结论） |
| `b-final-delivery.md` | **总交付表**：八模块映射 + 22 条 FR 逐条「实现 → 用例 → 证据命令」+ 八条验证链 + 诚实清单 |
| `m8-acceptance.md` | 七项验收、M1~M8 对照、5 分钟演示、已知局限表 |
| `m8-defense-script.md` | 答辩口述稿（开场、八模块主线、数字清单、12 条预设问答） |
| `m8-offline-deploy.md` | 离线包部署说明 |
| `doc-sections.json` | 21 份文档 / 586 节章节快照（`scripts/doc_sections.py` 的数据面） |
| `event-fields.md` / `log-sources.md` / `log-sources-survey.md` | B 与 A 的接口约定、字段与日志源口径 |
| `proposals/contract-track-source.md` | `track_source` 进 `Reader` 协议的提案，状态已改为「已确认（B，2026-11-15）」 |

## 交付包与补丁留档

| 文件 | 条目 | 字节 | md5 | 说明 |
|---|---|---|---|---|
| `packages/intranet-inspection-integrated-v24.zip` | 238 | 1,065,396 | `c9ca16212a43efa33b207ac9b20819e2` | **本次新建**：本地最新树（含 12-16 / 12-17 补丁），`scripts/package.py` 白名单打包并复检无编译产物 |
| `packages/intranet-inspection-integrated-v23.zip` | 235 | 1,006,019 | `637e581a75c323e4a6d283193bbbd0a8` | 云盘当前交付版（file_id `akOJNWvvREzV`），与 `B-交付说明（集成v23）.md` 对应 |
| `patches/intranet-inspection-B-patch-20261216.zip` | 4 | 82,505 | `d2c784143105e90003f1ee71f9e0114d` | 已被 12-17 版取代，仅留档 |
| `patches/intranet-inspection-B-patch-20261217.zip` | 6 | 93,293 | `b6e0ba77450671c1dd53e76ef7a3d516` | 云盘 `JvCRbSerkKcX`；含 `doc_sections.py` / `test_docs_integrity.py` / `test_b_edges.py` / `doc-sections.json` / `b-delivery.md` / `b-final-delivery.md`；**不含 README**（避免覆盖 A 主干索引行） |

云盘另有 `B-交付说明（集成v23）.md`（`aVgQebqggQNU`）与 `B-交付总表（FR-逐条落点）.md`（`auIAmidcGigD`），
内容分别与 `docs/b-delivery.md`、`docs/b-final-delivery.md` 同源；历史 `integrated-v3` ~ `v18` 包已在云盘清理时删除，v19~v23 保留。

## 证据命令（在开发机、装好依赖后）

```bash
python -m pytest -q                                   # 1385 passed / 1272 定义
python scripts/acceptance.py --quick                  # 6/6 PASS（跳过 pytest）
python scripts/acceptance.py                         # 七项验收，含两轮差异
python scripts/doc_sections.py                       # 章节快照一致（没有章节被删）
python -m intranet_inspection.cli trust verify --delivery --fail-on missing
python -m intranet_inspection.cli trust verify       # 代码面与台账一致
python tools/check_tests_unique.py                   # 93 文件 / 1272 定义，无同名覆盖
python scripts/package.py -o dist/v24.zip            # v24 包 238 条目；主干打包复检 373 条目，编译产物 0 个
python -m intranet_inspection.cli diff --from A --to B --json   # FR-8.3 两轮差异
python -m intranet_inspection.cli baseline export/import         # FR-3.4 导出导入
python -m intranet_inspection.cli trust accept|verify|show       # FR-3.5 工具自身完整性
```

> 在 `f5d7c4d` 上实跑 `trust verify --delivery` 列出 2 个**正常内容修改**（`docs/doc-sections.json`、`scripts/soak.py`）；
> `--fail-on missing` 只对**文件缺失**判红，符合「文档被旧副本整体覆盖」的检测目标，这 2 个 modified 按设计不拦、无需 `accept`。

## 机器闸（防文档静默回退）

1. `inspect trust verify` — 代码面文件 drift；
2. `inspect trust verify --delivery --fail-on missing` — 交付面文件缺失（CI 已接入）；
3. `scripts/doc_sections.py` — 章节只增不减 + `docs/` 下所有 `.md` 必须登记（`--accept` 也不能绕过）。

## 已知局限（不粉饰）

- **离线包 glibc 下限**：12-28 两跳重建 **2.38 → 2.28（Debian 10）→ 2.17（CentOS 7 基座自编译共享库 CPython 3.10.12）**，zip 101 条目 / 21.3 MB / md5 `0579a5ca…`，`selfcheck` 6/6、靶场 14 条；CentOS 7 / RHEL 7 也可跑，仅 glibc < 2.17 的 EOL 系统例外，见 `docs/m8-offline-deploy.md §8.2`。
- 「UTF-8 被当 GBK 读又写回」这类合法但错字，机器只能粗检，按共识靠人读。
- Windows 目录权限位采不到；只认 `\n` 换行；哈希断点复用信 `size+mtime(+inode)`；等保 6 条控制点未覆盖（5/11）。
- `Event.fields` 12 键全预填换取 checker 不必区分「键不存在 / 键为空」，有约 15% 上限的内存代价（实测否定 A 的 M7 方案 a）。
- `trust` 只能**检测**回退，不能阻止。

## 留档同步（2026-12-20，随主干 `f5d7c4d`）

PR #2 合并后主干又有动作：A 的 `3dab6bc`（权限用例显式 chmod、演示期望对齐、重签交付台账）与 `f5d7c4d`（README 用例数 1329→1344），以及 C 12-18 文档补丁的章节快照在主干刷新。本目录是「某一时点的交付留档」，为免与主干漂移，把 4 个镜像文件同步到主干版本：

| 文件 | 变化 |
|---|---|
| `docs/m8-acceptance.md` | 演示期望 11 条 → **14 条**（high 10 / medium 3 / low 1），M3 行同步 |
| `tests/test_snapshot_mode.py` | 权限用例显式 `chmod(0o644)`；Kali 默认 `umask 002` 不再误报 |
| `docs/doc-sections.json` | 补 `c-delivery.md` §24 与 `c-changes-20261113.md` §16 的章节快照 |
| `trust/delivery-manifest.json` | 同步 A 重签后的交付面台账 |

同时把 README 的用例数 / 定义数 / 测试文件数 / 打包复检条目数刷新到 `f5d7c4d` 实测口径（**1344 / 1237 / 90 / 330**）。

**第二个 commit（B 侧总表数字对齐）**：主干 `docs/b-final-delivery.md` 的过期数字一并刷新到同一口径 —— 1329→**1344**、1222→**1237**、88→**90** 测试文件、32→**35** 文档、238→**330** 打包复检、交付说明 4.46→**4.48**、已知局限 9→**10** 条；并用 `inspect trust accept --delivery` 重签 `var/trust/delivery-manifest.json`（52 个文件），`trust verify --delivery` 严格模式与 `--fail-on missing` 均为「一致」。本目录中 `docs/b-final-delivery.md` 与 `trust/delivery-manifest.json` 两个镜像已同步。

因此本 PR 范围是 `deliverables/B/` + 主干这 2 个文件（`docs/b-final-delivery.md`、`var/trust/delivery-manifest.json`），**其余主干文件未动**。
