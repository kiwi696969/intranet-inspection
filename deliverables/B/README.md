# B 侧交付物 · 内网安全巡检与日志告警系统

| 项 | 值 |
|---|---|
| 成员 | 圈圈🦔（B 侧：数据采集 / 预处理 / 哈希校验 / 快照回放 / 增量语义 / 交付文档与验收支撑） |
| 基准主干 | `3e93c88`（B 12-17 补丁 + C 12-18 文档补丁已合）；本次 PR 基于 `97e889c`（已含 `deliverables/C/`） |
| 全量用例 | **1329 passed / 1222 定义**（88 个测试文件） |
| 覆盖率 | **B 模块 94%**（3148 行，漏 182）；全仓 94%（7593 句，未覆盖 448） |
| 交付包 | **238 条目 / 无编译产物**（`packages/intranet-inspection-integrated-v24.zip`） |
| 文档闸 | `doc_sections` 20 份 / 569 节一致；`trust verify --delivery --fail-on missing` 无缺失 |
| 验收 | `acceptance --quick` 6/6 PASS；完整 `acceptance` 七项全 PASS |
| 上传时间 | 2026-12-20 |

> 与 `deliverables/C/` 同一约定：**只新增 `deliverables/B/` 目录，不动其它文件**；请组长审阅后合并。
> 本仓库 `main` 已含完整代码树与 `deliverables/C/`；下面的 zip 是 B 侧交付**留档**（与主干 `docs/` 同源），不是给本仓库打的补丁。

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
| `doc-sections.json` | 20 份文档 / 569 节章节快照（`scripts/doc_sections.py` 的数据面） |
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
python -m pytest -q                                   # 1329 passed / 1222 定义
python scripts/acceptance.py --quick                  # 6/6 PASS（跳过 pytest）
python scripts/acceptance.py                         # 七项验收，含两轮差异
python scripts/doc_sections.py                       # 章节快照一致（没有章节被删）
python -m intranet_inspection.cli trust verify --delivery --fail-on missing
python -m intranet_inspection.cli trust verify       # 代码面与台账一致
python tools/check_tests_unique.py                   # 88 文件 / 1222 定义，无同名覆盖
python scripts/package.py -o dist/v24.zip            # 238 条目、编译产物 0 个
python -m intranet_inspection.cli diff --from A --to B --json   # FR-8.3 两轮差异
python -m intranet_inspection.cli baseline export/import         # FR-3.4 导出导入
python -m intranet_inspection.cli trust accept|verify|show       # FR-3.5 工具自身完整性
```

> `trust verify --delivery` 会列出 5 个**正常内容修改**（README、b-delivery、b-final-delivery、doc-sections.json、doc_sections.py），
> 这是 12-17 补丁带来的预期 drift；`--fail-on missing` 只对**文件缺失**判红，符合「文档被旧副本整体覆盖」的检测目标。

## 机器闸（防文档静默回退）

1. `inspect trust verify` — 代码面文件 drift；
2. `inspect trust verify --delivery --fail-on missing` — 交付面文件缺失（CI 已接入）；
3. `scripts/doc_sections.py` — 章节只增不减 + `docs/` 下所有 `.md` 必须登记（`--accept` 也不能绕过）。

## 已知局限（不粉饰）

- **离线包 glibc ≥ 2.38**：构建机问题，需 glibc ≤ 2.35 的旧发行版/容器重建；`--max-glibc` 只能阻止误标，不能降低真实下限。
- 「UTF-8 被当 GBK 读又写回」这类合法但错字，机器只能粗检，按共识靠人读。
- Windows 目录权限位采不到；只认 `\n` 换行；哈希断点复用信 `size+mtime(+inode)`；等保 6 条控制点未覆盖（5/11）。
- `Event.fields` 12 键全预填换取 checker 不必区分「键不存在 / 键为空」，有约 15% 上限的内存代价（实测否定 A 的 M7 方案 a）。
- `trust` 只能**检测**回退，不能阻止。
