# C 侧交付物 · 内网安全巡检与日志告警系统

| 项 | 值 |
|---|---|
| 成员 | Poppy.（C 侧：告警分级 / 等保映射 / 报告生成）|
| 基准主干 | `3e93c88`（B 12-17 补丁 + C 12-18 文档补丁已合；`c-test-report.md` 为 12-20 刷新 §3 两行后的版本）|
| 全量用例 | **1329 passed / 0 failed** |
| 覆盖率 | **94%**（7593 条语句，未覆盖 448）|
| 等保覆盖 | **5/11**（GB/T 22239-2019 三级 8.1.4 安全计算环境）|

## 文档（`docs/`）

| 文件 | 内容 |
|---|---|
| `c-manual.md` | 用户手册（C 侧交付 · M8）|
| `c-test-report.md` | 测试报告（C 侧 · M7/M8）|
| `c-compliance-guide.md` | 等保 2.0 合规说明 |
| `c-retrospective.md` | 项目复盘（C 侧）|
| `c-delivery.md` | C · M3 + M5 交付说明（告警输出 / 等保映射 / 证据链报告）|
| `c-changes-20261113.md` | 变更记录 · 2026-11-13/14（v1.1 → v1.7）|
| `c-changes-20261112.md` | 变更记录 · 2026-11-12（v1.0 → v1.1）|

## 补丁留档（`patches/`）

历史增量补丁，已先后合入主干，仅供留档（**不是给本仓库打的补丁** —— 本仓库目前只有 `.gitignore`）。
按日期顺序：

| 文件 | 条目 | 字节 | md5 |
|---|---|---|---|
| `intranet-inspection-C-patch-20261211.zip` | 15 | 185,143 | `a112e777985257514c7d1e05483d2e5a` |
| `intranet-inspection-C-patch-20261218.zip` | 4 | 95,701 | `9fe6f3afd3eb28e6266a5276d34b00a7` |
| `intranet-inspection-C-patch-20261220.zip` | 1 | 12,475 | `6f78e85248958b168893ff7c4fc0df80` |

## 说明

- 文档与主干 `docs/c-*.md` 同源；通过 `scripts/doc_sections.py` 章节快照与 `tests/test_docs_integrity.py` 校验。
- 上传时间：2026-12-20。
