# 合并说明：B 的 integrated-v23 + C 的 12-11 补丁

> 2026-12-16 · 基线 `851a41a`（b-v12）· 合完 `1310 passed`

## 一、来源与校验

| 来源 | 文件 | md5 | 规格 |
|---|---|---|---|
| @圈圈🦔 | `intranet-inspection-integrated-v23.zip`（`akOJNWvvREzV`）| `637e581a75c323e4a6d283193bbbd0a8` | 1,006,019 B / 235 条目 |
| @Poppy. | `intranet-inspection-C-patch-20261211.zip`（`PQRvJEhjLTZF`）| `a112e777985257514c7d1e05483d2e5a` | 185,143 B / 15 条目（12-11 21:10 重建版，旧 `e88ed4a8` 作废）|
| @圈圈🦔 | `B-交付总表（FR-逐条落点）.md`（`auIAmidcGigD`）| `b509fa13eb30740583ae58f53112aaff` | 11,394 B |
| @圈圈🦔 | `B-交付说明（集成v23）.md`（`aVgQebqggQNU`）| `358bd2d8840d3a257248d542b5bc48a6` | 144,806 B |

下载后重算 md5，与两位在留言里报的一致。

## 二、三方比对（忽略行尾后逐文件对内容）

| 类别 | 文件 |
|---|---|
| 仅主干有（保留）| `docs/m8-product-readiness.md` |
| 仅 v23 有（新增 6）| `checks/baseline_bundle.py`、`tests/test_baseline_bundle.py`、`scripts/doc_sections.py`、`tests/test_docs_integrity.py`、`docs/b-final-delivery.md`、`docs/doc-sections.json` |
| 两边都有但不同（6）| `README.md`、`docs/b-delivery.md`、`cli_baseline.py`、`cli_trust.py`、`trust.py`、`tests/test_trust.py` —— 全部取 v23 新版 |
| C 补丁覆盖（15）| 13 个覆盖 + 2 个新增（`docs/c-compliance-guide.md`、`docs/c-retrospective.md`）；与 v23 逐一不同，全部取 C 新版 |

合并顺序：**先铺 v23，再叠 C 补丁**（与 12-10 合 v20 时相同）；所有文本统一归一为 LF 再落盘，避免 CRLF 噪声把真实增量埋掉。

## 三、合并时做的四处决定

1. **保留 `docs/m8-product-readiness.md` 及其 README 索引行**：v23 包里没有这份，B 的 README 因此删了那一行；按 12-10 的同一规则恢复，同时在索引里补了 `b-final-delivery.md` / `c-compliance-guide.md` / `c-retrospective.md` 三行。
2. **修 v23 `cli_baseline.py` 的复制粘贴残留**：`import_bundle()` 里注释与 `target.parent.mkdir(...)` 各重复了一遍（运行时无害），删掉一份。
3. **`doc_sections.py` 的 `WATCHED` 扩到 10 份**：在原 3 份之外补入 `docs/b-final-delivery.md` 与 C 的 6 份 `docs/c-*.md`，`--accept` 后快照为 **10 份文档 / 397 个章节**。这是 C 在 12-11 留言里提的「把新文档纳入快照」；C 自己也更正过——`--accept` 只刷新已登记文档，必须先把文件写进 `WATCHED`。
4. **交付面台账随仓库提交 + 两条闸进 CI**：`inspect trust accept --delivery` 生成 `var/trust/delivery-manifest.json`（50 个文件）；`.gitignore` 为它开一个单文件例外（`var/*` 仍忽略其余产物）；`ci.yml` 增加两步：
   - `python scripts/doc_sections.py`
   - `python -m intranet_inspection.cli trust verify --delivery --fail-on missing`

## 四、实测

```
pytest -q                                       1310 passed（v23 1301 + C 补丁 4 + 5）
python scripts/doc_sections.py                  章节快照一致（10 份 / 397 节）
compliance check                                覆盖 5/11；规则 12 / 映射 12 / 条款 11；自检通过
inspect trust verify --delivery --fail-on missing   工具自身文件与台账一致
scripts/acceptance.py --quick                   六项全 PASS；打包复检 239 条目
scripts/package.py                              239 条目（含本文档），无编译产物
GitHub Actions（main @ 7520c2a）                3.10 / 3.12 均 success，新增两道闸首跑通过
```

## 五、仍然没闭环的

- ~~GitHub 推送~~：已推（`main` 与 `b-v12` 均为 `7520c2a`，CI 通过）。注：改 `.github/workflows/ci.yml` 需要 PAT 带 `workflow` scope。
- **离线包 glibc ≥ 2.38**：B 已用 `--max-glibc` 拦住误标，但真要支持 22.04 / 麒麟 / 统信，仍需要一台 glibc ≤ 2.35 的构建机。
- **章节闸只守登记过的文档**：没有做「`docs/` 下所有 `.md` 必须登记」的自动发现；`WATCHED` 仍是显式清单，新增文档不会自动进快照。
