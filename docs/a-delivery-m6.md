# M6 交付说明 · 等保映射与集成（A 侧）

> 交付人：A（kiwi）· 2026-11-20 · 提交 `1e6edd2`
> 验收口径：**一条命令完成「读配置→增量→告警→报告」，产出 HTML 与合规矩阵**
> 结论：**A 侧集成收口完成**；覆盖数仍 4/10，扩到 5/10 需 C 落一处 `compliance.yaml`（方案已提）。

---

## 一、M6 的验收项，现在各自是什么状态

| 验收要点 | 证据 | 状态 |
|---|---|---|
| 一条命令出报告 | `inspect report -c <cfg> --fresh` 一次产 md + html + json | ✅ |
| 产出 HTML | 模板 `report.html.j2`，与 md 同源同数据 | ✅ |
| 产出合规矩阵 | 10 个控制点 × 覆盖规则 × 本次命中，三份报告都有 | ✅ |
| 覆盖范围说清楚 | §3.1 逐条给「为什么现在做不到」+「要覆盖需要什么」 | ✅ |
| 一条命令 = 一轮引擎 | `inspect run --report`：终端与报告是同一次运行（C 的补丁） | ✅ |
| 两个入口口径一致 | **本轮修复**，见第二节 | ✅ |
| 覆盖数 4/10 → 更高 | 待 C 落 `8.1.4.7` 映射，方案见 `docs/a-m6-compliance-proposal.md` | ⏳ |

---

## 二、本轮修的那件事：抑制计数只留一个数

### 2.1 实测到的现象

同一份配置连跑两轮（第二轮起冷静期把全部发现压住）：

```
inspect run     → 发现：high 0 / medium 0 / low 0 / info 0；冷静期拦截 16 条
inspect report  → 告警 0 条
                  抑制 14 条（冷静期内，问题仍在）
                  结论完整 否（2 项未判定）
```

`16 = 14 + 2`。**两个数各自都对**：引擎层按 `len(RunResult.suppressed)` 计数，
而 `AlertBundle.suppressed` 只算真做出结论的告警，未判定项单列在报告 §0.5。

问题在于：同一轮巡检，两个入口报两个数，读者只会认为其中一个错了 ——
而「两个入口对不上」是评审最容易被抓的点，比任何单点缺陷都伤可信度。

### 2.2 根因

`undetermined_reason()`（判断「这条发现属于本轮没查成」）原先只存在于 `alert/models.py`，
引擎层拿不到，只能用 `len(suppressed)` 这个含未判定的裸数。

### 2.3 改法

| 改动 | 文件 |
|---|---|
| 判据下沉到契约层：`undetermined_reason` + 三个语义锚点常量 | `models.py` |
| `alert/models.py` 改为 re-export，旧 import 路径继续有效 | `alert/models.py` |
| `RunResult` 新增 `suppressed_alerts` / `suppressed_undetermined` 派生属性 | `engine/runner.py` |
| `summary()` 同步输出两个键，旧键 `suppressed` 语义不变 | `engine/runner.py` |
| 终端输出改成 `冷静期拦截 16 条（告警 14 / 未判定 2）`；无未判定时不加括号 | `engine/runner.py` |
| daemon 每轮日志同此口径（从 `suppressed` 列表按同一判据算，不读新属性） | `daemon.py` |

**为什么判据要下沉而不是让引擎 import 告警层**：alert 依赖 engine（`bundle_from_result` 吃
`RunResult`），反过来 import 会成环；而「什么叫没查成」本来就不是告警层的私事 ——
它是结论的语义，属于契约层。

### 2.4 修复后

```
inspect run     → 发现：… ；冷静期拦截 16 条（告警 14 / 未判定 2）
inspect report  → 告警 0 条 / 抑制 14 条 / 未判定 2 项
```

16 = 14 + 2 显式写出来，读者不需要自己去对账。

---

## 三、新增用例（5 条）

| 用例 | 钉住什么 |
|---|---|
| `test_cli_suppressed_parity.py::test_run_splits_suppressed_into_alerts_and_undetermined` | run 必须带拆分，且拆分之和 == 总数 |
| 同文件 `::test_run_and_report_agree_on_the_same_round` | **同一轮，run 的告警数 == report 的抑制数，未判定数也相等**（口径回归） |
| 同文件 `::test_report_does_not_include_undetermined_in_suppressed` | 报告不许把未判定混进抑制 |
| `test_daemon.py::test_round_line_splits_suppressed_into_alerts_and_undetermined` | 守护日志行也要拆 |
| 同文件 `::test_round_line_omits_breakdown_when_nothing_is_undetermined` | 没未判定时不写「未判定 0」这种噪音 |

另外改了 `tests/test_daemon.py` 的 `make_result`：假结果对象原来用 `object()` 当 Finding，
判据一读 `.level` 就炸。换成 `make_finding()`，只带判据会读的四个字段 —— 比凑一份完整
`Evidence` 轻，也不会因为契约加字段就再炸一次。

---

## 四、实测

```
运行环境：Windows 11 / Python 3.10.11 / 项目自带 .venv（pyyaml + pytest 9.2.0）

python -m pytest tests -q                    → 1232 passed in 36.19s
python scripts/acceptance.py                 → 六项全 PASS

检查项          结果   关键数字
------------------------------------------------------------
用例全绿        PASS   1232 passed in 38.17s
12 条规则装配   PASS   12 条规则产出结论
等保映射自检    PASS   规则 12 条（启用 12 / 未启用 0）/ 映射 12 条 / 条款 10 个
端到端巡检      PASS   告警 14 条（high 10 / medium 3 / low 1 / info 0） 结论完整 否（2 项未判定）
回放一致性      PASS   真机 16 条 / 回放 16 条，指纹一致
打包复检        PASS   220 条目、编译产物 0 个
```

> 环境提示：`acceptance.py` 用 `sys.executable` 起子进程，必须用项目 `.venv` 的 python 跑。
> 用托管的 3.13 会报 `No module named 'yaml'`。

---

## 五、契约 v1.6 → v1.7

新增 §5.15「抑制只允许有一个数」，三条约束：

1. `models.undetermined_reason` 是唯一判据，不许在两处各写一份；
2. `summary()` 拆两半（`suppressed_alerts` / `suppressed_undetermined`），
   `suppressed` 保留总数原义，旧消费方不受影响；
3. 终端输出必须带拆分，没有未判定项时退化。

旧调用方（读 `suppressed` 的看板、C 的 `alert_state`）零改动。

---

## 六、遗留：一件等 C，一件已闭环

> 状态（11-20 晚）：6.2 已闭环，只剩 6.1 等 C 拍板。M6 的 A 侧到此没有可自行动手的事了。

### 6.1 8.1.4.7 的覆盖判据（等 C）

`file_integrity` 现在能出真结论（demo 有 3 条：改/删 high、增 medium），
报告 §4 里明明白白命中 2 条，但 §3 矩阵第 7 行写「本期未覆盖」。

原因在 `rules/compliance.yaml` 第 82 行的一条 2026-11-08 的定论：把标准里的「重要数据」
窄化成「业务数据」，于是"基线只含系统关键配置"就成了不挂的理由。

**标准原文没有这个限定。** `/etc/passwd`、`/etc/sudoers` 被篡改直接导致权限体系失守，
在等保语境下比业务数据更靠前。而且当年那条定论写在 `extras["baseline_path"]` 注入之前
（那时 `file_integrity` 恒 0 条、确实拿不出证据），11-15 注入后前提已经变了。

方案写在 `docs/a-m6-compliance-proposal.md`：挂上 `8.1.4.7`，覆盖 **4/10 → 5/10**，
但报告必须写明「取证范围 = `baseline_paths` 实际登记的路径」。

我**没有直接改 yaml**，也**没有先删代码里的未覆盖原因** —— 顺序反了会让报告出现
「未覆盖但理由栏空白」。等 C 落 yaml，我一次改完三处（原因表、`4/10` 断言、映射清单断言）。

### 6.2 ~~`check_compliance.py` 还没接 CI~~ **已接（11-20）**

原先不接的理由是它会报一片假红（引擎注入的 `rule_id` 被当成「缺失」，B 侧的问题），
接了等于天天红，和真实缺口混在一起看不出哪个是真的。

11-20 复跑验证：`tools/check_compliance.py` 与 `inspect compliance check` **两条入口都 self-pass**
（覆盖 4/10、规则 12 / 映射 12 / 条款 10、未覆盖 6 条各带原因与下一步），假红不再复现 ——
`tests/test_cli_compliance.py:47` 的 `assert result.ok` 其实一直在挡，只是没人把它接到流水线上。

现在 `.github/workflows/ci.yml` 在 `Test` 之前加了一步：

```yaml
- name: Compliance self-check
  run: python -m intranet_inspection.cli compliance check
```

接在 pytest **之前**是有意的：yaml 或映射被改坏时，先看到一句「哪个条款缺、哪条规则没映射」，
比在一堆 pytest 失败里翻更快。

---

## 七、给 B / C 的两句话

- **C**：请看一眼 `docs/a-m6-compliance-proposal.md`，三个问题在文末第五节。
  同意的话你改 yaml 我随后跟三处断言，矩阵立刻从 4/10 变 5/10。
- **B**：`alert/models.py` 的 `undetermined_reason` 现在是 re-export，
  从 `intranet_inspection.alert.models` 或 `intranet_inspection.models` 导入都能用，
  你那边不用改。但**别在新代码里再写一份判据** —— 那正是这次两个数对不上的根因。
