# 合并说明：B 的 v3.1 → 我方主干

维护人：A（架构与核心引擎）　日期：2026-11-13　提交：`39eb986`

---

## 一、结论

| 项 | 数值 |
|---|---|
| 合并前（我方 main） | 591 passed |
| 合并前（B 的 v3.1 独立跑） | 690 passed |
| **合并后** | **712 passed**，23 秒 |
| 冲突文件 | 1 个（`rules/builtin.yaml`），2 处，均为注释差异 |
| `tools/verify_rules.py` | 12 条规则全 `[ok]` |
| `tools/check_tests_unique.py` | 632 个用例定义，无重名 |

校验口径：`.venv` 内 `pytest -q`，`--basetemp` 指向 `var/` 下的独立目录
（默认的临时目录会被本机的批量删除保护拦掉，与代码无关）。

**这次不是"重做一遍"。** B 的包以我 `5a8df9e`（576 passed）为基线，所以三方合并的
共同祖先是那次提交：我方取 `main`（`1080733` + `73764ec`），对方取他的 v3.1。
冲突因此只剩一处 —— 如果按"两个分叉各自重写"的方式合，会有十几处假冲突。

---

## 二、合进来的东西（全部来自 B）

- **5 个新 checker**：`fs_meta`（suid / perm）、`account_audit`、`config_audit`、`cron_scan`
  → 12 条规则全部有实现，`unimplemented` 从 5 归零。这是本次合并最大的收益：
  在此之前，报告上「未实现」和「没问题」只差一行字。
- **`registry.py` 别名机制**：`aliases` / `canonical` / `has`，`ids()` 不返回别名。
- **`reader/`**：非 POSIX 平台权限位返回"未知"（Windows 上 `st_mode` 是合成值，
  以前 `perm_scan` 会把每个文件都判成"全部可写"）；快照清单 v2 的 `mode`；
  `SnapshotFileMissing`；覆盖行路径统一正斜杠。
- **`preprocess/pipeline.py`**：`coverage.lines` 累加（以前恒为 0，报告里的
  "读到 4412 行"其实一直是 0）。
- **`log_rules.py`**：`threshold` 求值修复 + `group_by` 别名（`ip → src_ip`）。
- **`tools/`** 三个自检脚本。
- **`.gitattributes`**：`* text=auto eol=lf`，把 CRLF 问题从"每次提交都要看一眼"
  变成"不可能发生"。

---

## 三、冲突裁定（2 处）

两处都在 `rules/builtin.yaml`，且**取值本来就一致**（都按我 `1080733` 的口径改过），
差异只是注释：

| 位置 | 裁定 |
|---|---|
| `world_writable_sensitive.max_mode` | 取 `"0o755"` + 保留 B 的 5 行注释（为什么必须带引号） |
| `cron_suspicious` 的 wget 模式 | 取 `wget\s+.*\|\s*(ba)?sh` + 保留行尾注释（`.*` 不能再跟 `-O -`） |

没有需要仲裁的语义分歧。

---

## 四、合并时发现并修掉的四个问题

### 1. 14 个用例被同名覆盖，`591` 这个数字一直是虚的

`tests/test_engine_checkpoint.py` 里 inode 与 prune 两段各多了一份**完全相同**的拷贝
（我 11-12 追加时同一段 heredoc 执行了两次）。Python 里后定义覆盖前定义，
pytest 只收集后一份 —— 也就是说有 7 条用例从来没跑过，而 `591 passed` 看起来一切正常。

`tools/check_tests_unique.py` 一跑就现形。已删重复段，现在 632 个定义无重名。

**教训**：`passed` 的数字只有在"用例定义不重名"的前提下才可信。这个检查已经进 CI。

### 2. `expect_hits` 是"写了没人读"的死键

字段是我 11-12 加的，当时只做了"解析 + 校验 + 存进 `RuleDef`"，**没有任何消费者**。
一个没人读的字段比没有更糟：它让人以为自检已经钉住了结论。

现在 `tools/verify_rules.py` 拿它当断言用：

```python
expect = rule.get("expect_hits")
if expect is not None and len(findings) != expect:
    mark = "[!!]"; bad += 1
```

- 不符 → `[!!]` + 非零退出
- **声明了期望值但样本缺失也判失败** —— 否则断言永不执行，等于没写

按 B 的实测填了日志类 6 条：`ssh_brute_force` 1、`ssh_root_login` 1、`sudo_failure` 0、
`web_scan_detect` 1、`web_injection` 1、`web_login_bruteforce` 1。

**文件 / 配置类 6 条刻意不填**，理由和 B 一致但更具体：

- 它们的输入是靶场目录，不是逐字节固定的 fixture
- Windows 上 `mode` 恒未知，`world_writable_sensitive` 只出一条 INFO
- `file_integrity` 的 0 尤其不能填：**没配基线时它也是 0 条**，与"文件确实没被改"
  外观完全相同。要守它应该断言「有基线时命中数 = 基线差异数」，不是 `expect_hits`

把这些 0 写进去，等于把"样本没准备"固化成"永远应该没结果"。

### 3. `level` 被静默丢弃（回答 B 的 §4.17.4）

B 的观察是对的，这里补上现状与处理：

引擎注入参数时按 dataclass 字段过滤，6 个文件 / 配置类 checker 没有 `level` 字段，
于是「站点把某条规则从 high 改成 low」→ 配置改成功、行为不变、也不报错。

**这一轮我做的**：让它出声，而不是假装支持。

- `RuleDef` 新增 `level_declared`：区分"默认 medium"和"用户特意写了 medium"
- 引擎在 `level_declared=True` 且 checker 不吃 `level` 时告警一次：
  「配了 level=…，但 checker 的等级由代码决定，这条配置不会生效」
- 没配过 level 的规则不告警 —— 默认值不生效是设计，不是错误

**这一轮我不做的**：给 6 个 checker 加 `level` 字段并覆盖 `Finding` 等级。
理由有三条，都指向同一个地方：

1. 那是 B 的代码边界，你在 v3.1 里也倾向前者，我不在你的文件上抢改
2. `suid_scan` 一个 checker 出两种等级（SUID high / SGID medium），加了单一 `level`
   会把内部梯度压平 —— 要做得区分"这条规则的主等级"和"降级依据"，不是加一个字段的事
3. 在补齐之前，**告警已经能让人发现问题**；沉默才是真正的问题

**给 B 的实现口径**（你动手时按这个来，我会复核）：

- 6 个 params 加 `level: str | None = None`
- 构造 Finding 时 `p.level or <原有默认>`，**只覆盖该 checker 的主等级**，
  降级依据（SGID 比 SUID 低一档）用已有的内部逻辑相对推导，不要各自硬编码
- 加一条用例：`level: low` 时 SUID 结论确实是 low，且引擎不再告警

### 4. `RuleDef` 有两处"手抄字段重建"，漏一个字段就静默清零

`_apply_overrides` 与等保映射注入都是把 `RuleDef(...)` 的字段一个个抄一遍。
我加 `expect_hits` 时只改了构造点，这两处重建没跟上 —— 结果是：
**只要主配置里 override 过这条规则，或者它有等保映射，`expect_hits` 就变回 `None`**，
自检从"有断言"退回"没断言"，而且看不出是哪一步弄丢的。

两处都改成 `dataclasses.replace(rule, **changes)`。以后新增字段自动带上，
不用再记得同步三处构造点。

---

## 五、B 的 17 条待确认项：现状

| 编号 | 事项 | 状态 |
|---|---|---|
| 2 | 增量层 `start_line` 由谁维护 | 已闭环：缓存存 `last_offset + last_lineno`，Reader 从 `start_line` 编号 |
| 4 | `read_bytes` 入契约 | 已闭环：**A1，入契约 v1.1**，`FileReader` / `SnapshotReader` / `FakeReader` 三处实现 |
| 5 | `contract.md` 标题仍写 v0、版本粒度 +0.1 | 已闭环：标题已改 v1.2；§八 改为**结构性新增 +1、澄清 +0.1** |
| 6 | `tests/fixtures/README.md` 待补清单 | 已闭环：四项写明"静态样本 / 脚本现场造" |
| 7 | 契约 §二 `fields` 行 | 已闭环：按 `event-fields.md` 替换；`(?P<ip>)` 未动 |
| 8 | `format` 白名单 | 已闭环：取自 `PARSERS` 键，11 个格式全在内，写错直接 validation error |
| 10 | 基线位置与触发方式 | 已闭环：`var/baseline/baseline.json`，只由 `inspect baseline accept` 显式触发（带 `--dry-run` 与 JSONL 审计） |
| 11 | 指纹算法与 `Finding.host` | 已闭环：契约 v1.2 采用 `stable_token`，`host` 已进 `Finding` 与指纹 |
| 12 / 14 | `cli.py` 两处改动 | 已闭环：`checkers` 早已显式 `from . import checks`；`baseline` 子命令已注册 |
| 13 | `registry.py` 别名机制 | 已闭环：随本次合并落地 |
| 15 | wget 规则缺口 | 已闭环：`1080733` 修，本次合并保留 B 的注释 |
| 8.1.4.7 | 数据完整性未覆盖 | 已确认是 C 的有意口径，不是漏配 |

---

## 六、留给别人的两件事（不是我改得动的东西）

### 给 B

1. **`tools/check_compliance.py` 有一条误报**：它报
   「规则 `ssh_root_login` / `sudo_failure` 复用 `checker='log_pattern'` 却未写
   `params.rule_id`，产出的 Finding 会全部标成 checker 名」。
   引擎侧已经强制注入 `rule_id`（`engine/params.py`），`verify_rules` 也按同口径改过了，
   所以这条判断在当前链路上不成立。按"工具失真"处理，跟 `4.17.3` 第 3 条同一个病。
2. **`check_compliance.py` 我暂时没接进 CI**：它现在的 `[ERROR]` 里混着真实缺口
   （web 三条无映射、条款元数据缺 6 条）和上面那条误报，接进去会变成"天天红"。
   修掉误报、且 C 补齐映射之后我再接。

### 给 C

`tools/check_compliance.py` 报了两个真实缺口，都属 `rules/compliance.yaml`：

- `web_scan_detect` / `web_injection` / `web_login_bruteforce` **没有等保映射**
  → 报告里会落到「未映射条款的发现」区（这条路径是通的，不是丢数据）
- `clauses` 里只有 8.1.4.1–4，缺 8.1.4.5–10 的标题元数据 → 矩阵里显示为 `?`

这两条不影响巡检结论，但影响答辩时的矩阵完整性。

---

## 七、待办

| 项 | 负责人 | 说明 |
|---|---|---|
| 6 个 checker 吃 `level` | B | 见第四节第 3 条，口径已给 |
| `check_compliance.py` 误报 | B | 引擎已注入 `rule_id`，工具该按同口径过滤 |
| web 三条等保映射 + 6 条条款元数据 | C | 见第六节 |
| M5 `SnapshotReader` | A | `read_bytes` 已在契约里，`track_source` 结论是"不进契约、按 AttributeError 降级"（B 已在 `iter_events` 实现降级） |
| 报告层接 `checkpoints` | A / C | `RunResult.checkpoints` 与 `resume_lines()` 已就绪。C 的样例报告 0.6 节已消费（当前是 `completed` 那一支），`pending` / `resumed` 两支待确认 |
| GitHub PAT 重签 | A | 旧 token 曾在对话中明文出现，需撤销重建 |
