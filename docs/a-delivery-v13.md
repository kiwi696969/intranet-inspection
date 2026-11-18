# A · v1.3 收口：三件欠账 + 两处被"注入"照出来的真问题

| 项目 | 内容 |
|---|---|
| 日期 | 2026-11-15 |
| 基线 | `integrated-v12`（`axMkOVlOUhRE`，735462 B / 194 条目 / md5 `f2da8ed0…`，下载回读一致） |
| 结论 | **1047 passed**（原 1031 + xfailed 归零 + 新增 15 条）；验收脚本 **6 项全 PASS**；948 个用例定义无重名 |
| 变更面 | `engine/runner.py`（3 处注入）、`config/schema.py`（1 个新字段）、`docs/contract.md`（v1.2 → v1.3）、`config/example.yaml`（注释纠错）、`scripts/demo_site.py`（2 处口径）、`scripts/acceptance.py`（数字口径）、5 个测试文件 |

这一轮只做"欠账清单"上的事，没有新功能。但**把欠账补完之后，两个一直被掩盖的问题立刻显形**（第二节）—— 这正是它们拖了三轮的原因：不补，就永远看不见。

---

## 一、三件欠账，逐条闭环

### 1.1 `Finding.host` 恒 `localhost` → 已注入

**改法**：`_collect_findings()` 汇总点统一 `replace(finding, host=self._host)`。

**为什么在汇总点而不是每个 checker**：host 进指纹（`rule_id|host|subject|stable_token`），只要有一个 checker 忘了填，多主机归集时就会与别的机器撞指纹 —— 那是**漏报**，且只在多主机环境显形。汇总点覆盖是结构性的：漏填也不可能漏。

**为什么无条件覆盖**（而不是"仅当为 localhost 时覆盖"）：契约 §二写的是"checker 不填"，那它填任何值都属于越界。猜哪个值可信，比统一改写更容易出错。

**实测**（demo 靶场，配置 `targets.host: demo-host`）：

```
hosts Counter({'demo-host': 14})     # 14 条结论，无一 localhost
```

三轮以来第一次，邮件主题、syslog 报文、报告「受检主机」列不再是 `localhost`。

### 1.2 `extras["baseline_path"]` 未注入 → 已注入，并新增 `targets.baseline_file`

**这一步不是"加一行赋值"能收口的**：基线文件在哪，原先没有任何确定来源。

| 配置 | 行为 |
|---|---|
| `targets.baseline_file: /abs/.../baseline.json` | 用它；**配了就不再回落**（配错时宁可明说，也不要"看起来没配"） |
| 未配置 | `<配置目录>/var/baseline/baseline.json` → `../var/baseline/baseline.json` 探测 |
| 都没找到 | 记 warning，明写"本轮对「文件是否被修改」**没有结论**" |

三个细节值得单独说：

1. **默认值只能有一个来源。** 第一候选与 `inspect baseline accept` 的 `DEFAULT_BASELINE` 是同一个约定。两边分叉的典型症状就是"基线明明建了，完整性检查还是 0 条"。
2. **用 `os.path.isfile` 而不是 `self.reader.exists`。** 基线是**执行机的数据文件**，不是被巡检主机的文件：带 `root` 的 `FileReader` 会去靶场目录里找，`SnapshotReader` 会去清单里找 —— 而回放恰恰要用真机建的那份基线。用 reader 判断，两种 Reader 都错。
3. **候选路径要 `normpath`。** 否则注入的是 `config/../var/baseline/baseline.json`，与 `accept` 打印的路径不同形，排查时两个人对不上同一个文件。

**找不到时的那条 warning 是本项的重点**，不是附赠品。`file_integrity` 的 `0 条` 有三种来源：真没差异 / 没基线 / 基线路径没传进来。前两种在报告上完全同形（契约 §5.4 的沉默型缺陷）。引擎的职责是**把第三种消灭掉**；只做注入不做声明，等于把沉默从 checker 挪到引擎。

### 1.3 `docs/contract.md` 停 v1.2 → 升 v1.3

补齐三项（**只增不改**，v1.2 的实现不改一行也能跑）：

- `Evidence.raw_lines_total` / `raw_lines_shown`，连同"`None` ≠ `0`""不许拿 `len()` 冒充总数""两个计数不进指纹"三条硬口径
- `Finding.host` 的产出方从 `checker` 改为 **引擎注入**
- `FINGERPRINT_ALGO = 3`，并写清"只给引擎状态库用，C 的告警去重库不读它、不要当清库开关"
- 新增 §5.8：`targets.baseline_file` 的三个行为分支与三条理由

**各 checker 的分母口径也写进契约了**（B 在 4.23 定的：`cron_scan` 取文件行数、`config_audit` 取指令行数、`passwd_audit` 取证据来源文件的行数、`evidence_from_events` 取命中事件数）。理由：同一个 `total` 对不同 checker 意思不同，混用会让报告的数字自相矛盾 —— 这类"口径"只有写下来才不会各自漂。

### 1.4 顺带：`is_replay` 隔离（那条 `xfail(strict)` 已转真通过）

在增量复用分支前加：回放态一律实算。`test_snapshot_incremental.py` 里那条 `xfail(strict=True)` 按约定**删掉了标记**，并保留一段历史注释说明"这个标记曾经在锁什么" —— 让"已知缺口被修好"这个动作本身留痕。

### 1.5 顺带：`test_cli.py` 两条 `dry_run` 用例，第三次才修对

前两轮我说"根因是 `--fail-on-high` 默认 True 撞上本机 30 条真实高危"，这次终于动手。修完发现**光加 `--no-fail-on-high` 不够**，还得把输入换成夹具：

```
原来的写法：runner.invoke(app, ["run"])        # 跑 config/example.yaml，扫真实 /etc
修完第一版：runner.invoke(app, ["run", "--no-fail-on-high"])   # 仍然扫真实 /etc
```

第二版能过，但**它是碰巧过的**：这台机器上恰好没有"会出高危"的东西。换成一台真有毒的机器，`suid_unexpected` 照样能刷出一堆。所以最终改成"只启用 `uid_zero_account` 一条 + `passwd_path` 指向夹具"，把断言收回到它真正要证明的那一件事。

同时补两条守**退出码语义**的用例（用同一套夹具，不依赖本机）：

- `test_run_fail_on_high_returns_1_when_high_found`：有 UID 0 → exit 1；同一站点加 `--no-fail-on-high` → exit 0
- `test_run_returns_0_when_nothing_high`：没有高危 → exit 0

**工具退出码 1 有两种含义**（跑挂了 / 发现了高危），C 提过现场会误读。现在两种都有用例钉住。

---

## 二、补完注入，两处一直藏着的问题立刻显形

这一节是这轮真正的价值。它们不是新 bug —— 是**被 `0 条` 遮住的旧 bug**。

### 2.1 🔴 基线的键口径分裂：5 个文件刷出 10 条假告警

注入 `baseline_path` 后第一次真跑靶场，`file_integrity` 报 **10 条**：

```
high   基线中的文件已消失：target/etc/passwd
medium 基线外新增文件：/abs/.../var/demo/target/etc/passwd
      ↑ 同一个文件，同时被判"消失"和"新增"
```

根因：基线里存的是 `target/etc/passwd`（`demo_site` 用 `FileReader(root=DEMO)` + 相对 roots 建的），而运行时 `baseline_paths` 是绝对路径。**同一个键空间的两侧写法不一致**，于是互相找不到 —— 5 个文件 × 2 = 10 条。

修法（demo 侧）：建基线时用与 `baseline_paths` **完全相同的绝对路径**。修完是干净的 3 条：修改 high / 删除 high / 新增 medium，正好对应靶场那三处变更。

**这条要请 B 看一眼**：`build_baseline` 的键口径是"传入 roots 的原样"，`diff_baseline` 的查询口径是"配置里的原样"。两者由不同的人在不同的地方给，中间没有任何校验。建议在契约层钉一句"两侧必须同源"，或让 checker 做一次归一化（`normpath` + 同基准）。**我不动 checker** —— 那是 B 的代码边界。

这也是为什么这条拖到现在：**注入之前它一直显示 0 条**，报告上"关键文件完整性：无异常"，看着比谁都干净。

### 2.2 🟡 回放的"扫描根"没被采集：真机 14 / 回放 15

回放一致性验收报 `真机 14 条 / 回放 15 条`，多出来的那条是：

```
suid_unexpected  suid_scan:1 个扫描根    ← 「权限位不可信，本轮未判定」
```

真机 `suid_scan` 的 roots 是 `target/etc` 这个**目录**，而快照只采"配置里写到的路径"（v3 只记被请求的目录，不级联父目录）。`baseline_paths` 里列的是 `{target}/passwd` 这些**文件**，目录本身没进清单 → 回放时这个根查不到 `stat` → 多一条"未能判定"。

修法（demo 配置）：`baseline_paths` 里补上 `{target}` 目录项。修完 **14 / 14 指纹逐条一致**。

这条与 C 11-14 说的"回放多一条 INFO 是正常的"是同一个现象，但结论要更精确：**多出来的那一条不是"平台差异"，而是"采集范围没覆盖到被扫的根"**。前者无法消除，后者可以 —— 而验收要求"逐条指纹一致"，就必须消除后者。

---

## 三、数字变化：11 → 14（不是回归）

| 版本 | 端到端告警 | 说明 |
|---|---|---|
| v12 及之前 | 11 条（8/2/1） | `file_integrity` 恒 0 条 —— 靶场那三处变更**一条都报不出来** |
| 本轮起 | **14 条（10/3/1）** | 三处变更各出一条：改 high / 删 high / 增 medium |

验收脚本里的期望值已同步（并留了历史注释）。**B 的文档里 `11 条（8/2/1）` 那几处要一起改** —— `docs/m8-acceptance.md`、`B-交付说明（集成v12）` 的对照表。改之前建议先看一眼上面的表，别当成"修坏了"。

---

## 四、两件要拍的板，我的结论

### 4.1 `run` 与 `report` 收敛 —— **同意收敛，但只留一份实现**

当前两条命令都跑引擎，现场读起来是"跑一次不出报告、再跑一次才出"。C 提议给 `run` 加 `--report/--notify`，我同意，并要求：

> **`run` 必须复用 `cli_report.run_report()`（纯函数），不要在 `cli.py` 里另写一版。** 两份 `report` 注册会在同一个 typer app 上打架，而这类打架只在"装完之后"显形。

实现归 C（她写的 `run_report()`，她最清楚边界）。我这边不改 `cli.py`。

### 4.2 架构级"引擎先按规则筛行" —— **本期不做**

B 第三次提这个（解析占 91.9%，是唯一杠杆）。我的结论是**不做**，理由不是"风险"，是**算不过来**：

- 现状：10 万行 **1.42 s**（优化后），NFR-1 的门槛是 **60 s**，余量 42 倍
- 代价：要改 `engine ↔ preprocess` 的接口语义（"哪些源被哪些规则关心"要成为契约的一部分），并让 `events_by_source` 的惰性语义扩散到每个 checker
- 收益场景：只有"日志量级远超 10 万行、且大部分源不被任何规则使用"时才成立 —— 而后者在真实站点里是异常状态，配置校验本来就该提醒

**判断标准写在这里，将来条件变了可以翻案**：若某站点单轮超过 30 s（NFR 的一半），再回来做这个改动；那时"按源预筛"可以做成纯内部优化，不动契约。现在做，是把一个 42 倍余量的问题换成一次接口风险。

---

## 五、实测

```
$ python -m pytest -q
1047 passed in 14.92s

$ python tools/verify_rules.py     → 12 条全 [ok]
$ python tools/check_tests_unique.py → 948 个定义，无用例被同名覆盖
$ python scripts/acceptance.py
用例全绿        PASS   1047 passed
12 条规则装配    PASS   12 条规则产出结论
等保映射自检    PASS   12 / 12 映射、10 条款
端到端巡检      PASS   14 条（high 10 / medium 3 / low 1 / info 0）
回放一致性      PASS   真机 14 / 回放 14，指纹一致
打包复检        PASS   195 条目、编译产物 0 个
```

端到端实跑（demo 靶场）：

```
发现：high 10 / medium 3 / low 1 / info 0
file_integrity: 3 条（修改 high / 删除 high / 基线外新增 medium）
hosts: {'demo-host': 14}          ← 14 条全部注入，无一 localhost
```

---

## 六、留给下一轮的三件（都不是我的边界）

| # | 事项 | 归谁 |
|---|---|---|
| 1 | 基线键口径归一（相对 / 绝对两侧同源） | B（checker）或契约层再钉一句 |
| 2 | `m8-acceptance.md` 与交付说明里的 11 条 → 14 条 | B（文档） |
| 3 | `run --report/--notify` 收敛实现（复用 `run_report()`） | C |
