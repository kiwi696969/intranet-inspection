# M8 交付与验收

> 这份文档只回答三个问题：**验收怎么当场跑**、**演示怎么走**、**哪些地方我们知道但没做到**。
> 前两件是可执行命令（跑不通就是文档过期），第三件写全了才不会在答辩时被问住。

---

## 一、一条命令验收

```bash
python scripts/acceptance.py          # 六项全跑（含 pytest，约 30 秒）
python scripts/acceptance.py --quick  # 跳过 pytest，只跑其余五项（约 8 秒）
```

它做的事：真的去跑用例、跑 12 条规则装配、跑等保自检、造一次靶场出报告、比一次回放指纹、
打一次包 —— 六项里任何一项不通过，进程退出码就是 1，并点名是哪一项。

> ⚠️ **退出码 1 有两种含义，别混**：`inspect run` / `inspect report` 默认"发现高危就 exit 1"
> （给 cron 判活用，这是对的）；而验收脚本是因为"某一项检查没通过"才 exit 1。
> 所以验收里必须带 `--no-fail-on-high`，否则"发现了高危"会被误当成"验收失败"。
> 评审现场看到 exit 1，先看是脚本打的 `验收未通过：N 项失败`，还是工具打的告警。

**本机实测（2026-11-21，Windows 11 / Python 3.10.11 / NVMe）：**

```
检查项          结果   关键数字 / 失败原因
------------------------------------------------------------
用例全绿        PASS   1266 passed in 29.79s
12 条规则装配   PASS   12 条规则产出结论
等保映射自检    PASS   规则 12 条（启用 12 / 未启用 0）/ 映射 12 条 / 条款 10 个
端到端巡检      PASS   告警 14 条（high 10 / medium 3 / low 1 / info 0） 结论完整 否（2 项未判定）
回放一致性      PASS   真机 16 条 / 回放 16 条，指纹一致
打包复检        PASS   225 条目、编译产物 0 个

验收通过：6 项全部 PASS
```

> 一项 `xfailed` 是**故意留的**：`test_engine_replay_does_not_reuse_source_cache` 钉着
> "引擎的增量源缓存还没隔离回放态"这个已知缺口。A 接上后它会变 XPASS 并让 CI 红，
> 提醒删掉标记 —— 见 `docs/b-delivery.md` 4.28 ③。

---

## 二、验收原文 → 证据对照

| 里程碑 | 验收原文（摘要）| 证据 | 状态 |
|---|---|---|---|
| **M1** 框架与契约 | 接口契约冻结、三铁律 | `docs/contract.md`；`tests/test_models.py`、`test_reader_file.py` | 完成 |
| **M2** 配置解析与日志读取 | 配置能解析、日志能读 | `config/schema.py` + `tests/test_config_*.py`（5 个文件）；`reader/` + `tests/test_reader_*.py`（9 个文件） | 完成 |
| **M3** 预处理·哈希·状态缓存 | 一条构造的异常日志走完全链路并产出一条带分级的告警；改动过的文件报"内容修改"而非"新增" | `acceptance.py` 第 4 项（14 条带等级告警）；`test_diff_detects_modified` / `test_diff_detects_added_and_deleted` | 完成 |
| **M4** 多线程巡检引擎 | 并发跑多检查项、单任务卡死不拖垮整轮、每类任务耗时可见、不得 `readlines()` 全量载入 | `runner.py:284` ThreadPool；`:578` timeout + `blocked_tasks()`；`TaskResult.duration_ms`；`grep -rn readlines src/` 零命中 | 完成 |
| **M5** 证据链与快照回放 | 每条告警给出文件+行号+匹配片段+可复现命令；历史快照重放得一致结果 | 报告每条的 `Evidence`（`locations` / `raw_lines` / `reproduce`）；`acceptance.py` 第 5 项（真机 13 ↔ 回放 13，逐条指纹一致） | 完成 |
| **M6** 等保映射与集成 | 一条命令完成"读配置→增量→告警→报告"，产出 HTML 与合规矩阵 | `inspect report -c <cfg>` 一次产出 md + html + json（三份都带矩阵）；`acceptance.py` 第 3、4 项全 PASS；`run` / `report` 的抑制口径已统一（局限 4 闭环） | **已完成（11-21）**：C 已落 `compliance.yaml` 与 17 个文件（补丁 `PMXuVhHAWNnw`），矩阵 **5/11**；`run`/`report` 抑制口径已统一（局限 4 闭环）。**同时订正了一个存在 13 天的错误：三级控制点是 11 个（缺 `.8 数据保密性`），此前一律按 10 个在做** —— 所以是「5/11」而不是「5/10」，分母也修了 |
| **M7** 测试与性能 | 覆盖率达标、10 万行耗时可接受、24h 无内存增长 | 覆盖率 94%（CI 门槛 90）；10 万行端到端 1.8 s（NFR-1.1 余量 30 倍）；增量 8.83%（NFR-1.3）；峰值 283 MB / 226 MB（NFR-1.4）；400 轮折算 169 KB/24h（NFR-2.2）。全部复跑命令与判据见 `docs/a-delivery-m7.md` | **完成**（A 侧口径。**NFR-1.4 余量只有 17 MB**，峰值随行数线性涨，三条改法在文档 §5.3 等 B / C 定） |
| **M8** 交付与复盘 | 干净机器（无外网、无 Python）部署跑通 | 本文件第六节：`env -i PATH=/nonexistent` 下 `inspect version` 正常、六项自检 6/6、报告三格式；`acceptance.py` 六项全 PASS | **A 侧验真通过（11-21，本机）**；**卡一处**：离线包 glibc 下限 2.38（`__isoc23_*` 符号），Ubuntu 22.04 / RHEL 8 / 麒麟 V10 装不上，需在更老发行版上重建（见 6.3） |

---

## 三、5 分钟演示

前提：装好依赖（`pip install -e .`），在仓库根目录执行。

```bash
# ① 造一个可复现的靶场（含三处变更 + 一份示例快照 + 基线）
python scripts/demo_site.py --tamper --snapshot

# ② 一次跑完：巡检 → 告警 → 报告（md + html + json）
#  --fresh = 现场跑一轮；不带它默认回放状态库里的最近一轮快照
inspect report -c var/demo/config.yaml --dry-run --fresh
#   期望：告警 14 条（high 10 / medium 3 / low 1 / info 0）、结论完整 否（2 项未判定）

# ③ 再来一轮并**回放**它：新版默认就回放，不带 --fresh
inspect report -c var/demo/config.yaml --dry-run
#   期望：告警 0 条、抑制 14 条（冷静期内，问题仍在）

# ④ 看报告
#   var/demo/reports/report-<时间戳>.md / .html
#   重点看第 0.5 节（未能判定）、第 4 节（被抑制）、等保矩阵

# ④.5 两轮差异：证明"告警变 0"不等于"问题消失"
inspect diff -c var/demo/config.yaml
#   期望：新增 0 / 消失 0 / 等级变化 0 / 未判定 0 / 不变 14 —— 一条都没少

# ⑤ 回放：同一份快照 + 同一个 checker，结论逐条一致（指纹相同）
python scripts/acceptance.py --quick
#   第 5 项：真机 16 条 / 回放 16 条，指纹一致
```

演示时可以主动说的三句：

1. **"0 条"有四种原因**：数据源缺失、不可读、没有基线、确实干净 —— 报告里逐项写出是哪一种，
   不把"没查成"混进"没问题"（见报告 0.5 节）。
2. **抑制会留痕**：冷场里的问题照样列出，报告明写"抑制不等于没发生"。
3. **回放不是重新跑一遍**：快照固化了当时读到的字节，回放态会**主动放弃**增量缓存与哈希断点
   （`is_replay`），宁可慢，也不能把"没读"说成"没变"。

---

## 四、已知局限（写全，别藏着）

共 10 条：前 7 条是设计与格式的取舍，第 8 条是工具边界外，**第 9 条是判据待修订**（别把它说成"判不了"——`file_integrity` 一直在跑，缺的是「这条控制点算不算覆盖」的判据），**第 10 条是 M8 收口前必须解决的部署限制**。

| # | 局限 | 影响 | 为什么这样 | 谁负责 |
|---|---|---|---|---|
| 1 | ~~快照不存目录条目~~ **已解决，但有三条前提** | 要"回放能复核目录权限"，必须**同时**满足：①清单 v3（`kind=dir` 条目）②**POSIX 平台采集**（Windows 的 `st_mode` 是合成值，`_platform_mode()` 一律返 0，换清单版本也没用）③**配置里直接写那个目录**（只写文件路径或通配符不产生目录条目）。若配置只写文件，真机同样不判目录 → 两侧结论仍一致，属**配置选择**不是缺陷。v2 老快照仍退回"无法判定"（不会变坏）| 清单 v3 加了 `kind=dir` 条目（不存字节，只存 mode/mtime/inode）；`demo --snapshot` 已改为按配置路径采集，产物里能看到目录条目 | B（已闭环，附条件）|
| 2 | **只认 `\n` 换行** | 旧 Mac 风格（只有 `\r`）的日志会被当成 1 行 | 改热路径去兼容几乎不存在的格式不值；现在会**发警告**并给转换命令 | B（已按"出声"处理）|
| 3 | **断点复用信 `size+mtime`** | 巡检中断窗口内被改、又保留了 size/mtime（`cp -p`）会漏报 | 续检的固有代价；关掉 `resume` 可规避 | B（用例已钉住，`docs/b-delivery.md` 4.32）|
| 4 | ~~`run` 与 `report` 两个入口数对不上~~ **已解决（11-20）** | 以前同一轮 `run` 说「冷静期拦截 16」、`report` 说「抑制 14 + 未判定 2」，读者会以为哪个错了；现在 `run` 也写成「16 条（告警 14 / 未判定 2）」 | 差的正是 INFO 级未判定条目：引擎层按 `len(suppressed)` 计数，告警层只算真有结论的告警。判据已下沉到 `models.undetermined_reason`，引擎与告警层共用一份；`tests/test_cli_suppressed_parity.py` 钉住跨入口一致 | A（已闭环）|
| 5 | ~~`Finding.host` 恒 `localhost`~~ **已解决（11-15）** | 以前多主机部署会互相吞告警；现在 demo 16 条结论的 host 集合 = `{'demo-host'}` | A 已注入 `targets.host` | A（已闭环）|
| 6 | ~~`extras["baseline_path"]` 未注入~~ **已解决（11-15）** | 以前配了基线的站点恒 0 条；现在 demo 从 11 条变 14 条，`selfcheck` 能验"完整性三态各 1 条" | A 补了 `_resolve_baseline_path()` + `baseline_file` 配置项 | A（已闭环）|
| 7 | **解析占 92% 耗时** | 10 万行分段 2863 ms（Windows）/ 1318 ms（Ubuntu），解析段 2604 / 1217 ms；引擎端到端 1755 / 1472 ms。分段之和大于端到端是正常的：③ 内部又读又解码了一遍 | 已做过两轮优化（−27%）；再往前要"引擎先按规则筛行"，属接口改动。**峰值内存也在这条线上**：283 MB（10 万行）→ 525 MB（20 万行），根因是 `Event.fields` 预填 12 键（契约换确定性），三条改法见 `docs/a-delivery-m7.md` §5.3 | A 决策 / B 实现 |
| 8 | **等保 8.1.4.5/6/8/9/10/11 未覆盖（6 条）** | 合规矩阵 **5/11** | 属工具边界外（要杀软 API / TPM / CMDB / 取证工具 / 数据分级台账），已逐条登记原因与下一步。**分母是 11 不是 10**：11-21 才订正 `.8 数据保密性` 整条缺失、此后整体错位一格 | C |
| 9 | ~~等保 8.1.4.7（数据完整性）未覆盖~~ **已解决（11-21 挂上）** | 原先卡两处，其中②（`extras["baseline_path"]` 未注入）已在 11-15 修掉，`file_integrity` 现在能出真结论（demo 3 条：改/删 high、增 medium）。剩下的只是「要不要挂 8.1.4.7」的判据问题：原定论把标准里的「重要数据」窄化成「业务数据」，标准原文并无此限定 | A 已提修订方案 `docs/a-m6-compliance-proposal.md`：应挂 `8.1.4.7`（覆盖 4/10 → 5/10），并在报告写明取证范围只到 `baseline_paths` 实际登记的路径 | C（落 `compliance.yaml`）/ A（跟着改三处断言与渲染）|
| 10 | **离线包只支持 glibc ≥ 2.38** | Ubuntu 22.04（2.35）、RHEL 8（2.28）、CentOS 7（2.17）、麒麟 V10 / 统信 UOS 全部装不上，启动即 `GLIBC_2.38 not found`；目前只有 Ubuntu 24.04 / Debian 13 及更新的发行版能跑 | **12-28 已两跳重建到 2.17**（CentOS 7 基座自编译共享库 Python，见 `docs/m8-offline-deploy.md §8.2`）；覆盖文档列出的全部发行版（含 CentOS 7 / RHEL 7），仅 glibc < 2.17 的 EOL 系统例外。原判：不是 PyInstaller 的选择，是构建机太新：Ubuntu 24.04 的 gcc 把 `strtol` 一族重定向到 glibc 2.38 才引入的 `__isoc23_*` 符号，而 `libpython3.12.so` 必须随包、它自己也带这批符号 —— "删副本让目标机用自己的库"这条路不通（最小镜像里连 `libexpat` 都没有）。**唯一正解是换构建机** | B（构建）：在**目标机里最老的发行版**上跑同一个 `build_offline.py`，脚本不用改；A（验收）：重建后重跑第六节的 `env -i` 验真 |

---

## 五、复盘

### 做对了什么

1. **每个"顺手做的兼容"都配了用例** —— UTF-16、隐式目录、路径分隔符、glob 语义，
   全是先写用例发现红、再改实现。反过来（先改再看有没有红）一定会漏。
2. **红了的用例不删、改成断言"为什么红"** —— `xfail(strict=True)` 钉住 A 侧缺口，
   对方修好后 CI 会红提醒删标记。已知缺口不会安静地变成"以为已修好"。
3. **"报告好看"和"结论有依据"分开验证** —— 端到端只证明流程通；逐条指纹一致才证明结论对。
   后者抓出了 4 个"读到了但读错了"的缺陷（回放没读快照、cron 目录被跳过、哈希断点复用、UTF-16 乱码）。

### 踩过的坑（都是真的）

| 坑 | 教训 |
|---|---|
| `file_integrity` 里 `diff.touched` 那段被整段写了两遍，900 多条用例全绿没发现 | **新增分支必须同步加用例**；`grep -rn touched tests/` 零命中就是信号 |
| `SnapshotReader` 没有 `expand_sources`，回放里完整性检查直接 `AttributeError`，被引擎当"单任务失败"接住 | **"任务失败"和"没有发现"在报告上长得一样**，必须让失败可见 |
| `build_fields` 对自己刚拼的 dict 跑整套校验，占解析 30% 耗时 | 通用校验是给**外来**数据的；自造数据做同样的事只是浪费 |
| 打包把 `build/lib/**` 收进去，每个 `.py` 出现两次（173→249 条目） | **打包后必须核对条目数**，不是"跑成功就行" |
| `cat >> file <<'PY'` 的 heredoc 会重复执行，测试函数被写两遍 | 追加后**立刻**跑 `tools/check_tests_unique.py` |

### 如果重来

- 一开始就把 `scripts/acceptance.py` 写出来，而不是最后补 —— 它会立刻暴露"哪一项其实没人验证过"。
- 契约里的可选字段（`raw_lines_total`）不要等到合并时才发现两棵树各自实现过一遍。

---

## 六、M8 验收项验真：无 Python、无外网的机器上装一遍

M8 的验收原文只有一句：**干净机器（无外网、无 Python）部署跑通**。
下面这轮不是"构建脚本自说自话"，是**把打好的 zip 解到另一个目录、清空环境变量、再装一遍**。

### 6.1 怎么跑的

```bash
# 构建（在 WSL Ubuntu 24.04 / Python 3.12.3 / PyInstaller 6.22.3）
python scripts/build_offline.py          # 冻结 22.8 s → 装配 → 换路径自证 → 出 zip

# 验真（不是构建脚本做的，手工重来一遍）
cd ~/clean-verify && unzip -q dist/intranet-inspection-0.1.0-linux-x86_64.zip
cd intranet-inspection-0.1.0-linux-x86_64
env -i PATH=/usr/bin:/bin HOME=$HOME sh deploy/install.sh   # ① 清空环境安装
env -i PATH=/nonexistent ./bin/inspect version              # ② PATH 里没有 python 也能跑
env -i PATH=/usr/bin:/bin ./bin/inspect selfcheck           # ③ 六项自检
```

`env -i` 是关键：不清环境的话，`PYTHONPATH`、`PYTHONHOME`、venv 的 `activate`
只要有一个还在，冻结包"跑得起来"就证明不了它不依赖本机 Python。

### 6.2 实测

| 项 | 结果 |
|---|---|
| 包体积 | **76 个文件 / 36 MB**（zip 17.0 MB，md5 `13dac835…`）|
| 安装位置 | `~/clean-verify/…`（与构建路径 `/mnt/c/…` 无关）|
| `env -i PATH=/nonexistent ./bin/inspect version` | **`inspect 0.1.0`，退出码 0** —— 不依赖本机 Python |
| 六项自检 | **6/6 PASS**（运行环境 / 规则装配 / 端到端 / 报告生成 / 回放一致 / 目录可写）|
| 自检端到端 | 11 条结论（high 7 / medium 3 / low 1），完整性三态各 1 条，host 全为 `selfcheck-host` |
| 回放一致 | 真机 11 ↔ 回放 11，指纹逐条一致 |
| 靶场一轮 | 14 条（high 10 / medium 3 / low 1 / info 0）|
| 报告 | md + html + json **三份同时产出**，html 24 KB |
| 基线路径 | 构建期 `@APP@` → 装机展开，完整性三态未变形（5 个文件没有刷成 12 条假告警）|

### 6.3 一个必须说清楚的硬限制：glibc ≥ 2.38

> **12-28 更新（两跳重建，下限 2.17）**：先 Debian 10 容器（`python:3.10-slim-buster`）到 2.28，再 CentOS 7 基座
> （`quay.io/pypa/manylinux2014_x86_64` + 自编译 `--enable-shared` CPython 3.10.12 / OpenSSL 1.1.1k）到 **2.17**：
> `selfcheck` 6/6、靶场 14 条（10/3/1）、zip **101 条目 / 21.3 MB / md5 `0579a5cad1167d9e422b3b53acf533b3`**；
> 命令与自证见 `docs/m8-offline-deploy.md §8.1 / §8.2`。文档列出的发行版全部可跑（含 CentOS 7 / RHEL 7）；
> 仅 glibc < 2.17 的 EOL 系统例外。以下 2.38 的符号分析保留作当轮记录。

`BUILD-INFO.txt` 写「glibc 下限 2.38」。这个数字是真的，但**它不是启动器的要求**：

```
bin/inspect                      → GLIBC_2.14
bin/_internal/libpython3.12.so   → GLIBC_2.38   ← 5 个 __isoc23_* 符号
bin/_internal/libcrypto.so.3     → GLIBC_2.38   ← __isoc23_strtol
bin/_internal/libexpat.so.1      → GLIBC_2.38   ← __isoc23_strtoul
bin/_internal/libreadline.so.8   → GLIBC_2.38   ← __isoc23_strtol
bin/_internal/libsqlite3.so.0    → GLIBC_2.38   ← fmod
```

**根因是一个函数族**：`__isoc23_strtol / strtoul / sscanf / wcstol` 是 glibc **2.38** 才引入的
C23 兼容符号。Ubuntu 24.04 的 gcc + 头文件会把 `strtol` 一族重定向到 `__isoc23_*`，
于是所有在这台机器上编译的库都带上了 2.38 的符号引用。

**这意味着什么**：

| 目标发行版 | glibc | 能不能跑 |
|---|---|---|
| Ubuntu 24.04 / Debian 13 | 2.39 / 2.41 | ✅ |
| Ubuntu 22.04 | 2.35 | ❌ `GLIBC_2.38 not found` |
| Ubuntu 20.04 | 2.31 | ❌ |
| RHEL 8 / Rocky 8 | 2.28 | ❌ |
| CentOS 7 | 2.17 | ❌ |
| 麒麟 V10 / 统信 UOS（多为 2.28–2.31）| — | ❌ |

**绕不过去的部分**：`libpython3.12.so` 必须随包（目标机没有 Python），它自己就带 `__isoc23_*`，
所以"删掉副本让目标机用自己的库"这条路不通 —— 而且这台最小镜像 `ldconfig -p` 里
`libexpat / libreadline / libsqlite3` 压根没装，删了更起不来。

**唯一正解**是换构建机：在**目标机里最老的那个发行版**上跑同一个 `build_offline.py`
（`debian:10` 容器、`centos:7` 容器、或一台真实的老机器）。脚本本身不用改，
它只负责冻结与装配，不负责决定下限。

> 本轮没做这一步，因为当前环境（WSL Ubuntu 24.04）没有 sudo 密码拿不到 root，
> 装不了 docker/debootstrap。**这是 M8 收口前的最后一个动作，不是可选项** ——
> 否则"无 Python 部署跑通"这句话只在 glibc ≥ 2.38 的机器上成立，而要部署的机器大概率不满足。

---

## 七、交付物（云盘）

| 文件 | 状态 | 说明 |
|---|---|---|
| `intranet-inspection-0.1.0-linux-x86_64.zip` | 已构建（12-28 重建，glibc 2.17） | 离线部署包：**101 条目 / 21.3 MB**，md5 `0579a5cad1167d9e422b3b53acf533b3`；**glibc ≥ 2.17**（CentOS 7 基座构建，见 §8.2 / `docs/m8-offline-deploy.md §8.2`；12-28 中间版 2.28 `4ec08667…` 与旧 2.38 `13dac835…` 均已被取代）|
| 源码包（`git archive`） | 待打 | 主干 `40cc3e2`，打包复检 **225 条目 / 0 编译产物** |
| `docs/` 全套 | 在库内 | 契约 v1.7、验收与复盘、答辩口述稿、离线部署、M4–M7 交付说明 |

> 上一版这里列的是 `integrated-v9`（190 条目）/ `C-M3M5-v7` 等历史包，已随主干前进作废，
> 不再列 —— 列着旧包比不列更容易让人拿错。云盘上的最终包以 M8 收口时上传的那一份为准。
