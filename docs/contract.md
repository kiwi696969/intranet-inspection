# 接口契约 v1.7


> 冻结日期：第 1 周（2026-11-10）
> 状态：**已冻结**。
> - **v1.1** 向后兼容增补：新增 `Reader.read_bytes`、`Finding.host`、字段键名对齐。
> - **v1.2** 向后兼容增补：指纹算法升级为 `stable_token`、新增 §5.5 `log_sources[].host`、
>   明确 `Severity` 保持四级（不引入 `critical`）、明确 checker 发现与未实现告警。
> - **v1.3** 向后兼容增补：`Evidence` 新增 `raw_lines_total` / `raw_lines_shown`，
>   报告可写「显示 5/37 行」；两者默认 `None`（未统计），旧数据与旧 checker 不受影响。
> - **v1.4** 向后兼容增补：新增 §5.8 `daemon` 配置节与 `inspect daemon` 命令（FR-1.2）；
>   指纹算法版本固化为常量 `models.FINGERPRINT_ALGO_VERSION` / `FINGERPRINT_SCHEME`，
>   并进 `RunResult.summary()` 与 `state show`（消费方据此判断要不要清旧指纹）。
>   不影响任何现有键的语义，B / C 的配置与代码无需改动 —— 所以是 `+0.1` 而不是 `v2`。
> - **v1.5** 向后兼容增补：新增 §5.9 `cache.snapshot_keep` 与 §5.10 **巡检结果快照**
>   （状态库表 `run_snapshot` + `engine/snapshot.py`）；`inspect report` 的默认语义
>   从「现场跑一轮再出报告」改为「回放最近一轮快照」，现场跑改成 `--fresh`。
>   配置键只加不改，旧配置文件可直接用；`report` 的语义变化是有意的（见 §5.10.3），
>   依赖旧行为的脚本需加 `--fresh`。
> - **v1.6** 向后兼容增补（三方成果合成一条主干后补齐记录）：
>   ① `Reader` 协议正式收录 `resolve_source` / `track_source`（原来靠鸭子类型，见 §三）；
>   ② 新增 §5.11 `targets.baseline_file` 与基线路径的**比对归一化**；
>   ③ 新增 §5.12 `inspect run --report` —— 一轮出报告，引擎只跑一次的硬约束；
>   ④ 新增 §5.13 `inspect diff`（FR-8.3）与 `AlertBundle.run_id` / `replay` 两个字段。
>   全部是加法：旧 Reader / 旧配置 / 旧调用方不改也能跑。
> - **v1.7** 向后兼容增补（M6 集成收口）：
>   ① 新增 §5.15「抑制只允许有一个数」—— `undetermined_reason` 下沉到 `models` 作为
>   **唯一判据**，`alert.models` 改为 re-export；
>   ② `RunResult.summary()` 新增 `suppressed_alerts` / `suppressed_undetermined`，
>   旧键 `suppressed` 语义不变；
>   ③ 终端与守护日志的「冷静期拦截」改为带拆分。
>   起因是实测同一轮 `run` 说 16、`report` 说「14 + 2」，两个数都对但会对不上账。

> 维护人：A（架构与核心引擎）

**这份文档不是说明文档，是硬约束。** B 和 C 在各自分支上按此并行开发，第 2 周开始不接受"接口对不上"作为延期理由。

---

## 一、三条铁律

### 铁律 1：Checker 内禁止直接读文件

```python
# 禁止
with open("/var/log/auth.log") as f: ...

# 必须
for lineno, line in ctx.reader.iter_lines("/var/log/auth.log"): ...
```

**理由**：快照回放的本质是"换一个数据源重放同一次巡检"。只要有一处绕过 `ctx.reader` 直接读磁盘，回放就会读到当下的真实文件而不是历史快照，结论全部失真。这一条同时是增量巡检能拦截文件指纹的唯一入口。

### 铁律 2：每条 Finding 必须带非空 evidence

没有证据的告警不允许产生。`Evidence` 不完整时，`Finding.__post_init__` 直接抛异常。

**理由**：可解释告警是这个系统相对同类工具的核心差异点，不能让它在实现阶段被降级成"日志里 print 一句话"。

### 铁律 3：对被巡检系统只读

除 SQLite 状态库、报告输出目录外，不写、不改、不删目标系统的任何内容。禁止在 checks 中出现 `os.chmod`、`shutil.rmtree`、`open(..., "w")` 等写操作。

---

## 二、数据模型

四个模型定义在 `src/intranet_inspection/models.py`，**改动需全员评审**。

### Event —— 标准化事件

| 字段 | 类型 | 说明 | 产出方 | 消费方 |
|---|---|---|---|---|
| `ts` | `datetime` | 统一为 UTC | B（preprocess） | 全部 checker |
| `source` | `str` | 日志源标识，如 `sshd` | B | checker |
| `host` | `str` | 主机名 | B | 关联分析 |
| `fields` | `dict` | 抽取字段。**键名以 `docs/event-fields.md` 为准**：核心 `user / src_ip / action / unit / message`（键必存在，缺值为 `None`），可选 `port / path / status / method / ua / user_valid / dst_ip`；`action` 取值受 12 值闭集约束 | B | checker |
| `raw` | `str` | 原始行文本 | B | **证据链** |
| `locator` | `str` | `file:line`，如 `/var/log/auth.log:1221` | B | **证据链** |

`raw` 与 `locator` 不可为空。C 做证据链时完全依赖这两个字段，B 在预处理阶段就必须原样保留。

### Finding —— 巡检发现 / 告警

| 字段 | 类型 | 说明 | 产出方 |
|---|---|---|---|
| `rule_id` | `str` | 规则唯一标识，与配置 `rules[].id` 对应 | checker |
| `level` | `Severity` | high / medium / low / info | checker |
| `title` | `str` | 一句话结论 | checker |
| `subject` | `str` | 目标对象（文件路径 / 账号 / 主机） | checker |
| `evidence` | `Evidence` | 证据链，必填 | checker |
| `host` | `str` | 归属主机，默认 `localhost`（v1.1 新增，多主机巡检必需） | checker |
| `compliance` | `list[str]` | 等保条款 ID，如 `["8.1.4.1"]` | 配置注入 |
| `fingerprint` | `str` | 去重指纹，属性自动计算 | 基类 |

**fingerprint 规则（v1.2 最终口径，v1.4 补版本号）**：

```
FINGERPRINT_SCHEME      = "sha256(rule_id|host|subject|stable_token)[:16]"
FINGERPRINT_ALGO_VERSION = 3      # 1: 含 summary（错） 2: +host 3: summary→stable_token
fingerprint = sha256(rule_id | host | subject | evidence.stable_token())[:16]
```

两个常量都在 `models.py` 里，**是唯一权威定义**。改动输入串必须同步改 `FINGERPRINT_SCHEME`
并给 `FINGERPRINT_ALGO_VERSION` 加一，否则消费方（C 的 `alert_state.json`、状态库
`finding_seen`）会拿旧指纹继续比对，把现存问题当成"已通知过"。

暴露位置：`RunResult.summary()["fingerprint_algo"]`、`StateStore.stats()["fingerprint_algo"]`、
`inspect state show`。**消费方只要版本号不一致就必须丢掉旧指纹**（宁愿重发一轮，
也不要静默漏发）；引擎自己在升级到新版算法时会输出一条提示说明"为什么告警又报了一遍"。

> 早期这个版本号只活在聊天记录里（B 在盘上找过 `FINGERPRINT_ALGO = 3`，两棵树里都不存在），
> 等于没有 —— 所以它的值现在必须有代码常量与用例盯着。

`stable_token()` 是"身份摘要"，与给人看的 `summary()` 严格分开：

| 进身份 | 不进身份 | 理由 |
|---|---|---|
| 去掉行号后的文件路径（排序、去重、分隔符归一） | `locator` 里的行号 / 行号区间 | 日志每天增长，行号必变 |
| `config_ref`（配置项路径） | `hash_diff` | 文件再被改一次就变 |
| `rule_id` / `host` / `subject` | `raw_lines` / `reproduce` | 含时间戳、端口、随机串 |

**位置信息禁止参与指纹计算。** 历史实现把 `evidence.summary()`（内含 `文件:行号`）算了进去，实测证明会导致去重完全失效：

```
同一主机、同一规则、同一攻击源
10-01 跑：/var/log/auth.log:1221  → 指纹 64701bc6da223e94
10-02 跑：/var/log/auth.log:1450  → 指纹 ee768a0843a82a7e   ← 变了
```

日志每天都在增长，行号每天都在变，于是同一问题每天都被当成新问题，冷静期形同虚设，运维第二天就会关掉告警。**位置属于"证据"，不属于"身份"**——它留在 `evidence.locations` 里供人查看，但不进指纹。

**为什么不能"只留 rule_id + subject"**：当 `subject` 是主机名或服务名时（如 `ssh_root_login`），
"root 从 IP A 登录"和"root 从 IP B 登录"会撞成同一条指纹 → 漏报。`stable_token` 保留
"去行号路径 + 配置项"这些**稳定且有区分度**的部分，两头都不得罪。

三条容易踩的坑（均有回归测试锁死）：`locations` **必须排序**（命中顺序随日志追加而变）、
**不能截断**（早期只取前 3 条，第 4 个文件变化被吞 → 漏报）、**分隔符必须归一**
（`C://a.log` 与 `C:/a.log` 是同一个文件；但大小写**不**归一，Linux 上大小写不同就是两个文件）。

### Evidence —— 证据链

| 字段 | 说明 |
|---|---|
| `raw_lines` | 命中的原始行，最多保留 5 行 |
| `locations` | `["/var/log/auth.log:1221", ...]` |
| `reproduce` | 一条可直接执行的复现命令，如 `grep -n "Failed password" /var/log/auth.log` |
| `hash_diff` | 哈希类发现专用：`"旧哈希 -> 新哈希"` |
| `config_ref` | 配置类发现专用：`"sshd_config:PermitRootLogin"` |

### Snapshot —— 巡检快照

**两个不同的东西，名字必须分清**（v1.5 补第二项）：

- **输入快照**（下表，`models.Snapshot`）：把"喂给引擎的原始材料"归档，用于事后重建实验条件（FR-8，B 负责）
- **结果快照**（§5.10，`engine/snapshot.py`）：把"引擎算出来的结论"归档，用于事后出报告（M5，A 负责）

两者都叫"快照"，但一个存**输入**、一个存**输出**，谁也不替代谁。下面这张表说的是输入快照。

| 字段 | 说明 |
|---|---|
| `id` | 快照 ID，建议 `YYYYMMDD-HHMMSS` |
| `created_at` | 生成时间 |
| `inputs` | 采集输入归档清单：原始日志切片、文件哈希基线、配置副本 |
| `config_digest` | 当次使用的配置哈希 |
| `tool_version` | 工具版本，回放时校验一致性 |

---

## 三、Reader 协议

定义在 `src/intranet_inspection/context.py`。

```python
class Reader(Protocol):
    def exists(self, path: str) -> bool: ...
    def stat(self, path: str) -> FileStat: ...
    def read_text(self, path: str, encoding: str | None = None) -> str: ...
    def read_bytes(self, path: str) -> bytes: ...          # v1.1 新增
    def iter_lines(self, path: str) -> Iterator[tuple[int, str]]: ...
    def glob(self, pattern: str) -> list[str]: ...

    # v1.6 收录：日志源解析与覆盖登记（原来只靠鸭子类型，见下）
    def resolve_source(self, source: LogSource) -> SourceCoverage: ...
    def track_source(self, source: LogSource) -> SourceCoverage: ...
```

**`read_bytes` 的语义（v1.1，采纳 B 的提案）：**

1. 返回**原始字节**，不做解码，不做换行归一化（`\r\n` 保持 `\r\n`，BOM 保留）
2. 压缩归档返回**解压后**的字节——要算的是内容哈希，压缩包哈希会因重新压缩而变
3. 实现方只读，与铁律 3 一致

为什么不能绕：哈希模块若直接 `Path.read_bytes()` 就绕开了 `ctx.reader`（违反铁律 1），快照回放时读到的是当下真实文件而非历史快照；若用 `read_text().encode()`，GBK/UTF-16 文件经编解码后字节已变，SHA-256 必然算错。

**`resolve_source` / `track_source` 为什么要写进协议（v1.6）：**

这两个方法以前不在协议里，但 `preprocess/pipeline.py` 直接调 `reader.track_source(source)` ——
**靠鸭子类型的巧合维持依赖**。后果不是"可能出错"，而是确定出错：任何新写的 Reader
（含测试替身）只要漏了它，就是 `AttributeError`，且炸在预处理深处。报错看起来像
「这个 Reader 坏了」，不像「协议缺一条」。B 于 2026-11-15 确认收录。

两者的分工是**先解析、再登记**：预处理要"先解析出路径、再决定怎么读"（W3C 要先读头部），
所以解析这一步必须能单独暴露，不能和"计入本轮 coverage"绑死。

**关于扩展参数**：`iter_lines` 允许以「仅关键字 + 默认值」的方式扩展参数（B 侧已有 `encoding` / `start_line` / `follow_rotation`），这种扩展不算破坏契约；改动既有参数顺序或语义才算。

两个实现：

- `FileReader` —— 读真实文件系统（B，第 2 周）
- `SnapshotReader` —— 读快照归档（B，第 5 周）

**checker 只依赖协议，不认识具体实现。** 这是回放能力的技术前提。

### Reader 的边界：只认本地文件系统

`FileReader` 的实现范围**仅限** `os` / `pathlib` 能直接访问的路径。

**禁止**在 `Reader` 内引入 SSH、SMB、HTTP 等任何远程协议或客户端库。三条理由：

1. **违背 C-3 单机可部署**——引入 `paramiko` 等于要求目标机开放 22 端口并让巡检器持有凭据，现场很可能拿不到授权
2. **违背 C-2 只读**——远程连接天然携带写入与命令执行能力，工具的攻击面被无谓放大
3. **破坏可测试性**——只有本地文件才能用 pytest 的 `tmp_path` 造 fixture，一旦依赖远程，单测就无法离线运行

多主机的日志归集由**部署环节**的 `rsync` 完成（见 `docs/lab.md` §3），巡检器看到的只是一个普通目录：

```
/opt/lab/logs/ubuntu/auth.log
/opt/lab/logs/metasploitable/auth.log
```

若将来确有远程采集需求，应作为独立于 `Reader` 的 `collector` 组件实现，**不属于本次交付范围**。

---

## 四、Checker 协议

```python
class Checker(Protocol):
    id: str                      # 与配置 rules[].id 一致
    requires: list[str]          # 需要的输入：["log:auth", "files:/etc"]
    def run(self, ctx: Context) -> list[Finding]: ...
```

注册方式（`src/intranet_inspection/registry.py`）：

```python
@register
class SshBruteForce:
    id = "ssh_brute_force"
    requires = ["log:auth"]
    def run(self, ctx): ...
```

`Context` 提供：`reader` / `config` / `cache` / `logger` / `dry_run`。

`dry_run` 默认 `True` —— 影子模式下只记录不发告警，这是内网灰度上线的安全开关。

---

## 五、配置与规则加载约定

### 5.1 规则定义独立成文件，主配置只放开关

**明确结论：规则文件路径写在主配置里，但规则内容不写。**

```
config/prod.yaml          ← 主配置：目标、引擎、开关、覆盖值
rules/builtin.yaml        ← 检测规则：id / level / checker / params
rules/compliance.yaml     ← 等保映射 + 条款元数据（C 独占维护）
```

主配置里只保留：

```yaml
rules:
  files:
    - ../rules/builtin.yaml
    - ../rules/compliance.yaml
  enabled: []        # 空 = 全部启用
  disabled: []       # 优先于 enabled
  overrides:         # 只覆盖 params 里的指定键
    ssh_brute_force:
      params:
        failed_attempts: 5
```

三条硬约定：

1. **加载顺序即优先级**：`files` 按声明顺序加载，同 `id` 的规则后者覆盖前者，**且必须记一条 `warning`**。否则规则被静默覆盖后排查极痛苦（改了没生效，找不到原因）。
2. **相对路径基准是配置文件所在目录**，不是进程 CWD。用户从任何目录启动，结果必须一致。
3. **`rules/` 目录本身要纳入哈希基线**。规则文件被改 = 检测逻辑被绕过，这是巡检工具自身的攻击面。

### 5.2 规则参数统一叫 `params`

不同 checker 需要的参数结构完全不同（阈值 / 基线路径 / 正则 / 目标清单），不要为它们各造一套顶层字段。统一塞进 `params`，由各 checker 在 `run()` 开头自行校验，缺参数就抛异常并指明缺哪个键。

**`params` 里的值必须全部可在主配置 `overrides` 中覆盖，不需要改代码。**

### 5.3 日志路径用 `candidates`，不写死单一路径

不同发行版的日志文件名不同，这是部署时最常见的现场问题：

| 系统 | 认证日志 | 系统日志 |
|---|---|---|
| Debian / Ubuntu | `/var/log/auth.log` | `/var/log/syslog` |
| RHEL / CentOS / 麒麟 / 统信 | `/var/log/secure` | `/var/log/messages` |

所以 `log_sources` 用列表按序探测，取第一个存在的：

```yaml
log_sources:
  - name: auth
    format: syslog
    candidates: [/var/log/auth.log, /var/log/secure]
    optional: false
```

**语义必须定死：**

- 顺序取第一个 `reader.exists()` 为真的候选；找到即停止，不再看后面的
- 全部不存在且 `optional: false` → 产出一条 `data_source_missing`（info 级），**不中断本轮**
- 全部不存在且 `optional: true` → 静默跳过（例：站点没装 nginx，没有 access.log 属正常）
- 规则只通过 `params.source: auth` 引用逻辑名，**永远不出现真实路径**

### 5.4 报告必须显式输出「数据源覆盖情况」

这条不是格式要求，是安全要求。

**读不到的日志，和读到但没有发现问题的日志，在报告里必须一眼可区分。** 否则「本次 0 条高危」会被读成「系统很安全」，而真相可能是 auth.log 根本没读到。

报告固定包含一节：

```
数据源覆盖：auth ✓ /var/log/auth.log 4412 行
           nginx_access ✗ 未找到（optional，跳过）
           syslog ✓ /var/log/syslog 18203 行
```

### 5.5 多主机归集：`log_sources[].host` 与 `Event.host` 的取值链

归集多台机器的日志到一个目录时，`Event.host` 必须有确定来源。优先级**定死**为：

```
日志行内的 host（syslog / JSON 自带）  >  log_sources[].host（配置补）  >  "localhost"
```

**配置不能覆盖行内值。** syslog 行里的主机名是最可靠的一手信息；Web 访问日志、auditd 日志行内没有主机名，才用配置补；两者都没有才是 `localhost`。反过来让配置优先，会导致"归集目录名写错时真实主机名被悄悄改掉"——错误被掩盖，事后无法追溯是哪台机器出的问题。

配套要求：

- `log_sources[].host` 是**可选**字段，缺省即 `localhost`；同名的两个逻辑源可以靠 `host` 区分（`web-01` / `web-02`）。
- `Finding.host` 由产出该 Finding 的 `ctx` 决定，写入指纹（见 §二），这样两台机器上的同类问题不会被去重合并掉。

### 5.6 `Severity` 保持四级，不引入 `critical`

`high / medium / low / info` 是契约层枚举，**v1.2 明确不再新增级别**。

理由：等级是报告分级、告警通道路由、去重冷静期、等保映射四处的公共输入，加一级要同时改四处的取值表；而"失败后成功登录"这类更需要被看见的情况，用 `high` + **标题与 detail 里显式标注**表达，信息不丢。

```yaml
# 需要更强表达时，改标题而不是加级别
title: "SSH 暴力破解（失败后成功登录）"
```

C 的 `severity.py` 只做"规则 → 等级"的策略覆盖，**不要**另建一套 `Severity` 枚举；请 `from .models import Severity`。

### 5.7 Checker 发现与"未实现"告警

- `checks/` 包被 import 时自动发现全部 `@register` 的 checker（`checks/__init__.py` 用 `pkgutil` 遍历）。
  空 `__init__.py` **不行**——那样 `inspect checkers` 永远显示"暂无检查项"，而引擎按 `rules[].checker` 取类时会 `KeyError`。
- 规则引用的 `checker` **未注册**时，配置校验必须给出一条 **warning**（不是 error）：
  M4/M5 期间规则清单先于实现落地是正常节奏，但"这条规则现在跑不了"必须让人看见。
  未启用的规则不提醒，它们本来就不执行。

---

### 5.8 `daemon` 配置节（v1.4 新增，可选）

守护模式（FR-1.2）的调度参数单独成节，**不进 `engine`**：`engine` 描述"这一轮怎么跑"，
`daemon` 描述"多久跑一轮"。混在一起会让"改并发"和"改周期"看起来是同一类改动。

```yaml
daemon:
  interval: 300        # 秒，> 0。命令行 --interval 300 / 30s / 5m / 2h 可临时覆盖
  max_failures: 5      # 连续失败几轮后退出（退出码 3）
  run_on_start: true   # 启动立即跑一轮
```

三条语义是契约级的，改之前要通知全员：

1. **周期从本轮开始计时**，不是从本轮结束。一轮 4 分钟、周期 5 分钟时，
   实际就是 5 分钟一次；从结束再睡 5 分钟会变成 9 分钟一次。
2. 单轮耗时超过周期时**不等待、立即开下一轮**，并输出一行提示 —— 实际周期
   等于单轮耗时这件事必须说出来。
3. 退出码与 `run` 不同：`0` 正常停止、`3` 连续失败到上限、`130` 被强制中断。
   **"有高危"不进守护进程的退出码** —— 按 1 退出会被 systemd 反复重启。

---

### 5.9 `cache.snapshot_keep`（v1.5 新增，可选）

```yaml
cache:
  db_path: ../var/inspect.db
  snapshot_keep: 50     # 保留最近几轮的巡检结果快照；0 = 不清理
```

每轮结束自动裁到最近 N 份（默认 50 ≈ 守护模式 5 分钟一轮跑 4 小时）。
**0 表示不清理**，不是"全删"——这类"0 有特殊含义"的键必须在注释里写明，
否则下一个人会按直觉实现成删除全部。

裁掉的是"事后出报告"的能力，不是巡检本身。真要长期归档，用 `inspect report`
把报告落盘，而不是指望状态库当档案库。

---

### 5.10 巡检结果快照（v1.5 新增）

**为什么要有**：报告必须写"当时发生了什么"。引擎算完一轮，`RunResult` 只活在内存里
（`findings` 的证据行从未落库），报告想读它就只能**再跑一轮** —— 而重跑会拿到新的
`run_id`、新的时间戳，冷静期还会把大部分告警压下去，报告最终写成「0 条告警」。
那不是记录，那是又发生了一件事。所以每轮结束写一份结果快照，报告从快照回放。

#### 5.10.1 落库形态

表 `run_snapshot`（状态库 schema v4）：

| 列 | 说明 |
|---|---|
| `run_id` | 主键，与 `run.run_id` 同值 |
| `created_at` | 本轮结束时间，仅用于展示与排序 |
| `config_digest` | 配置指纹，便于一眼看出"这几轮之间配置改过" |
| `payload_json` | 快照正文（见 5.10.2） |

**排序用 `created_at DESC, rowid DESC`，两道都要**。`run_id` 的字典序近似时间序但不可依赖；
而只按时间排会踩一个真坑：`datetime.now()` 在 Windows 上只有约 15 ms 粒度，连跑两轮落在
同一 tick 是常态（实测约 1/3 概率完全同刻），破了平手就等于"最近一轮"随机取一份。
`rowid` 递增，等价于"谁最后写入"，这才是"最近"的定义。

#### 5.10.2 快照正文（`snapshot_schema = 1`）

```json
{
  "snapshot_schema": 1,
  "fingerprint_algo": 3,
  "run": {"run_id": "...", "started_at": "...", "finished_at": "...",
          "mode": "incremental", "dry_run": true, "config_digest": "..."},
  "tasks":       [{"rule_id": "...", "checker_id": "...", "status": "ok",
                   "duration_ms": 12.5, "message": "", "source": "auth",
                   "findings": [ {…Finding.to_dict()…} ]}],
  "findings":    [ {…Finding.to_dict()…} ],
  "suppressed":  [ {…Finding.to_dict()…} ],
  "coverage":    [{"name": "auth", "path": "/var/log/auth.log",
                   "status": "ok", "lines": 4412, "reason": ""}],
  "warnings":    ["..."],
  "reused_sources": {"auth": false},
  "checkpoints": [{"rule_id": "...", "status": "completed", "total": 100, "done": 100}]
}
```

三条契约级要求：

1. **只存事实，不存派生值。** `counts` / `exit_code` / `duration_ms` / `fingerprint`
   全部由上面这些重算 —— 存了就有两处可能不一致，而"不一致时该信谁"没有答案。
2. **`tasks[].status` 必须存。** `findings` 为空有三种含义：跑了没命中 / 超时放弃 /
   依赖的日志源没读到。只存 findings 会把后两种读成"没问题"，而它们其实是"没查"。
3. **消费方必须检查 `snapshot_schema` 与 `fingerprint_algo`。** 结构版本不认识就拒绝
   （不猜着读）；指纹算法版本不一致可以继续，但必须在 `warnings` 里说出来。

#### 5.10.3 `inspect report` 的语义（v1.5 变更）

| 命令 | 行为 |
|---|---|
| `inspect report` | **回放最近一轮快照**：不重跑、不重新判定告警层冷静期、**不投递通道** |
| `inspect report --run <run_id>` | 回放指定一轮（`inspect state show` 里标了"可回放"的） |
| `inspect report --fresh` | 现场跑一轮再出报告；`--mode` / `--dry-run` 只对它有效 |

状态库里没有任何快照时**退 2 并提示两条路**，不许"顺手现场跑一轮" ——
用户以为在看历史，实际看到的是刚现造的一份。

回放不投递是刻意的：那一轮已经发过了，再发就是重复打扰，而同一份报告看三次就发三封邮件。

回放还有一条**必须写进报告**的事实：**告警层冷静期没有重判**。回放的 `suppressed`
只包含"引擎冷静期压住的那部分"，而告警层的告警状态库（`alert_state.json`）不参与回放 ——
所以 `AlertBundle.replay = True` 时报告必须写「告警层冷静期未重判」，不能写「0 条被抑制」。
同一个 `0` 有三种含义（真没抑制 / 没读到 / 没判），报告必须分得开。

### 5.11 `targets.baseline_file` 与基线比对归一化（v1.6 新增，可选）

| 键 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `targets.baseline_file` | `str` | `""` | 落盘基线文件（`inspect baseline accept` 写出）。留空 = 按 `var/baseline/baseline.json` 探测 |

必须是**绝对路径**，与 `baseline_paths` 同口径：相对路径的基准是配置目录还是 CWD，
会在「`accept` 写」和「`run` 读」之间分叉。

**为什么要有显式配置**：探测不到时 `file_integrity` 会退化成"自己跟自己比"、恒 0 条，
而「0 条」与「文件都没变」在报告上完全同形 —— 这是本系统最贵的一种歧义。

**比对归一化（实现约定，不是可选建议）**：基线键可能是真机写法（反斜杠、盘符），
快照清单里可能是正斜杠写法。直接按原始字符串比，同一份文件会**同时**被判成
"基线里已消失"与"基线外新增"。所以比对前两边都归一为「正斜杠 + normpath」，
但**不改写基线里存的原始路径** —— 报告要显示用户当初配置的那个写法。

### 5.12 一轮出报告：`inspect run --report`（v1.6 新增）

| 命令 | 行为 |
|---|---|
| `inspect run --report` | 跑一轮并出报告（md / html / json）。**默认影子模式**：记进报告，不投递 |
| `inspect run --report --notify` | 同上，但本轮按正式模式投递告警通道（隐含 `--report`） |
| `--out` / `--keep` | 覆盖配置里的 `report.output_dir` / `report.keep` |

两条硬约束：

1. **引擎只跑一次。** 终端里的结论与报告里的结论必须是同一次运行的两个视图。
   实现上 `cli_report.report_from_result()` 只复用 `_render`，不构造引擎 ——
   再跑一次会得到不同的 `run_id`、不同的耗时、不同的冷静期状态，于是"两个来源各说一套"。
2. **`--notify` 与 `--dry-run` 同时给出 → 解析期就报错**（`typer.BadParameter`）。
   前者要投递、后者明说不投递，与其猜一个不如挡掉。

报告落盘失败**不吞结论**：结论已经打在终端上，但退出码必须是失败（`1` 配置错 / `2` 引擎或渲染错），
否则守护脚本会以为这一轮一切正常。

### 5.13 两次快照的差异对比：`inspect diff`（v1.6 新增，FR-8.3）

| 命令 | 行为 |
|---|---|
| `inspect diff` | 对比**最近两轮**快照：新增 / 消失（确认修复）/ 等级变化 / 未判定 |
| `inspect diff --from <run_id> --to <run_id>` | 指定两轮 |
| `--all` / `--json` / `-o <path>` | 连"不变"也列出 / 机器可读 / 写文件 |

只读 `run_snapshot`，**不重跑**。不可比时（快照不足两份、指定 id 不存在）**退 2**，
与 `inspect report` 无快照同口径 —— "没什么可比"和"比完了没差异"是两件事，
用同一个退出码会让脚本把前者当后者。

**对齐键必须是 `fingerprint`，不是证据内容。** 指纹是
`sha256(rule_id|host|subject|stable_token)`，不随证据行变化；按证据对齐会让
"同一台机器上同一个问题、日志里多了一行"被判成"消失一条 + 新增一条"。

**`tasks[].status` 必须参与对比**：`findings` 为空有三种含义（真没命中 / 任务超时 /
日志源没读到），只看 findings 会把后两种读成"问题解决了"。

### 5.14 报告包的两个新字段：`run_id` / `replay`（v1.6 新增）

`AlertBundle` 增加两个默认值字段，旧调用方不传也能跑：

| 字段 | 默认 | 用途 |
|---|---|---|
| `run_id` | `""` | 报告头要印这一轮。文件名只到秒，同秒两轮会重名；守护模式里"这份是哪一轮"是第一个要回答的问题 |
| `replay` | `False` | 这份包是从快照回放出来的。模板据此把「0 条被抑制」改写成「告警层冷静期未重判」 |

`run_id` **由调用方从 `RunResult` 带下来，这一层不生成** —— 自己生成一个，终端和报告就是两个 id。

---

### 5.15 「抑制」只允许有一个数（v1.7 新增）

**事实起点**：同一份配置连跑两轮，两个入口给出两个数——

```
inspect run     → 发现：high 0 / … ；冷静期拦截 16 条
inspect report  → 告警 0 条 / 抑制 14 条 / 未判定 2 项
```

`16 = 14 + 2`。两个数各自都对：引擎层按 `len(RunResult.suppressed)` 计数，而
`AlertBundle.suppressed` 只算**真做出结论**的告警（未判定项单列在报告的 0.5 节）。
但评审看到两个数只会认为其中一个错了 —— 而「两个入口对不上」是最容易被抓的点。

**三条约束**：

1. **判据唯一**。`models.undetermined_reason(finding)` 是「这条发现属于本轮没查成」
   的唯一判据，引擎层与告警层都调它。`alert.models` 里的同名函数与三个锚点常量
   改为 re-export（`from intranet_inspection.alert.models import undetermined_reason`
   继续有效），**不许在两处各写一份**。
2. **`RunResult.summary()` 拆两半，旧键不动**：

   | 键 | 含义 |
   |---|---|
   | `suppressed` | 冷静期拦下的**总数**（原义不变，旧消费方照着读不会错） |
   | `suppressed_alerts` | 其中真有结论的告警数（= 报告的「抑制 N 条」） |
   | `suppressed_undetermined` | 其中「没查成」的条目数（= 报告的「N 项未判定」） |

   `suppressed_alerts + suppressed_undetermined == suppressed` 恒成立。
3. **终端输出带拆分**：`冷静期拦截 16 条（告警 14 / 未判定 2）`；
   没有未判定项时退化为 `冷静期拦截 N 条`（写「未判定 0」是噪音）。
   `inspect daemon` 的每轮日志行同此口径。

回归用例：`tests/test_cli_suppressed_parity.py`（run ↔ report 同一轮两个数必须相等）、
`tests/test_daemon.py::test_round_line_splits_suppressed_into_alerts_and_undetermined`。

---

## 六、目录归属

| 目录 | 归属 | 内容 |
|---|---|---|
| `src/intranet_inspection/models.py` `context.py` `registry.py` `cli.py` | A | 契约层，改动需评审 |
| `src/intranet_inspection/config/` | A | 配置解析、schema 校验、热加载 |
| `src/intranet_inspection/engine/` | A | 线程池调度、超时隔离、状态缓存 |
| `src/intranet_inspection/engine/snapshot.py` | A | 巡检结果快照的序列化与回放（v1.5） |
| `src/intranet_inspection/daemon.py` | A | 守护模式：周期调度、配置热加载（v1.4） |
| `src/intranet_inspection/reader/` | B | FileReader / SnapshotReader |
| `src/intranet_inspection/preprocess/` | B | 清洗、归一化、字段抽取 |
| `src/intranet_inspection/checks/` | B 主，全员可加 | 各检查项实现 |
| `src/intranet_inspection/alert/` | C | 多通道输出、分级、去重 |
| `src/intranet_inspection/compliance/` | C | 等保条款映射、合规矩阵 |
| `src/intranet_inspection/report/` | C | Jinja2 模板、报告生成 |
| `src/intranet_inspection/cli_report.py` | C 主，A 补回放路径 | `inspect report`；v1.5 由 A 拆出 `report_from_snapshot` 与共用尾部 `_render` |
| `rules/builtin.yaml` | A 主，全员可加规则 | 检测规则定义 |
| `rules/compliance.yaml` | **C 独占** | 等保映射与条款元数据 |
| `tests/` | 全员 | 各人对自己模块写测试 |

---

## 七、分支与合并

- `main`：可发布状态，只接受来自 `dev` 的合并
- `dev`：集成主线，每日可合并
- `feature-<模块>-<简述>`：个人开发分支，如 `feature-reader-rolling`

PR 规则：至少一人 review，**涉及契约层的改动由 A 终审**。

---

## 八、契约变更流程

1. 提 issue 说明为什么现有契约不够用
2. 在 `docs/contract.md` 上提 PR，写清改动点和影响范围
3. 全员确认后合并，**同步通知受影响的模块负责人**
4. 契约版本号 +0.1

第 1 周之后，契约变更的默认答案是"不改"。真需要改的，说明前期设计漏了什么。
