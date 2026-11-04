# 接口契约 v0

> 冻结日期：第 1 周（2026-11-10）
> 状态：草案，待全员确认后冻结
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
| `fields` | `dict` | 抽取字段：ip / user / port / path / status | B | checker |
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
| `compliance` | `list[str]` | 等保条款 ID，如 `["8.1.4.1"]` | 配置注入 |
| `fingerprint` | `str` | 去重指纹，属性自动计算 | 基类 |

**fingerprint 规则**：`sha256(rule_id + subject + 证据摘要)[:16]`，**不含时间戳**。同一问题在同一对象上重复出现时指纹必须保持一致，C 的去重和冷静期依赖它。

### Evidence —— 证据链

| 字段 | 说明 |
|---|---|
| `raw_lines` | 命中的原始行，最多保留 5 行 |
| `locations` | `["/var/log/auth.log:1221", ...]` |
| `reproduce` | 一条可直接执行的复现命令，如 `grep -n "Failed password" /var/log/auth.log` |
| `hash_diff` | 哈希类发现专用：`"旧哈希 -> 新哈希"` |
| `config_ref` | 配置类发现专用：`"sshd_config:PermitRootLogin"` |

### Snapshot —— 巡检快照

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
    def iter_lines(self, path: str) -> Iterator[tuple[int, str]]: ...
    def glob(self, pattern: str) -> list[str]: ...
```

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

## 五、目录归属

| 目录 | 归属 | 内容 |
|---|---|---|
| `src/intranet_inspection/models.py` `context.py` `registry.py` `cli.py` | A | 契约层，改动需评审 |
| `src/intranet_inspection/config/` | A | 配置解析、schema 校验、热加载 |
| `src/intranet_inspection/engine/` | A | 线程池调度、超时隔离、状态缓存 |
| `src/intranet_inspection/reader/` | B | FileReader / SnapshotReader |
| `src/intranet_inspection/preprocess/` | B | 清洗、归一化、字段抽取 |
| `src/intranet_inspection/checks/` | B 主，全员可加 | 各检查项实现 |
| `src/intranet_inspection/alert/` | C | 多通道输出、分级、去重 |
| `src/intranet_inspection/compliance/` | C | 等保条款映射、合规矩阵 |
| `src/intranet_inspection/report/` | C | Jinja2 模板、报告生成 |
| `tests/` | 全员 | 各人对自己模块写测试 |

---

## 六、分支与合并

- `main`：可发布状态，只接受来自 `dev` 的合并
- `dev`：集成主线，每日可合并
- `feature-<模块>-<简述>`：个人开发分支，如 `feature-reader-rolling`

PR 规则：至少一人 review，**涉及契约层的改动由 A 终审**。

---

## 七、契约变更流程

1. 提 issue 说明为什么现有契约不够用
2. 在 `docs/contract.md` 上提 PR，写清改动点和影响范围
3. 全员确认后合并，**同步通知受影响的模块负责人**
4. 契约版本号 +0.1

第 1 周之后，契约变更的默认答案是"不改"。真需要改的，说明前期设计漏了什么。
