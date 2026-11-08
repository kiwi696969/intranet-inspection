# A 交付说明 · M2（配置解析与校验）

| 项目 | 内容 |
|---|---|
| 覆盖里程碑 | M2（第 2 周，11-11~11-17），并补齐 M1 遗留项 |
| 主责需求 | FR-4.1 / 4.2 / 4.3 / 4.4、FR-4.5（示例配置已带注释） |
| 代码位置 | `src/intranet_inspection/config/`（A 独占） |
| 测试 | `tests/test_config_*.py` 5 个文件、96 个用例；合入 B 的 v2.0 后全量 **442 passed**，覆盖率 93% |

---

## 一、做了什么

| # | 能力 | 落地文件 | 要点 |
|---|---|---|---|
| 1 | 整份主配置的 schema 校验 | `config/schema.py` | Pydantic 模型 + `extra="forbid"`，写错键名直接报错 |
| 2 | `format` 白名单 | `config/schema.py` | 取值集合**运行时取自** `preprocess.parsers.PARSERS`，不复制常量，两边不会漂移 |
| 3 | 错误定位 | `config/errors.py`、`config/yamlio.py` | 报错含 `文件:行号 + 字段路径 + 期望值 + 提示`，一次报全 |
| 4 | 重复键检出 | `config/yamlio.py` | PyYAML 对重复键只留最后一个，这里显式报错 |
| 5 | 优先级链 | `config/loader.py` | 命令行 `-s` > 环境变量 > 文件 > 内置默认值 |
| 6 | 相对路径基准 | `config/loader.py` | 一律按**配置文件所在目录**解析，与启动 CWD 无关 |
| 7 | 规则加载 | `config/rules.py` | `rules.files` 按序加载；同 id 后者覆盖**并记 warning**；`overrides` 深度合并 params |
| 8 | 等保映射注入 | `config/rules.py` | `compliance.yaml` 与 `builtin.yaml` 混在同一清单里，按 `schema:` 分流；条款 ID 注入 `RuleDef.compliance` |
| 9 | 配置指纹 | `config/loader.py` | `sha256(主配置 + 规则文件字节)[:16]`，供快照记录"用哪份配置跑的" |
| 10 | 热加载 | `config/reload.py` | 监控主配置**与规则文件**的 mtime；重载失败保留上一份可用配置 |

CLI 新增：

```bash
inspect config validate     # 校验并输出摘要，失败 exit 1
inspect config show         # 打印合并后的生效配置
inspect run                 # 校验 → 加载规则 → 摘要（引擎 M4 接入）
```

---

## 二、与 B 的边界（按评审裁定执行）

| 职责 | 归属 | 现状 |
|---|---|---|
| `log_sources[]` 单项解析 | B · `LogSource.from_config()` | 未改动，一行没碰 |
| 整份配置校验 | A · 本模块 | 校验通过**之后**才允许调用 `from_config()` |

用法：

```python
from intranet_inspection.config import load_config
from intranet_inspection.reader import LogSource

loaded = load_config("config/prod.yaml")
for item in loaded.app.targets.log_sources:      # 已校验，必合法
    source = LogSource.from_config(item.model_dump())
```

`schema` 里对 `candidates` 多加了一条约束：**必须是绝对路径**。理由是相对路径会跟着
进程 CWD 变化，从不同目录启动读到不同文件，这种问题在现场极难定位。

---

## 三、给 C 的两点

1. **去重直接用 `finding.fingerprint`**（A 已终审：`sha256(rule_id|host|subject|stable_token)`，
   跨轮次稳定；位置与哈希值不进身份，详见契约 §二与 `docs/a-merge-b-v2.0.md` 第三节）。
2. **等保映射不用自己再读 YAML**：`loaded.rules.compliance_for(rule_id)` 返回条款 ID 列表，
   `loaded.rules.clauses` 是条款元数据，`uncovered_clauses()` 给出"本期未覆盖"的清单——
   报告里那一节可以直接用它。

```python
stats = loaded.rules.statistics()
# {'files': 2, 'total': 12, 'active': 12, 'excluded': 0,
#  'clauses': 4, 'uncovered_clauses': [], 'warnings': 1}
```

---

## 四、warning 与 error 的界线

这是本模块唯一需要全员统一的口径：

| 情况 | 处理 | 为什么 |
|---|---|---|
| 未知键、类型错、`format` 非法、YAML 语法错、重复键 | **error，拒绝启动** | 静默忽略会导致"配了没生效"，比报错难查 |
| 同 id 规则被覆盖 | warning | 契约要求的行为，但必须让人知道 |
| `overrides` 里的规则 id 不存在 / params 键原本不存在 | warning | 八成是拼写错误，但可能是有意新增 |
| `enabled` 与 `disabled` 同时列了同一规则 | warning | 契约规定 disabled 优先，行为明确，提示即可 |
| 规则引用的 `checker` 未注册（尚未实现） | warning | 本条永远不会执行；报告里表现为"没发现问题"，必须说出来 |
| `dry_run=true`、无日志源、无规则文件 | warning | 能跑，但"0 告警"会被误读成"很安全"，必须说出来 |

---

## 五、下一步（A）

| 事项 | 时点 |
|---|---|
| 引擎（线程池 + 超时隔离 + `Context` 组装） | M4 |
| 增量巡检与状态缓存（SQLite WAL，`last_offset + last_lineno`） | M4 |
| CI 推送（`.github/workflows/ci.yml` 已在本地，等远端通道） | 待 GitHub 权限恢复 |

> 合入 B 的 v2.0 后，本模块多了一层防御：规则引用的 `checker` 未注册时出声。
> 当前 12 条规则里 5 条命中（`suid_scan` / `perm_scan` / `passwd_audit` /
> `config_audit` / `cron_scan`），属 M5+ 的正常节奏。裁定记录见 `docs/a-merge-b-v2.0.md`。
