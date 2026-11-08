# A · 合入 B 第 1–4 周包（v2.0）的裁定记录

| 项目 | 内容 |
|---|---|
| 合入对象 | `intranet-inspection-B-第1-4周v2.0.zip`（84 文件 / 200 KB） |
| 合入时间 | 2026-11-08 |
| 合入前主干 | `a856291`（M2 配置层完成，332 用例） |
| 合入后 | 442 用例全过，覆盖率 93%，契约升 **v1.2** |
| 结论 | **已合入**。B 的 6 个 checker 全部注册成功，5 条未实现规则的告警已落地 |

---

## 一、先纠正一个前提：这个包不是"增量补丁"

资产库里 B 的最新包是 **v2.0**（v1.6 已被替换），但它**不是基于合入后的主干**做的快照，而是
"第 1 周骨架 + 他自己那部分的新代码"的混合体。证据：

| 文件 | 包里的内容 | 判据 |
|---|---|---|
| `cli.py` | 1555 B，注释写"第 1 周只保证命令骨架可运行"、"骨架阶段" | 比主干短 4.8 KB，**没有** `config validate/show` |
| `context.py` | 1513 B，`Reader` 协议只有 5 个方法 | 缺 v1.1 的 `read_bytes` |
| `config/__init__.py` | **0 字节** | 会覆盖掉整个 M2 的导出 |
| `README.md`、`tests/conftest.py`、`test_cli.py` | 均为第 1/2 周版本 | 主干的 `config_factory`、配置测试会全部丢失 |

**所以不能整包覆盖。** 逐个文件按哈希比对后分类（基线 84 文件：15 仅 B 有 / 50 完全相同 / 19 冲突），
冲突的 19 个逐个裁定。

## 二、19 个冲突文件的裁定

| 文件 | 裁定 | 理由 |
|---|---|---|
| `checks/baseline.py` | 用 B | 7.5 KB → 12.9 KB，三档缺失策略 + `missing_roots` + accept 审计 |
| `checks/log_rules.py`、`web_rules.py`、`_common.py` | 用 B（新增） | M4 的 6 条规则实现 |
| `reader/snapshot.py` | 用 B（新增） | M5 快照回放，`SnapshotReader` |
| `reader/file_reader.py` / `sources.py` / `__init__.py` | 用 B | 加了 `read_bytes`、`LogSource.host`、`SnapshotReader` 导出 |
| `preprocess/pipeline.py` | 用 B | 多行合并窗口参数 |
| `cli_baseline.py` | 用 B（新增） | `inspect baseline show/accept/paths` |
| `logging.py` | 用 B | 修了我文件里的真 bug：`quiet=True` 仍经 `lastResort` 吐 WARNING |
| `tests/test_logging.py` | 用 B | 原断言 `len(handlers) == 0` **等于把 bug 写成预期**，B 改对了 |
| `tests/test_preprocess_pipeline.py`、`test_reader_bytes.py`、`test_reader_snapshot.py` 等 9 个 | 用 B（新增/扩展） | 他自己模块的测试 |
| `scripts/package.py` | 用 B（新增） | 结构性排除 `__pycache__` / `var/`，打完复检 |
| `docs/b-delivery.md` | 用 B | 交付说明 v2.0（42.9 KB） |
| **`models.py`** | **融合**（见第三节） | B 的 `stable_token` + 我的 `host` |
| **`cli.py`** | **保留主干 + 加 2 行** | 主干已有 `config` 命令组 |
| **`context.py`** | **保留主干** | 主干有 v1.1 的 `read_bytes` 协议方法 |
| **`config/__init__.py`** | **保留主干** | 包里是 0 字节 |
| **`README.md`** | **保留主干** | 主干已按 M2 进度重写 |
| **`tests/conftest.py`** | **保留主干** | 包里的缺 `read_bytes` 与 `config_factory` |
| **`tests/test_cli.py`** | **保留主干** | 主干含配置命令测试 |
| **`tests/test_models.py`** | **保留主干** | 主干是包里版本的超集（多 4 条指纹/主机用例） |
| **`tests/fixtures/README.md`** | **保留主干** | 主干已记录"哪些样本用脚本现场造"的结论 |
| **`docs/contract.md`** | **保留主干** | 主干契约 v1.1 已对齐字段键名，包里的还是 `ip / user / port` |

## 三、三处需要融合而不是二选一的地方

### 1. `models.py`：B 的 `stable_token` + 我的 `host`

两边都修了"行号进指纹"这个缺陷，但方向不同：

| | 指纹口径 | 强项 | 短板 |
|---|---|---|---|
| 主干（我） | `rule_id \| host \| subject` | 有多主机维度 | **把证据全丢了**：`subject` 是主机名时，两个不同攻击源会撞成一条 → 漏报 |
| B 的包 | `rule_id \| subject \| stable_token` | 保留"去行号路径 + 配置项"，不丢区分度，17 条测试钉死 | 没有 `host`，多主机归集会互相吞 |

**裁定：合并成 `sha256(rule_id | host | subject | stable_token)`。** 两个短板各自被对方补上。
B 包里的 17 条 `test_fingerprint_stability.py` 与主干的 4 条 `test_models.py` 用例**同时通过**。

### 2. `cli.py`：主干命令 + B 的 `baseline` 命令组

按 B 的建议（第 12 条）只加两行，命令实现留在他的 `cli_baseline.py`：

```python
from .cli_baseline import baseline_app          # 顶部
app.add_typer(baseline_app, name="baseline")    # config_app 注册之后
```

### 3. `checks/__init__.py`：补齐"自动发现"（这是我发现的真缺陷）

契约 §四 承诺"新增检查项只需加 `@register`，引擎自动发现"，但包里的 `checks/__init__.py`
是**空文件**——`import intranet_inspection.checks` 不会执行任何子模块，注册表恒为空：

- `inspect checkers` 输出"暂无已注册的检查项"
- 引擎按 `rules[].checker` 取类时直接 `KeyError`

B 的测试没暴露它，因为测试都是 `from ...checks.log_rules import ...` 直接绕过包入口。
已用 `pkgutil` 遍历修正，现在 `inspect checkers` 正常输出 6 条。

## 四、B 的 12 条待确认，逐条裁定

| 编号 | 事项 | 裁定 |
|---|---|---|
| 1 | 归档文件 `locator` 格式 | **采纳**：`access.log.2.gz:37` + `zcat \| sed -n '37p'`（v1.0 已写入调研表 R-4） |
| 2 | 增量层 `start_line` 由谁维护 | **采纳**：A 的缓存存 `last_offset + last_lineno`，Reader 只负责编号 |
| 3 | journald / EVTX 是否进 Reader | **同意本期不进**，M6 再评估（v1 已限定 Reader 只认本地文件） |
| 4 | `Reader` 协议缺 `read_bytes` | **已批准**，v1.1 已入契约；`FileReader.read_bytes` 与 `FakeReader.read_bytes` 都在 |
| 5 | 契约标题仍写 v0 | **已修**，现为 v1.2 |
| 6 | fixtures README 的待补清单 | **已收口**：`gbk_encoded` / `broken_utf8` 已静态提交；`size_shrink` / `rotated` 用脚本现场造 |
| 7 | §二 `fields` 键名 `ip` → `src_ip` | **已改**，并按字段字典补了 `action/unit/message` |
| 8 | `log_sources[].format` 取值集合 | **已白名单卡死**（运行时取自 `PARSERS`）；额外把 `checker` 也未实现也做成告警（见第五节） |
| 9 | 多行窗口合并默认是否开 | **同意默认关**（开了会让"5 分钟内失败 N 次"跟着漂） |
| 10 | 基线文件放哪 | **同意** `var/baseline/`，由 `inspect baseline accept` 触发，绝不自动重建 |
| 11 | 指纹口径终审 | **采用他的 `stable_token` 并补上 `host`**（见第三节第 1 条） |
| 12 | `cli.py` 加 `baseline` 两行 | **已加**（见第三节第 2 条） |

### 关于"不给 `Finding` 加 host"

B 在 4.8 节写"A 定，不加 `host`，我认同"——**这条记录与主干不符**：v1.1 契约 §二 已加
`Finding.host`（默认 `localhost`），`models.py` 也有。B 可能是把当时讨论的另一个问题记混了。

**最终裁定：保留 `host`，并让它进指纹。** 理由是 B 自己在 5.3 节也承认要支持多主机归集；
既然 `Event.host` 有取值链（新增 §5.5），`Finding` 却没有主机维度，会变成"事件知道自己是哪台机，
结论不知道"。单机场景下它是常量，不改变任何既有行为。

### `Severity` 要不要加 `critical`

**不加。** 契约 §5.6 已写定：等级是报告分级、通道路由、冷静期、等保映射四处的公共输入，
加一级要同时改四处；"失败后成功登录"用 `high` + 标题/detail 显式标注，信息不丢。
`rules/builtin.yaml` 里原来那句"升级为 critical"的注释已改掉。

## 五、我额外补的一处防御

`rules[].checker` 写错、或写了个还没实现的检查项时，原先**没有任何提示**——那条规则永远不执行，
报告上表现为"没发现问题"。这比抛异常危险（"0 条高危"会被读成"很安全"）。

现在 `inspect config validate` 会明确出声：

```
提示：规则 suid_unexpected 引用的 checker 'suid_scan' 尚未实现，
      本轮不会执行（这 1 条规则的结论为空，不代表没有问题）
```

当前 12 条规则里 5 条命中（`suid_scan` / `perm_scan` / `passwd_audit` / `config_audit` / `cron_scan`），
这是 M5+ 的正常节奏。按 **warning 不是 error** 处理，未启用的规则不提醒。已加 3 条测试锁死。

## 六、验收

```bash
$ inspect checkers
file_integrity
log_pattern
ssh_brute_force
web_injection
web_login_bruteforce
web_scan_detect

$ inspect config validate
配置校验通过：config/example.yaml
  指纹 80902438f4a341fd（配置 + 规则文件内容）
  日志源 3 项 / 基线路径 8 项
  规则 12 条，启用 12 条，未启用 0 条
  等保条款 4 条，未覆盖 0 条
  …（5 条 checker 未实现提示）

$ pytest -q
442 passed，覆盖率 93%
```

## 七、留给下一轮的事

1. **引擎才是真正的缺口**：现在 `inspect run` 只做配置校验，6 个 checker 还没有被线程池调度。
2. 4 条规则的 checker 未实现（`suid_scan` / `perm_scan` / `passwd_audit` / `config_audit` / `cron_scan`）。
3. C 的报告层还没合入；`Finding.host` 与 `reader.format_coverage()` 需要接进报告模板。
4. 靶场三节点实测未做——目前全部结论来自样本与单机。
