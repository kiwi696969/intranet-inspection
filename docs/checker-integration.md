# Checker 装配说明（给引擎/联调用）

> 归属：B（`checks/` 与 `reader/`、`preprocess/`）。本文只讲**怎么把规则装配成 checker 并调用**，
> 检测逻辑本身见各 checker 的模块注释。
> 目的：把引擎接线时会反复问的四件事一次说清 —— 怎么实例化、`ctx.extras` 放什么、
> 并发怎么分、异常怎么处理。

---

## 一、从规则到实例

```python
from intranet_inspection import registry
import dataclasses, inspect

def build_checker(rule: dict):
    cls = registry.get(rule["checker"])        # 支持别名，见下
    params_cls = _params_type(cls)              # 见下
    given = rule.get("params") or {}
    if params_cls is None:
        return cls()
    names = {f.name for f in dataclasses.fields(params_cls)}
    unknown = set(given) - names
    if unknown:
        # **不要静默丢弃**：多写的键意味着配置作者以为它生效了
        raise ValueError(f"规则 {rule['id']} 的 params 有 {sorted(unknown)} 不被 {params_cls.__name__} 接收")
    return cls(params_cls(**given))
```

三条要点：

1. **`registry.get` 走别名**。`rules/builtin.yaml` 的 `file_integrity` 写的是
   `checker: hash_check`，实现类注册成 `file_integrity`，靠类上的
   `aliases = ("hash_check",)` 解析到同一个类。`registry.ids()` **不返回别名**，
   所以报告里不会出现两个名字。
2. **params 只按 dataclass 字段注入**。B 侧所有 `*Params` 都有 `rule_id` 字段，
   Finding 的 `rule_id` 取自它（没给才回落 checker 自己的 id）。
   `tools/verify_rules.py` 已经在做这项检查；`tests/test_checks_registry.py`
   里还有一条用例遍历**全部** 12 条规则守住它。
3. **无参也能构造**。每个 checker 的默认值都是自洽的（`cls()` 可调用），
   引擎做健康检查时可以直接实例化。

`_params_type(cls)`：取 `cls.__init__` 的 `params` 注解并**拆掉 `| None`**
（注解普遍写成 `XxxParams | None`，直接 `hasattr(注解, "__dataclass_fields__")` 会永远为假）：

```python
def _params_type(cls):
    import dataclasses, inspect, typing
    ann = inspect.get_annotations(cls.__init__, eval_str=True).get("params")
    for candidate in typing.get_args(ann) or (ann,):
        if dataclasses.is_dataclass(candidate):
            return candidate
    return None
```

---

## 二、`ctx.extras` 约定

checker 只依赖 `ctx.reader`（铁律 1），`extras` 是**可选的加速/注入通道**。
给了就走快路径，没给就自己从 reader 取。

| 键 | 谁读 | 类型 | 说明 |
|---|---|---|---|
| `events` | 日志类全部 | `list[Event]` | 引擎批量预处理好的事件流。**给了就优先用**，checker 不再解析 |
| `log_sources` | `_common.load_events` | `list[LogSource \| dict]` | 没给 `events` 时，按 `source` 名找日志源现场解析 |
| `baseline` | `file_integrity` | `Baseline` 对象 | 优先级最高 |
| `baseline_path` | `file_integrity` | `str` | 基线 JSON 路径，`Baseline.load()` 读 |
| `suid_baseline` | `suid_scan` | `list[str]` | SUID 基线路径集合。没给且没配 `params.baseline_file` → **无基线**，见下方注意事项 |

**`events` 与 `log_sources` 二选一的语义**：`load_events(ctx, source)` 的行为是

1. `extras["events"]` 存在 → 从中筛 `e.source == source`；
   **筛不到且事件非空 → 抛 `KeyError`**（配置写错要当场炸，不能静默 0 条）
2. 不存在 → 用 `log_sources` 现场跑 `Preprocessor`

所以：**引擎在并发前统一预处理一次并塞进 `events`，是最省的做法**；
每个 checker 各自解析会让同一份日志被解析 6 遍。

**`suid_scan` 没有基线时的行为**（要在报告口径里体现）：只报 `hot_dirs`
（`/tmp`、`/var/tmp`、`/dev/shm`）里的 SUID，其余一律不报 —— 因为没有基线就
无法区分"新增"和"本来就有"。报告里应写明"SUID 基线未配置，本项仅覆盖高危目录"。

---

## 三、并发怎么切

| 对象 | 线程安全 | 建议 |
|---|---|---|
| `Preprocessor` | 无状态，**安全** | 可共享；但它内部会调 reader |
| `FileReader` | **部分**：`_coverage` 是 list，`last_stats` 是单值 | 串行读、并发跑 checker 最稳；若要并发读，每线程一个 reader |
| `SnapshotReader` | 只读 + `_coverage`，同上 | 同上 |
| checker 实例 | **不要跨线程复用** | 每个任务 `cls()` 新建；部分 checker 有诊断字段（`unknown_mode_paths` / `truncated_files` / `skipped_checks`），复用会串味 |
| `Baseline` | 只读安全 | 可共享；`accept` 是写操作，不并发 |

`last_stats` 的竞态**不影响结论**（只用于"读了哪些文件/多少行"的诊断展示），
但同一轮里如果并发读，报告末尾的读取统计可能对不上 —— 需要精确统计就串行读。

---

## 四、异常与超时

- **不要让异常变成 0 条**。`checker.run()` 抛异常时必须记为「本项检查失败」，
  并在报告里独立呈现。这条比任何检测逻辑都重要：`0 条高危` 和 `这一项没跑成`
  在某次验收里可能就决定了结论对错。
- checker 内部对**可预期的读取失败**已经做了兜底（`checks/_common.READ_ERRORS`
  涵盖 `ReaderError` / `OSError` / 快照缺文件），不会因为一个目录不存在就抛。
  真正会抛的是**配置错误**（正则编译失败、params 键不合法）—— 这类应当抛。
- **超时不等于无发现**。超时的 checker 与失败同等对待。
- 只读约束（铁律 3）：所有 checker 只用 `reader` 的读方法；写操作只有
  `inspect baseline accept`（显式命令，不在巡检路径里）。

---

## 五、性能特征（决定并发粒度）

| checker | 主要开销 | 规模感知 |
|---|---|---|
| `ssh_brute_force` / `log_pattern` | 全量事件遍历 | O(事件数)，吃 `extras["events"]` 可摊薄 |
| `web_*` | 同上 + 正则 | 同上 |
| `file_integrity` | 每个基线文件一次 `read_bytes` + SHA-256 | O(字节数)，33 条路径量级可忽略 |
| `suid_scan` / `perm_scan` | 每个扫描根一次 `glob` + 每个命中一次 `stat` | **不递归**（默认），`/usr` 深扫会到十万级 |
| `passwd_audit` / `config_audit` | 单文件读 | 常数 |
| `cron_scan` | 目录下文件逐个读 | 常数 |

`perm_scan` 扫的是「目标路径本身 + 其直接子文件」，**不递归子目录**：
`/etc` 顶层约 200 项，不成问题；把 `recursive` 打开去扫 `/` 才是麻烦。
需要覆层覆盖时在 `params.paths` 里显式列出子目录（`builtin.yaml` 就是这么配的）。

---

## 六、接线自检清单

跑通这四条，装配就算对了：

```bash
inspect checkers                                  # 应输出 11 个 checker
python tools/verify_rules.py                      # 12 条规则全 [ok]
python -m pytest -q                               # 465 passed
python -c "from intranet_inspection import registry; print(registry.get('hash_check'))"
```

第 1 条为空 = `checks` 包没被导入（包入口已做 pkgutil 自动发现，正常不会）；
第 2 条出现 `[!!] ... 不被 XxxParams 接收` = 配置键名和实现脱节。
