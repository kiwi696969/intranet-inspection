# B · 第 1–2 周交付说明

| 项目 | 内容 |
|---|---|
| 负责人 | B（数据采集与完整性） |
| 覆盖里程碑 | M1（第 1 周，11-04~11-10）· M2（第 2 周，11-11~11-17）· **M3（第 3 周，预处理 + 哈希校验）** |
| 基线版本 | **B `-v3`（B 合并 A `M3M4` 的树）**；契约侧见 4.23 —— A 公告的 v1.3 字段已按原文补齐，但 A 的包内 `contract.md` 仍是 **v1.2**（16426 B） |
| 本次变更 | **v4（11-13 晚）**：只做 4.23 一节 —— `Evidence.raw_lines_total/shown` 落地 + 三处 checker 补齐 + 11 条用例 |
| 建议分支 | `feature-reader-base`（从 `dev` 拉出，按契约 §七 提 PR，至少一人 review） |
| 交付形态 | 3 份文档 + 1 份提案 + 3 个模块（reader / preprocess / checks，共 12 个文件）+ 3 个脚本 + 2 个新样本 + **229 项测试** |

---

## 一、本期交付清单

| 序号 | 交付物 | 路径 | 对应任务 |
|---|---|---|---|
| 1 | 《日志源与格式调研表》 | `docs/log-sources-survey.md` | M1 · B：日志源调研（系统日志/应用日志路径与格式） |
| 2 | 文件日志读取模块 v1 | `src/intranet_inspection/reader/`（`encoding.py` / `rotation.py` / `file_reader.py` / `sources.py`） | M2 · B：单文件/目录遍历、滚动检测、编码容错、流式分块、`.gz` 直读 |
| 3 | 逻辑日志源解析与"数据源覆盖" | `reader/sources.py` + `FileReader.resolve_source/read_source/read_sources/coverage/format_coverage` | 契约 v1 §5.3（`candidates` 候选探测）与 §5.4（报告必须区分"读不到"与"读了没问题"） |
| 4 | 样本采集脚本 | `scripts/collect_log_samples.sh` | 在靶机只读采集真实日志，回填调研表"待实测"列 |
| 5 | 样本生成脚本 | `scripts/make_huge_log.py`、`scripts/make_rotation_fixtures.py` | 补齐 `tests/fixtures/README.md` 里列的 `huge_10w` / `size_shrink` / `rotated` 三类待补样本 |
| 6 | 新增静态样本 | `tests/fixtures/logs/gbk_encoded.log`、`broken_utf8.log` | 补齐待补清单里的 `gbk_encoded` / `broken_utf8` |
| 7 | 单元测试 | `tests/test_reader_encoding.py`、`test_reader_file.py`、`test_reader_gz.py`、`test_reader_rotation.py`、`test_reader_sources.py`、`test_reader_fixtures.py`、`test_reader_bytes.py` | 契约 §六：各人对自己模块写测试 |
| 8 | 契约变更提案 | `docs/proposals/contract-read-bytes.md` | M3 哈希校验的前置阻塞项，**需 A 决策**（详见第五节第 4 条） |
| 9 | **《Event.fields 字段字典》** | `docs/event-fields.md` | 回答 A 提的"7 个键名"；核心 5 键 + 可选 6 键 + 12 个 action 枚举，含 6 类格式的抽取映射 |
| 10 | 字段键名常量与校验 | `src/intranet_inspection/preprocess/fields.py` | 把字典落成可执行代码（`build_fields` 构造 + `validate_fields` 自检），M3 各解析器统一走它 |
| 11 | **日志预处理层（M3）** | `src/intranet_inspection/preprocess/`（`timestamps.py` / `parsers.py` / `multiline.py` / `pipeline.py`） | 6 类解析器 + 时间归一化 + 多行合并，产出 `Event` |
| 12 | **哈希校验（M3）** | `src/intranet_inspection/checks/baseline.py`、`checks/file_integrity.py` | SHA-256 基线生成/比对/三态、白名单、JSON 持久化；`file_integrity` 检查项产出带 `hash_diff` 的 Finding |
| 13 | **基线命令组** | `src/intranet_inspection/cli_baseline.py`（`inspect baseline show/accept/paths`） | A 提的硬要求：包升级后"确认变更并重置基线"的闭环，带预览与审计 |
| 14 | 基线约束测试 | `tests/test_baseline_accept.py`（19 项）、`tests/test_fingerprint_stability.py`（17 项） | 缺失路径静默跳过、accept 闭环、指纹稳定 |
| 15 | **打包脚本** | `scripts/package.py` | 按规则排除 `__pycache__` / `.pytest_cache` / 运行期产物，打完复检；`python scripts/package.py -o ../../xxx.zip` |
| 16 | **M4 检查项（日志/Web）** | `checks/log_rules.py`（`ssh_brute_force` / `log_pattern`）、`checks/web_rules.py`（`web_scan_detect` / `web_injection` / `web_login_bruteforce`）、`checks/_common.py` | 6 条规则全绿，样本逐条对上 |
| 17 | **快照与回放（M5）** | `reader/snapshot.py`（`create_snapshot` / `SnapshotReader` / `SnapshotManifest`） | 契约 §三 的第二个 Reader 实现；回放结论与首轮逐条一致 |
| 18 | **M6 五个检查项** | `checks/fs_meta.py`（`suid_scan` / `perm_scan`）、`checks/account_audit.py`（`passwd_audit`）、`checks/config_audit.py`、`checks/cron_scan.py` | 补齐契约 §六 归 B 的最后 5 个 checker；12 条规则全部装配通过 |
| 19 | **注册表别名机制** | `registry.py`（`aliases` / `canonical` / `has`） | `hash_check` → `file_integrity` 的实现名解耦，不靠改名 |
| 20 | 包入口自动发现 | `checks/__init__.py`（`pkgutil` + 导入即注册）、`cli.py` 显式导入 | 冷启动 `registry` 不再为空 |
| 21 | 快照清单 v2 | `reader/snapshot.py`（条目增加 `mode`、`SnapshotFileMissing`） | 回放能还原权限位；旧清单按"未知"处理而不是"全部合规" |
| 22 | 本文档 | `docs/b-delivery.md` | 变更说明 + 验收自测 |

模块结构：

```
src/intranet_inspection/reader/
├── __init__.py       # 对外暴露 FileReader / ReaderError / ReadStats / LogSource / SourceCoverage
├── encoding.py       # 编码容错链：BOM → 样本探测 → 逐行兜底（FR-2.7）
├── rotation.py       # 归档归组 + 运行期轮转/截断监视（FR-2.6）
├── sources.py        # 逻辑日志源 + candidates 探测 + 数据源覆盖（契约 v1 §5.3/§5.4）
└── file_reader.py    # Reader 协议实现：源展开、流式读取、压缩直读、统计
```

---

## 二、变更说明表（需求 → 实现 → 测试）

| 需求 | 实现位置 | 关键实现点 | 对应测试 |
|---|---|---|---|
| **FR-2.1** 单文件/目录/通配符 | `FileReader.expand_sources` / `_expand_one` / `glob` | 目录递归、`**` 递归通配、去重、缺失只告警不抛错 | `test_expand_sources_single_dir_glob`、`test_expand_sources_missing_is_skipped`、`test_glob_relative_to_root` |
| **FR-2.6** 日志轮转 | `rotation.group_rotations` / `RotationWatcher` / `FileReader.iter_lines` | ① 归档按「活动文件名前缀 + .序号/日期 + 可选压缩」归组，旧→新；② 读时每 chunk 校验 inode 与 size，识别 `rotated` / `truncated` / `missing` | `test_group_sequence_rotations_oldest_first`、`test_watcher_reports_truncation`、`test_watcher_reports_rotation`、`test_iter_lines_stops_on_rotation` |
| **FR-2.7** 编码容错 | `encoding.detect_encoding` / `decode_bytes` / `FileReader._decode` | BOM 优先 → `utf-8 → gb18030 → big5` 样本探测 → 单行失败逐行走链 → `latin-1` 替换兜底，**永不抛 UnicodeDecodeError** | `test_gbk_log_is_readable`、`test_utf8_bom_stripped`、`test_broken_line_falls_back_without_crash`、`test_latin1_last_resort` |
| **FR-2.8** `.gz` 直读 | `file_reader._detect_compression` / `_open_binary` | 按**魔数**判断（gzip/bzip2/xz），不只看后缀；后缀骗人两种情形都处理 | `test_gzip_without_suffix_detected_by_magic`、`test_plain_text_named_gz_is_read_as_plain`、`test_compression_formats` |
| **FR-2.9** 流式读取 | `FileReader.iter_lines` | 分块读 + 行缓冲切分；`max_line_bytes`（默认 1MB）超长行截断并计数，不整行驻留 | `test_streaming_does_not_read_whole_file`（5 万字节按 37B 分块）、`test_long_line_is_truncated_not_loaded`、基准测试见第四节 |
| **契约 v1 §5.3** 候选路径探测 | `reader/sources.py` + `FileReader.resolve_source` | 顺序取第一个 `exists()` 为真的候选、找到即停；全缺时按 `optional` 分流（false → `missing`，true → `skipped`）；规则只引用逻辑名 `params.source` | `test_resolve_falls_back_when_first_missing`、`test_resolve_stops_at_first_hit`、`test_missing_optional_is_silently_skipped` |
| **契约 v1 §5.4** 数据源覆盖 | `FileReader.coverage` / `format_coverage` + `SourceCoverage` | 每条源输出 `ok / missing / skipped / unreadable` 四态与行数，格式对齐契约示例 `auth ✓ /var/log/auth.log 4412 行`；`unreadable`（权限不足）与 `missing`（不存在）严格区分 | `test_coverage_block_matches_contract_format`、`test_unreadable_is_distinct_from_missing` |
| **共享样本兼容** | `tests/test_reader_fixtures.py` | 直接读 `tests/fixtures/logs/` 里 A/C 造的 4 份样本，行数与 `fixtures/README.md` 的 27/15/14/12 完全一致，证明读取层没改动原始行 | `test_line_counts_match_fixture_readme`、`test_multiline_fixture_returns_raw_lines_not_merged` |
| **FR-2.2** 常见格式解析 | `preprocess/parsers.py` | 6 类解析器：syslog（兼容 ISO8601 与传统时间戳）/ CLF / auditd key=value / JSON 行 / 数据库文本 / W3C；另有应用文本（log4j 布局）。未知 format 抛可读异常，不静默降级 | `test_preprocess_parsers.py`（33 项） |
| **FR-2.3** 多行合并 | `preprocess/multiline.py` | 行首时间戳=新事件起点，其余为续行；可选"同线程 + N 秒窗口"合并（默认关，改变条数会影响计数类规则） | `test_java_stack_merged_into_one_record`、`test_window_merge_same_thread` |
| **FR-2.4** UTC 归一化 | `preprocess/timestamps.py` | 6 种形态 + RFC3164 补年份（晚 30 天回退一年）+ 3.10 的纳秒截断 + W3C 恒 UTC | `test_preprocess_timestamps.py`（16 项） |
| **FR-3.1/3.2/3.4** 哈希基线 | `checks/baseline.py` | 走 `read_bytes` 按字节算 SHA-256；新增/删除/修改三态；白名单在**比对阶段**生效；JSON 持久化 | `test_checks_integrity.py`（17 项） |
| **FR-6.4** 哈希类证据 | `checks/file_integrity.py` | 每条差异一条 Finding，`evidence.hash_diff` 写 `旧 -> 新`（删除写 `<missing>`），`reproduce` 给 `sha256sum` | `test_finding_fingerprint_is_stable_across_runs` |
| **FR-2.5** 关键字段抽取 | `preprocess/fields.py` + `docs/event-fields.md` | 键名收敛为**核心 5 键**（`user`/`src_ip`/`action`/`unit`/`message`）+ 可选 6 键；`action` 用 12 值闭集，把"成功/失败"判断收敛到预处理层一处；`-` 归一为 `None` | `test_preprocess_fields.py`（14 项） |
| **FR-3 前置** 字节级读取（提案中） | `FileReader.read_bytes` | 返回原始字节：不换行归一化、不剥 BOM、归档先解压；`read_text().encode()` 会把 GBK 改写成 UTF-8 导致哈希算错，测试里专门留了这条反例 | `test_reader_bytes.py`（7 项） |
| **FR-1.6 / A-1** 读不到不中断 | `ReaderError` + `expand_sources` / `iter_sources` 捕获 | 缺失、无权限分别给出可读中文原因，调用方可只记录不失败 | `test_missing_file_raises_reader_error`、`test_expand_sources_missing_is_skipped` |
| **铁律 1** 只走 `ctx.reader` | `FileReader` 实现契约 §三 全部 5 个方法 | `isinstance(reader, Reader)` 通过（`@runtime_checkable`） | `test_reader_satisfies_protocol` |
| **铁律 3** 只读 | 全程 `open(..., "rb")`，无任何写调用 | 用"目录文件列表不变"做回归 | `test_read_only_never_creates_files` |
| **NFR-1.4** 内存 | 流式 + 截断 | 10 万行峰值 0.2MB | 基准见第四节 |

### 对契约的兼容性处理（不改契约）

`iter_lines` 在协议签名 `iter_lines(path)` 之外，增加了三个**仅关键字、带默认值**的参数：

```python
def iter_lines(self, path, *, encoding=None, start_line=1,
               watch_rotation=True, follow_rotation=False) -> Iterator[tuple[int, str]]
```

| 参数 | 为什么需要 | 谁会用 |
|---|---|---|
| `encoding` | 快照回放时解码方式必须与首次执行一致（FR-8.4：回放不读实时环境） | B（M5） |
| `start_line` | 增量续读，保证 `locator` 里的行号与原始文件一致 | A（M4 增量） |
| `follow_rotation` | 轮转后是继续跟进（类 `tail -F`）还是本轮到此为止 | A（守护模式 FR-1.2） |

**结论：Reader 协议本身不需要改，A 侧无需改动调用代码。** 如果 A 认为该把这三个参数正式写进 `docs/contract.md`，按契约第八节走 +0.1 即可。

### 从契约 v0 到 v1 的对齐（本次改动的影响范围）

契约升到 v1 时 B 这边正在写模块，逐条核对后的结论：

| v1 变更 | 对 B 的影响 | 处置 |
|---|---|---|
| §二/§六 路径统一为 `src/intranet_inspection/` | 无（原本就按实际包名写） | 已确认，文档一致 |
| §三 新增「Reader 只认本地文件系统，禁止 SSH/SMB/HTTP」 | 无（实现只用 `os`/`pathlib`/`gzip` 等标准库） | 已在 `file_reader.py` 顶部注明边界 |
| §五 新增规则/配置加载约定 | 间接：日志路径改为 `log_sources[].candidates` | **新增 `reader/sources.py`**，把候选探测与覆盖状态落在读取层，配置层只传逻辑名 |
| §5.4 报告必须区分"读不到"与"读了没问题" | 直接：读取层要能回报覆盖率 | **新增 `SourceCoverage` 四态 + `format_coverage()`**，格式逐字对齐契约示例 |
| FR-2.x / FR-9.x 编号 | 无变化（v1.1 需求文档中未改） | 无需返工 |


---

## 三、用法

### 3.1 给 checker 用（唯一推荐姿势）

```python
from intranet_inspection.reader import FileReader, ReaderError

reader = FileReader(encoding_chain=("utf-8", "gb18030", "big5"))

for lineno, line in reader.iter_lines("/var/log/auth.log"):
    if "Failed password" in line:
        ...  # 拼 Evidence时用 f"/var/log/auth.log:{lineno}" 作为 locator
```

### 3.2 批量吃一组日志源（M3 预处理入口）

```python
for path, lineno, line in reader.iter_sources(["/var/log/auth.log",
                                               "/var/log/nginx",
                                               "/var/log/nginx/access.log.*.gz"]):
    ...
print(reader.last_stats.describe())   # encoding=utf-8 lines=12345
```

### 3.3 轮转补读

```python
info = reader.rotation_group("/var/log/nginx/access.log")
for path in info.chain:          # 旧 → 新，含归档
    for lineno, line in reader.iter_lines(path):
        ...
```

### 3.4 按配置的逻辑日志源读取（契约 v1 §5.3 推荐姿势）

```python
from intranet_inspection.reader import FileReader, LogSource

reader = FileReader()
sources = [
    LogSource.from_config({"name": "auth", "format": "syslog",
                           "candidates": ["/var/log/auth.log", "/var/log/secure"]}),
    LogSource.from_config({"name": "nginx_access", "format": "nginx",
                           "candidates": ["/var/log/nginx/access.log"], "optional": True}),
]

for source_name, lineno, line in reader.read_sources(sources):
    ...   # source_name 就是规则里 params.source 引用的逻辑名

print(reader.format_coverage())
# 数据源覆盖：
#   auth ✓ /var/log/auth.log 4412 行
#   nginx_access ✗ 未找到（optional，跳过）
```

缺日志不抛异常：`status=missing` 的条目由报告层转成 `data_source_missing`（info 级）。

### 3.5 运行期轮转回调

```python
reader._rotation_hook = lambda path, event: logger.warning(f"{path} 发生 {event}")
```

---

## 四、验收自测记录

### 4.1 单测（骨架 v1 全量）

```
$ cd intranet-inspection && python -m pytest tests -q
........................................................................ [ 26%]
........................................................................ [ 52%]
........................................................................ [ 78%]
............................................................             [100%]
336 passed in 2.08s
```

其中 B 的贡献 **281 项**：读取层 79（编码 9 / 流式与源展开 15 / 压缩归档 9 / 轮转 13 /
逻辑源与覆盖 13 / 共享样本 13 / 字节读取 7）+ 字段契约 14 + 预处理 81（时间戳 16 / 解析器 31 /
多行与流水线 15 ）+ 哈希校验 17 + 指纹稳定 23 + 基线 accept 19 + 日志静默 5 + 基线路径展开 6 + 打包 2 + host 字段 4 + 日志类检查项 17 + Web 类检查项 13 + 快照回放 18。其余 55 项为骨架原有的 models(21)/registry(14)/cli(10)/logging(10)。
**没有一条是 skipped —— 这 229 条在 CI 的 3.10 / 3.12 上应同样能过。**


### 4.2 性能与内存（对应 NFR-1.1 / 1.4）

样本由随附脚本生成，任何人可复现：

```bash
python scripts/make_huge_log.py tests/fixtures/logs/_generated/huge_10w.log 100000
```

用 `tracemalloc` 测峰值：

```
生成完成：tests/fixtures/logs/_generated/huge_10w.log（100000 行，11.0 MB）
file=11.0MB  lines=100000  time=0.72s  peak_mem=0.2MB
stats: encoding=utf-8 lines=100000
```

结论：读取本身远低于 NFR-1.1 的 60s 预算，峰值内存与 NFR-1.4 的 300MB 相差三个数量级
（真正的内存压力在 M3 预处理与 M4 并发，不在读取层）。

### 4.3 手工验收（可复现，已在交付机上跑过）

```bash
cd intranet-inspection && export PYTHONPATH=src
mkdir -p _demo          # Windows 上用 _demo 而不是 /tmp：Git Bash 的 /tmp 与 Python 看到的路径不是同一个

# 1. 编码容错：造一个 GBK 日志
printf '2026-11-08 登录失败：用户 root\n' | iconv -f utf-8 -t gbk > _demo/gbk.log
python -c "from intranet_inspection.reader import FileReader as R; print(list(R().iter_lines('_demo/gbk.log')))"
# 实测输出：[(1, '2026-11-08 登录失败：用户 root')]

# 2. gz 直读
echo 'hello 归档' | gzip > _demo/a.log.2.gz
python -c "from intranet_inspection.reader import FileReader as R; print(list(R().iter_lines('_demo/a.log.2.gz')))"
# 实测输出：[(1, 'hello 归档')]

# 3. 轮转归组（旧 → 新）
touch _demo/n.log _demo/n.log.1 _demo/n.log.2.gz
python -c "from intranet_inspection.reader import FileReader as R; print(R().rotation_group('_demo/n.log').chain)"
# 实测输出：(.../_demo/n.log.2.gz, .../_demo/n.log.1, .../_demo/n.log)
```

### 4.4 还没验的部分（如实列出）

| 项 | 状态 | 说明 |
|---|---|---|
| 真实发行版日志样本 | **未实测** | 需在 Kali 靶机跑 `scripts/collect_log_samples.sh` 采集后回填调研表 |
| 共享样本（4 份，A/C 造） | **已验** | 行数 27/15/14/12 与 `fixtures/README.md` 完全一致，见 `test_reader_fixtures.py` |
| 编码边界样本 | **已补已验** | `gbk_encoded.log` 走 gb18030、`broken_utf8.log` 单行降级不牵连其余行 |
| Python 3.10 / 3.12 CI 矩阵 | **未跑** | 本地只有 3.13；代码已避开 3.11+ 语法（无 `fromisoformat` 依赖、无 `Self`/`Except*`），等 CI 验证 |
| journald / EVTX 读取 | 不做 | 二进制容器格式，按调研表 R-1/R-2 用 `journalctl`/`Get-WinEvent` 中转（v1 §三 也明确 Reader 只认本地文件） |
| Windows 平台下的大文件性能 | 未测 | 本机为 Windows，基准已跑过；Linux 上预计更快（`st_ino` 更稳定） |
| 并发读取（多线程同时读同一文件） | 未测 | 每轮每文件独立打开句柄，理论上安全，M4 联调时验证 |

---

### 4.5 规则可检出性自检（M3 的关键验收）

预处理层的价值不在"能跑"，而在**喂给规则后能不能命中**。用 A/C 的样本跑一遍，
按动作聚合，结果与 `fixtures/README.md` 的预期逐条对上：

| 样本 | 事件数 | 按来源 IP 聚合 | README 预期 | 结论 |
|---|---|---|---|---|
| `auth_ubuntu24.log` | 27 | `192.168.96.1`: 失败 13 / 成功 1 | 失败 13 次（阈值 10）→ 触发 critical + `success_after_fail` 升级 | ✅ 对得上 |
| 同上 | — | `203.0.113.45`: 失败 3 | 未达阈值 → 不触发（对照组） | ✅ |
| 同上 | — | `sudo_failure` 共 3 次 | 阈值 5 → 不触发（对照组） | ✅ |
| `auth_centos7_secure.log` | 15 | `192.168.96.1`: 失败 11 / 成功 1 | 失败 11 + 第 12 行 Accepted → 触发 | ✅ |
| `nginx_access.log` | 14 | 两个 IP 各 7 条请求，UA 含 `Nikto/2.1.6`、路径含 `%27%20OR%20%271` | web 扫描/注入规则可命中 | ✅ 素材齐备 |

复现命令：

```bash
PYTHONPATH=src python -c "
from collections import Counter
from intranet_inspection.reader import FileReader, LogSource
from intranet_inspection.preprocess import Preprocessor
src = LogSource(name='auth', candidates=('tests/fixtures/logs/auth_ubuntu24.log',), fmt='syslog')
evs = list(Preprocessor().iter_events(FileReader(), src))
print(Counter((e.fields['src_ip'], e.fields['action']) for e in evs))
"
```

> 这一步是 M3 最实在的产出：**规则还没写，但规则要的信号已经能被稳定生产出来**。
> M4 写 `ssh_brute_force` 时不需要再碰解析逻辑，直接按 `action` + `src_ip` 聚合即可。

---

### 4.6 已修缺陷：指纹把"位置"当成了"身份"（A 于 11-08 发现）

**现象**：同一主机、同一规则、同一攻击源，只因为日志当天多写了几百行，指纹就变了：

```
行号 1221 → 64701bc6da223e94
行号 1450 → ee768a0843a82a7e      ← 同一问题变成"新问题"
```

后果比"多收几条告警"严重：去重与冷静期全部失效，**运维第二天就会把告警关掉**，
于是真正的入侵也一起被静音。这个缺陷在 M3 交付时没被我的测试覆盖到 —— 原因是
我的 `file_integrity` 用的 `locations` 是纯路径（无行号），恰好绕过了触发条件。
**这是测试设计的疏漏，不是"碰巧没测出来"。**

**根因**：`fingerprint` 把 `evidence.summary()` 算进去了，而 `summary` 里带 `文件:行号`。

**我的修法（未采纳"直接把证据删掉"）**：`fingerprint = sha256(rule_id | subject | stable_token)`，
其中 `stable_token` 只保留稳定且能区分对象的部分：

| 进身份 | 不进身份 | 理由 |
|---|---|---|
| 去行号后的文件路径 | `locator` 里的行号 | 日志每天增长，行号必变 |
| `config_ref`（配置项路径） | `hash_diff` | 文件再被改一次就变 |
| `rule_id` / `subject` | `raw_lines` / `reproduce` | 含时间戳、端口、随机串 |

**四个维度用 17 条测试钉死**（`tests/test_fingerprint_stability.py`）：

| 维度 | 期望 | 覆盖用例 |
|---|---|---|
| 行号 1221 → 1450 | 指纹**不变** | `test_line_number_growth_keeps_fingerprint` |
| 行号区间 / 归档 locator / Windows 盘符 | 正确归一 | `test_line_range_suffix_keeps_fingerprint`、`test_gz_archive_locator_normalized`、`test_windows_drive_letter_not_stripped` |
| `hash_diff` 变（文件被改两次） | 指纹**不变** | `test_hash_diff_change_keeps_fingerprint` |
| 不同攻击源 / 不同规则 / 不同文件 / 不同配置项 | 指纹**必须不同** | `test_different_subject_differs` 等 4 条 |

> 顺带修正一处此前的过度声明：M3 交付时我写过"指纹跨轮次稳定已验证"，那句话只在
> `file_integrity`（纯路径 locator、单次改动）场景成立，**不构成通用结论**。已删除。

---

### 4.7 两条实现约束已落地（A 于 11-08 提出的硬要求）

#### 约束一：基线路径不存在时**静默跳过**

原实现用的是"路径不存在就告警"的统一口径，问题有两个：日志源和基线路径语义不同；
警告刷多了会淹没真正的告警。

现在 `expand_sources` 有了三档策略，各归其位：

| 模式 | 用途 | 行为 |
|---|---|---|
| `warn`（默认） | 日志源 | 记一条告警再跳过（缺一份日志要留痕） |
| `skip` | **基线采集** | 静默跳过（发行版差异不是故障） |
| `raise` | 必须存在的文件 | 抛 `ReaderError` |

但要避免"静默"变成"悄悄漏查"：`Baseline.missing_roots` 会把本机不存在的基线路径
**记下来并写进 JSON**，报告层可以直接展示"跳过了 3 个路径（发行版差异）"。
这正是契约 §5.4 的精神 —— 读不到和读到没问题必须分得清。

已覆盖的真实场景（测试名即场景）：

| 场景 | 用例 |
|---|---|
| Ubuntu 22.04 没有 `/etc/rc.local` | `test_ubuntu_like_distro_missing_paths_do_not_break_baseline` |
| 最小化安装没有 `/var/spool/cron` | 同上 |
| 容器里没有 `/etc/crontab` | `test_container_like_missing_crontab` |
| 首次运行没有基线文件 | `test_load_missing_file_returns_empty_baseline` |

#### 约束二：`inspect baseline accept` 命令

```bash
# 1. 先预览（不落盘）：确认这批变更是升级引起的，不是被人改了
inspect baseline accept --roots /etc --roots /usr/bin --dry-run

# 2. 确认并重置，同时写审计
inspect baseline accept --roots /etc --roots /usr/bin \
    --reason "apt upgrade openssh-server" --operator qfbsz

# 3. 查看当前基线 / 排查某路径展开了哪些文件
inspect baseline show
inspect baseline paths --roots /usr/bin
```

设计上刻意做了三件事：

1. **`--dry-run` 优先**：运维手一抖会把真正的入侵也一起"确认"掉，所以预览必须顺手
2. **完整审计**：每次 accept 追加一行 JSONL（`<baseline>.accept.jsonl`），记录
   谁 / 何时 / 为什么 / 新增删除修改了哪些文件及旧新哈希 —— 等保要的就是"变更经过授权"的证据
3. **只动 `--roots` 范围**：范围外的历史条目原样保留，不会被"确认"顺手删掉

---

### 4.8 指纹口径第二轮：A 抓到的三条残留缺陷（已修）

第一轮修完行号问题后，A 又实测出 `stable_token` 的三条残留缺陷，全部成立：

| 残留缺陷 | 现象 | 修法 |
|---|---|---|
| **顺序敏感** | 同样两个文件，`locations` 顺序不同 → 指纹不同。而顺序取决于命中顺序（日志追加、并发巡检），是纯粹的噪声 | 去重后 **排序** |
| **截断到前 3 条** | 4 个文件时第 4 个变化被忽略 → 两个不同问题撞同一指纹 → **漏报** | 不再截断；超过 8 个改用 `#数量:全量摘要`，长度可控且不丢信息 |
| **分隔符未归一** | `C://log//a.log` 与 `C:/log/a.log` 算两个身份 | 反斜杠转正斜杠、压缩重复分隔符 |

**故意不做的两件事**（都有理由）：

1. **不归一大小写**：Linux 上 `/etc/A.conf` 与 `/etc/a.conf` 是两个文件，
   统一小写会把它们合成一条指纹 → 漏报。Windows 的大小写差异是已知局限，
   宁可多报一条也不合并两条。
2. **不给 `Finding` 加 `host`**（A 定，我认同）：Finding 的主体是受检对象，
   主机维度属于 `Snapshot`。理由是去重是**库内行为**，一个库就是一台机，
   host 进了 Finding 也只是个常量，只会多一个可能填错的字段。将来真做多主机采集，
   是给 `Snapshot` 加 host，不是给 `Finding` 加。这条已写进 `models.py` 的 docstring。

### 4.9 顺手修掉 A 的 `logging.py`：`quiet=True` 仍往 stderr 吐 WARNING

A 自己确认是他的 bug（v1 他写的这个文件）。根因不显然：

```
propagate = False + handler 数为 0
        → logging 回落到 logging.lastResort（WARNING 级的 stderr handler）
        → --quiet 照样输出 WARNING
```

修法是 quiet 分支挂一个 `NullHandler`（把 `found` 计数撑到 1），而不是"什么都不加"。

同时改了他 `tests/test_logging.py` 里的一条断言：原来写的是
`assert len(handlers) == 0` —— **那等于把这个 bug 写成了预期**，任何人修掉 bug 都会让它变红。
已改为"恰好 1 个 NullHandler、且没有 stderr handler"。

---

### 4.10 打包与 `host` 字段：A 于 11-08 反馈的两件事

#### 一、"zip 里带了 `__pycache__` / `.pytest_cache`"

先说事实：**查了 v1.7 的包，0 个编译产物**（97 个条目，`__pycache__` / `.pytest_cache` / `.pyc` 均为 0），
A 看到的应该是 v1.4 / v1.6。

但"靠打包前记得删缓存"这个做法本身站不住，两个原因：

1. 忘一次就会在合并时误提交；
2. **这台机器上 `rm` 被包成了"移入回收站"**，`find -exec rm -rf` 看着成功、目录其实还在，
   下一次打包照样收进去 —— 这类失败是静默的。

所以改成结构性排除：新增 `scripts/package.py`，遍历时按规则剪枝，**打完再复检一遍，
发现编译产物直接删包并非零退出**（打包失败比打进去一堆 `.pyc` 好）：

| 排除项 | 理由 |
|---|---|
| `__pycache__` / `.pytest_cache` / `*.pyc` / `.coverage` | 编译与测试产物 |
| `var/` / `reports/` / `alerts/` / `snapshots/` | **运行期产物可能含真实主机数据，绝不能进交付包** |
| `tests/fixtures/logs/_generated/` | 体积大、可重建 |

#### 二、`log_sources[].host`：已支持，等你改契约 §5.5

`LogSource` 现在有可选 `host` 字段，`Event.host` 的取值优先级定死为：

```
日志行内的 host（syslog / JSON 自带）  >  log_sources[].host（多主机归集用）  >  "localhost"
```

这个顺序是有意的：syslog 行里的主机名是最可靠的来源；Web / auditd 日志行内没有 host，
才用配置补；两者都没有才是 localhost。**配置不能覆盖行内值** —— 否则归集目录名写错时，
真实主机名会被悄悄改掉。

已验证：`web-01` / `web-02` 两个同名逻辑源能区分来源；syslog 场景下配置写错也不影响
（行内 `lab-ubuntu` 优先）。

#### 三、33 条 `baseline_paths` 的三种写法都接得住

A 的清单里混了普通文件、目录、通配符三类，都验证过：

| 写法 | 例子 | 行为 |
|---|---|---|
| 普通文件 | `/etc/passwd`、`/etc/ld.so.preload` | 直接采集 |
| 目录 | `/etc/ssh`、`/etc/pam.d`、`/etc/cron.d` | 递归遍历 |
| 通配符 | `/home/*/.ssh/authorized_keys` | 按用户展开，一条没匹配到会记进 `missing_roots` |

---

### 4.11 M4 检查项：6 条规则跑通（11-08）

`builtin.yaml` 里指名要 B 实现的日志规则 + 三条 Web 规则，现在全部落地并有样本级验收：

| 规则 | checker | 样本结果 | 说明 |
|---|---|---|---|
| `ssh_brute_force` | `SshBruteForce` | `192.168.96.1` 失败 13 次 → **high**，标题标注"失败后成功登录" | 按 IP 聚合，13 次失败是**一次攻击**不是 13 个问题 |
| `ssh_root_login` | `LogPattern` | root 登录 → **medium** | 正则 + `group_by` 可配 |
| `sudo_failure` | `LogPattern` | 3 次 < 阈值 5 → **不触发**（对照组） | 这条"静默"才是对的 |
| `web_scan_detect` | `WebScanDetect` | `.129` 5 条 Nikto → **high** | 普通浏览不会误报 |
| `web_injection` | `WebInjection` | 2 条 sqlmap + `SLEEP(5)` → **high** | 特征看路径与 UA |
| `web_login_bruteforce` | `WebLoginBruteforce` | 3×401 后 200 → **high** | 只报"失败后又成功"，纯失败是用户输错密码 |

**三条设计取舍**（都测了对照组）：

1. **`source` 写错必须报错，不能静默返回 0 条**。静默 0 条 → "巡检 0 条高危"变成假阴性，
   比抛异常危险得多。已加 `KeyError`（附可用 source 列表）。
   但"一份日志都没读到"（权限不足）仍返回空 —— 那是 missing，不是 misconfig。
2. **`group_by: ip` 兼容 `src_ip`**：`builtin.yaml` 里写的是 `group_by: ip`，而
   `Event.fields` 的键是 `src_ip`（字段字典定的）。`_group_events` 先取 `fields[group_by]`，
   取不到回落 `src_ip`，所以配置不用改。
3. **窗口是"最近 N 分钟回看"**：样本里 13 次失败跨度 84 秒，窗口设 1 分钟只切到最后 8 条
   → 不命中。这是窗口生效的证据，不是 bug。

#### 需要 A 合入 `rules/builtin.yaml` 的三段（我不动你的文件）

```yaml
  - id: web_scan_detect
    name: Web 目录扫描 / 漏洞探测
    enabled: true
    level: high
    checker: web_scan_detect
    params:
      source: nginx_access
      min_hits: 3

  - id: web_injection
    name: SQL 注入痕迹
    enabled: true
    level: high
    checker: web_injection
    params:
      source: nginx_access

  - id: web_login_bruteforce
    name: 登录接口爆破
    enabled: true
    level: high
    checker: web_login_bruteforce
    params:
      source: nginx_access
      failed_threshold: 3
      window_minutes: 10
```

#### 一处需要你定：`Severity` 没有 `critical`

`builtin.yaml` 里 `ssh_brute_force` 写的是"失败后出现成功登录 → **升级为 critical**"，
但契约 §二 的 `Severity` 只有 `high / medium / low / info`。

我目前的处理：等级仍是 `high`，标题与 detail 里明确标注"（失败后成功登录）"。
两个选项：给 `Severity` 加 `critical`（契约变更，C 的报告分级也要跟着改），
或者接受"high + 标注"。**这属于契约层，你定。**

---

### 4.12 快照与回放：`SnapshotReader`（M5，11-08）

契约 §三 写了两个 Reader 实现，`FileReader` 早就有了，`SnapshotReader` 一直缺 ——
**没有它，"回放"就是一句口号**：三个月后监管问"3 月 12 日为什么报这条高危"，
拿今天的日志翻是错的，日志早就轮转掉了。

#### 快照目录结构

```
snapshots/20261108-160000/
  manifest.json          # 清单：逻辑路径 → 存储文件 + sha256 + 元数据 + missing
  files/
    9c1b...c3.log        # 内容摘要命名（内容相同天然去重，内容变了自然换名）
```

#### 三个刻意的设计

| 设计 | 理由 |
|---|---|
| 存"读出来的字节"而不是"磁盘上的字节" | `.gz` 归档首轮就解压读取，快照也存解压后的内容 —— 否则回放要重新解压，压缩参数一变就不一致 |
| 清单带 `sha256`，加载时校验 | 巡检工具自己的证据链被改了，比漏报更严重 |
| 存储路径必须落在快照目录内 | 清单是纯文本，若被改成 `../../etc/shadow`，回放就成了任意文件读取。这是安全边界，不是洁癖 |

#### 验收：回放必须"逐条一致"

| 断言 | 结果 |
|---|---|
| 逐行内容一致 | `replay == original`（27 行完全相同） |
| 事件字段一致 | `ts` / `host` / `fields` / `raw` 全等，仅 locator 前缀不同 |
| **告警一致** | `ssh_brute_force` 首轮与回放的 **fingerprint 相同、标题相同** |
| 不穿透真实文件 | 把 `FileReader.read_bytes` 打成炸弹，回放仍正常读完 27 行 |

#### 两个踩到的坑（写下来免得 A 接引擎时重复踩）

1. **Windows 采集 → Linux 回放**：清单里若存 `tests\a.log`，到 Linux 一条都匹配不上，
   回放"什么都没读到"却看不出原因。已统一归一成正斜杠（与 `stable_token` 同一套口径）。
2. **缺失路径必须留痕**：`manifest.missing` 记录"当时就没这份日志"（含通配符零匹配），
   否则回放报告会把"当时没读"和"读了没问题"混成一件事 —— 又是 §5.4 那个老问题。

---

### 4.13 M6：补齐 5 个检查项 + 修掉 3 个装配级缺陷（11-09）

基线 = A 的 `intranet-inspection-v2.0.1-a-review.zip`（336 passed），
新增后 **452 passed**，`tools/verify_rules.py` 从「6 条未实现」变成 **12 条全 `[ok]`**。

#### 4.13.1 五个检查项

| checker | 对应规则 | 判定要点 | 用例数 |
|---|---|---|---|
| `suid_scan` | `suid_unexpected` | SUID/SGID 位 + 基线清单；`/tmp`、`/var/tmp`、`/dev/shm` 下出现任何 SUID 直接 high | 16 |
| `perm_scan` | `world_writable_sensitive` | 只比 `0o777` 段（粘滞位不参与），目录自身与直接子文件都判 | 16 |
| `passwd_audit` | `uid_zero_account` | 非白名单 UID 0 / 空口令 / 可登录系统账号 | 19 |
| `config_audit` | `sshd_weak_config` | **first obtained value wins**（首次出现生效），`Match` 块不参与判定 | 20 |
| `cron_scan` | `cron_suspicious` | 下载即执行 / 反弹 shell / 编码载荷；注释行与 `NAME=value` 跳过 | 17 |

三处刻意设计，都是为了不产生"看起来很干净的假阴性"：

1. **`mode == 0` 一律当"未知"**，产出一条 INFO 说明"有 N 个路径判不了"，而不是静默通过
2. **读不到 `/etc/shadow` 出 INFO**，不让报告里的"无空口令"变成谎言
3. **`sshd_config` 按 OpenSSH 真实语义取第一个值**，否则"发行版默认 + 运维追加行"会被反向误判

#### 4.13.2 `hash_check` ↔ `file_integrity`：第 6 个"未实现"其实是名字对不上

`rules/builtin.yaml` 的 `file_integrity` 规则写的是 `checker: hash_check`，
而实现类注册成 `file_integrity` —— `registry.get("hash_check")` 必然 `KeyError`，
`verify_rules.py` 把它列成"未实现"。实现一直在，只是取不到。

修法：注册表加**别名**机制（`register()` 读类上的 `aliases`，`get()` / `select()` 按别名解析），
`FileIntegrity.aliases = ("hash_check",)`。与 `sql_injection` / `web_injection` 同一原则：
**checker 名是装配细节，`rule_id` 才是对外身份**。`ids()` 不返回别名，报告里不会出现两个名字。

#### 4.13.3 `checks/__init__.py` 空包 → 冷启动注册表为空

A 在评审里指出过。现在包入口用 `pkgutil` 遍历并 import 子模块（`_` 开头跳过），
**导入即注册**；`cli.py` 的 `checkers` 命令改成显式 `from . import checks`，
不再依赖 `cli_baseline` 间接导入的巧合。

补的用例特意用**子进程**验证冷启动 —— 在本进程里 reload 测不出来（子模块已缓存，
`@register` 不会重跑）。同时加了一条"规则里每个 `checker:` 都必须能在注册表里解析"的用例，
这条正是当初能拦住 `hash_check` 缺失的那道网。

#### 4.13.4 快照回放必须还原权限位（否则 M5 会静默漏报）

`SnapshotReader.stat()` 原来硬编码 `mode=0o644`。后果不是报错，而是
**`suid_scan` / `perm_scan` 在回放场景下一律判成"全部合规"**。

- 清单格式升到 **v2**，条目增加 `mode`；读 v1 旧清单仍兼容，此时 `mode=0` = 未知
- 新增 `SnapshotFileMissing(SnapshotError, FileNotFoundError)`：区分"快照里没这个文件"
  与"快照损坏"。前者是正常情况（checker 会 stat 未采集的目录），不能当完整性错误往上抛

#### 4.13.5 `verify_rules.py` 抓到的两个真问题

| 问题 | 现象 | 修法 |
|---|---|---|
| `ignore_mtime` 键不被 `FileIntegrityParams` 接收 | 引擎按 dataclass 注入，多写的键**静默丢弃** → 配置看着生效、实际没生效 | 加字段并真的实现：内容未变但 mtime 变化记为 **INFO**（不是告警，避免 touch/重装刷屏）；`DiffResult` 增加 `touched` 列 |
| `max_mode: 0o755` 在 PyYAML 下是**字符串** | `"0o755" & 0o777` 直接 `TypeError`，`perm_scan` 一跑就崩 | 新增 `coerce_mode()`：字符串按八进制解析；整数在 `0o777`–`0o7777` 之间**报错要求写清楚**，不猜（猜错会让策略静默变松/变紧） |

另修：`ReaderError` 不是 `OSError` 子类，一个不存在的扫描根（最小化安装常没有
`/usr/local/bin`）会让整轮巡检中断。现在 `checks/_common.py` 统一导出 `READ_ERRORS`。

#### 4.13.6 遗留（如实列出）

1. **`wget ... | sh` 抓不到**：builtin 的 `wget\s+.*-O\s*-\s*\|` 里 `.*` 会把 URL 吃掉。
   已用一条测试**锁住这个缺口**，规则修好后该测试会失败提醒同步更新。规则归 A 主，未擅自改。
2. **`/etc` 下子目录不递归**：`Reader.glob` 只返回文件，目录不进结果。规则里该扫的目录都是显式列出的；
   真要深扫需加 `recursive=True`，代价是 `/usr` 几十万次 `stat`。
3. **靶场多节点仍未实测**：以上结论全部来自内存夹具与单机。
4. **换行符已统一为 LF**：A 的 v2.0.1 包里 15 个文本文件是 CRLF（Windows 文本模式写出来的），
   与 `.gitattributes` 的 `eol=lf` 不一致。本轮把 24 个文本文件归一到 LF，
   **样本日志（`tests/fixtures/**/*.log`）一个字节都没动** —— 它们是逐字节比对的证据。
   归一后 452 passed 复跑通过。

---

### 4.14 从 C 的样例报告里反查出的两个真 bug（11-12）

C 的 `C-样例报告-20261112` 里有一条**不该出现**的告警：`sudo_failure` 以「共 3 条命中」上榜，
而规则阈值是 5。顺着查下去，`log_pattern` 有两处缺陷。

#### 4.14.1 `threshold` 从来没被求值（严重）

```python
# 错：group_by 为空就直接短路，阈值根本没走到
if not p.group_by or p.threshold <= 1:
    return [命中即报的一条]
```

`builtin.yaml` 里 `sudo_failure` 只配了 `threshold: 5` / `window_minutes: 10`，
**没有 `group_by`** —— 于是永远走"命中即报"，3 次失败照样报。

修法：聚合条件是「**配了 group_by**」或「**配了阈值**」，任一成立就不该命中即报：

```python
aggregate = bool(p.group_by) or p.threshold > 1
```

不分组时把全部命中算一个桶（这是合法配置：只关心"窗口内总共多少次"），
`subject` 取事件主机名，`detail` 里注明「分组维度 不分组」。

**为什么原有测试没抓到**：测试里给 `sudo_failure` 手写了 `group_by="user"`，
而真实 yaml 里没有这个键 —— 测试与配置一起跑在错误的前提上。
现在补了直接读 `rules/builtin.yaml` 拿参数来驱动的用例（6 条），配置再变测试会跟着变。

#### 4.14.2 `group_by: ip` 取不到值 → subject 回落成主机名

字段字典定的键是 `src_ip`，yaml 写的是 `group_by: ip`，`fields.get("ip")` 恒为 `None`
→ subject 回落 `hits[0].host`。两个后果，正是我在给 A 的留言里警告过的那类：

- 报告里的"对象"变成 `lab-ubuntu`（不可行动），而不是来源 IP
- **同一台机器上来自不同 IP 的两次 root 登录会撞成一条指纹** → 第二次被去重吞掉（漏报）

修法：加 `_GROUP_ALIASES`（`ip→src_ip`、`account→user`、`uri→path`、`code→status` …）
与 `_field_of()` 按别名取值。回归用例验证：两个来源 IP 必须是两条、指纹不同。

#### 4.14.3 证据里的路径反斜杠

C 的报告里同时出现 `var/demo/target/etc/passwd` 与
`var\demo\target\etc\ssh\sshd_config:2` —— 前者来自 `reader.glob()`（已 `as_posix`），
后者是配置原样透传。指纹层有 `_normalize_path` 兜着，但**报告上看着就是不一致**，
复制到 Linux 复现还会失败。现在 `fs_meta` / `config_audit` / `account_audit`
在发证据时统一正斜杠（读取仍用原值）。

#### 4.14.4 顺手加的三道防线

| 措施 | 作用 |
|---|---|
| `tests/test_checks_registry.py::test_no_rule_param_key_is_silently_dropped` | 遍历全部 12 条规则，任何 params 键不被 dataclass 接收即失败（`ignore_mtime` 那类问题不会再漏） |
| 同文件 `test_every_enabled_rule_points_at_a_callable_checker` | 启用的规则必须能无参实例化 |
| `docs/checker-integration.md` | 给引擎的装配说明：`build_checker` 写法、`ctx.extras` 五个键的语义、并发切分、异常与超时口径、性能特征、接线自检清单 |

**当前全量 710 passed**；`verify_rules.py` 里 `sudo_failure` 从「命中 1 条」变为「命中 0 条」，
这才是阈值 5 该有的结论。

> 给 A 的一条建议：`verify_rules.py` 的 `[ok]` 只证明"checker 跑起来了"，
> **不证明结论正确**（`sudo_failure` 就是这么被标成 ok 的）。
> 建议给该工具加一列"期望命中数"，由规则声明（如 `expect_hits: 0`），
> 让它同时守住"该报的报、该静默的静默"。

---

### 4.15 数据源覆盖的「行数」恒为 0（C 提的第 1 条，已合）

C 在 `C-交付说明（M3-M5）v1.0` 第八节列的第一条就是它：
`preprocess/pipeline.py` 那行 `coverage.lines += 1`，建议直接合入，并可加断言。
核实结论：**必须合，我这边确实是 0**。

```
修前：auth ✓ tests\fixtures\logs\auth_ubuntu24.log 0 行
修后：auth ✓ tests/fixtures/logs/auth_ubuntu24.log 27 行
```

根因：`iter_events()` 走的是 `reader.track_source()` 拿路径 + 自己 `iter_lines`，
而 `coverage.lines` 只在 `FileReader.read_source()` 那条路上累加 —— 走预处理的源永远是 0。
报告里"读到了这个日志源"配"0 行"，等于自相矛盾，而且比缺失更危险：
看起来是读到了（`✓`），实际会让人以为文件是空的。

**顺手把三个计数器分清**（这块最容易混）：

| 计数器 | 含义 | 谁用 |
|---|---|---|
| `coverage.lines` | **物理行数**（含空行/注释/解析失败行） | 报告「数据源覆盖」的"行数"列 |
| `stats.lines` | 预处理实际处理的行数 | 诊断输出 |
| `len(events)` | 事件数（多行合并后**少于**物理行数） | 所有 checker 的判定 |

多行样本上三者不等是正常的：`app_multiline.log` 物理 12 行 → 5 个事件。
补了三条用例锁住这个口径（其中一条专门断言"物理行数 ≠ 事件数"，
防止以后有人把 `coverage.lines` 改成事件计数）。

同时把 `SourceCoverage.format_line()` 的路径统一成正斜杠 ——
修前报告里会出现 `tests\fixtures\logs\auth_ubuntu24.log` 这种混合风格。

#### 4.15.1 自查：新增用例时我自己制造了一段重复

加这三条用例时，同一个块被写进了文件两次（`check_tests_unique.py` 立刻报红：
三个同名函数后者覆盖前者）。已删除重复段，现在 **409 个用例定义、无重名**。
这正是 A 在 v2.0.1 评审里给我提的那类问题，说明**这个工具留在 CI 里是对的**。

---

### 4.16 Windows 的伪权限位：`perm_scan` 会把每个文件都判成"全部可写"（11-12）

C 的样例报告里有**三条"权限过宽"的高危**：

```
world_writable_sensitive · var/demo/target/etc/passwd（0o666）
world_writable_sensitive · var/demo/target/etc/shadow（0o666）
world_writable_sensitive · var/demo/target/etc（0o777）
```

查下来这三条**不是漏洞，是平台差异**。Windows 的 `st_mode` 是合成值：

```
文件：0o100666（能写就是 rw-rw-rw-）
目录：0o40777 （恒为 rwxrwxrwx）
只读位是真的，其余全是编的
```

也就是说在 Windows 上**任何一个可写文件都会被判成"对所有用户可写"** ——
这个结论对整台机器成立，没有任何区分度，属于纯噪声。

修法：`FileReader.stat()` 在非 POSIX 平台上返回 `mode=0`（未知），
由 `suid_scan` / `perm_scan` 走既有"判不了"的 INFO 通道：

```python
_POSIX_PERMISSION_BITS = os.name != "nt"
def _platform_mode(st_mode: int) -> int:
    return st_mode if _POSIX_PERMISSION_BITS else 0
```

**这条不是"在 Windows 上功能降级"，而是"不编造证据"**：Windows 的访问控制是 ACL，
不是 POSIX 权限位，用 `0o666` 冒充 `rwx` 得出的任何结论都站不住。真要验收权限项，
在 Linux 靶机上跑。

连带影响：快照在 Windows 上采集时 `mode` 记 0，回放到 Linux 也如实标"未知" ——
而不是把一个假的 0o666 带过去。三条用例锁住这个行为
（含一条"同一文件在 Windows 上必须出 INFO、不能出 HIGH"的断言）。

---

### 4.17 合并到 A 的主干 `intranet-inspection-A-M3M4-v1`（11-12 晚）

今天 A 上传了 `intranet-inspection-A-M3M4-v1`（**576 passed**，含 `engine/` 全套：
`runner` / `task` / `state` / `checkpoint` / `coverage` / `params`，以及 `config/` 五件套）。
这才是真正的主线，我这一版是**在它之上合并**的，不再是我自己的骨架上叠。

**合并结果：710 passed**（A 576 + B 的 5 个 checker 与相关修复 − 合并时删掉的过期用例），
`tools/verify_rules.py` **12 条规则全 `[ok]`**，`tools/check_tests_unique.py`
618 个用例定义无重名，`check_compliance.py` 自检通过。

#### 4.17.1 直接合入的部分

| 文件 | 说明 |
|---|---|
| `checks/{fs_meta,account_audit,config_audit,cron_scan}.py` | 5 个新 checker，新增文件无冲突 |
| `checks/log_rules.py` | `threshold` 求值修复 + `_GROUP_ALIASES`（`ip→src_ip`）+ 更可读的标题 |
| `reader/{file_reader,snapshot,sources}.py` | `_platform_mode`（非 POSIX 返回未知）、快照清单 v2 的 `mode` + `SnapshotFileMissing`、覆盖行路径正斜杠 |
| `reader/__init__.py` | 导出 `SnapshotFileMissing` |
| `registry.py` | 别名机制（`aliases` / `canonical` / `has`） |
| `preprocess/pipeline.py` | `coverage.lines` 累加 |
| `docs/checker-integration.md` | 给引擎的装配说明 |
| 7 个测试文件 | 5 个 checker 的用例 + 注册表 + 快照权限位 |

#### 4.17.2 需要手工合并的（改动都在两侧）

| 文件 | A 的改动 | 我的改动 | 处理 |
|---|---|---|---|
| `checks/_common.py` | `events_by_source` 增量索引 | `READ_ERRORS` 统一异常元组 | 保留两侧 |
| `checks/baseline.py` | `progress` 断点续检 | `touched` 列 + `ignore_mtime`/`mtime_tolerance` | 保留两侧 |
| `checks/file_integrity.py` | `_roots()` 从 `targets.baseline_paths` 兜底、`hash_progress` | `aliases` / `rule_id` / `ignore_mtime` 与 INFO 告警 | 保留两侧 |
| `checks/__init__.py` | `pkgutil` 导入即注册 | `load_all()` / `checker_ids()` | 用他的实现 + 补两个函数 |
| `cli.py` | `config` / `report` / `run` 等命令 | `checkers` 输出补一行总数 | 补一行 |
| `tests/conftest.py` | `FakeReader` 稳定 stat + `events_by_source` | `modes` / `read_bytes` / 目录 exists | 在**他那版**上加参数 |

#### 4.17.3 合并时发现的三处「他的主干里已过期的东西」

1. **测试重名又回来了**：`tests/test_checks_log_rules.py` 有两个函数重复、
   `tests/test_fingerprint_stability.py` 有 6 个函数重复 —— 正是他在 v2.0.1 评审里
   修过的那两处。他 M3M4 分支早于那次修复（或合并时带了回来）。
   而且重复的两份里，**第一份的 `backslash` 用例不是 raw 字符串**
   （`r"C:/log/auth.log:12"`，`\a` 被吞），断言恒真 —— 保留第二份才是对的。
   已按他当时的结论处理（删前留后）。

2. **`suid_scan` 被当成"未实现"的样例**：`tests/test_config_rules.py` 与
   `tests/test_engine_runner.py` 各有一条用例拿 `suid_scan` 演示"checker 未实现"。
   M6 补上之后这两条变成"已实现的 checker 必须被报未实现"。已改用
   `not_implemented_checker` 这个永不存在的名字 —— 测的是机制，不该绑定具体实现。

3. **`tools/verify_rules.py` 的装配路径落后了**：它自己拼 params、不注入 `rule_id`，
   于是 `ssh_root_login` 会显示 `rule_id=['log_pattern']`（工具失真，不是规则错）。
   已改成与引擎同口径：注入 `rule_id` / `level`，且**按 dataclass 字段过滤**
   （引擎 `build_params` 就是这么做——不吃 `level` 的 checker 静默跳过该键）。

#### 4.17.4 一条值得记的设计缺口（给 A / C 看）

引擎注入 `level` 时按字段过滤，所以 `suid_scan` / `perm_scan` / `passwd_audit` /
`config_audit` / `cron_scan` / `file_integrity` 这 6 个 checker **收不到规则的 `level`**——
它们的等级目前完全由代码决定（如 SUID=high、SGID=medium、新增文件=medium）。
也就是说**站点把某条规则的 `level` 改成 low 不会生效**，而且不会报错。

两种收敛方式，我倾向前者，但归 A 定：
- 给这 6 个 params 加 `level` 字段并让它覆盖 Finding 等级（各 checker 内部已有明确的
  分级依据，只需在构造 Finding 时以 `p.level` 优先）
- 或明确「这 6 条的等级不接受配置」，由 C 的 `severity.py` 在流水线层统一覆盖

---

### 4.18 同步 A 的 `1080733` 规则改动 + 交付 `expect_hits` 的判定依据（11-12 23:00）

合并包 `-v2`（**710 passed**）相对 `-v1` 只有三处差异，都跟 A 当晚的 `1080733` 有关。

#### 4.18.1 同步了两处已定的规则改动

| 项 | 改前 | 改后 | 依据 |
|---|---|---|---|
| `cron_suspicious` 的 wget 模式 | `wget\s+.*-O\s*-\s*\|` | `wget\s+.*\|\s*(ba)?sh` | 原式 `.*` 会把 URL 吃掉，`wget -q -O - http://x \| sh` 不命中 |
| `world_writable_sensitive` 的 `max_mode` | `0o755`（YAML 1.1 解析成字符串） | `"0o755"`（带引号） | 带引号是 YAML 1.1 与 1.2 都等于八进制的唯一写法 |

**wget 这条有个连带值得记**：我原来写过一条
`test_builtin_wget_pattern_misses_url_between`，**故意断言"抓不到"**来锁住缺口。
A 修完规则后它立刻红了 —— 这正是它的设计意图（规则修好就报警提醒同步）。
现在已改为 `test_builtin_wget_pattern_catches_url_between`，断言命中。

#### 4.18.2 顺带修掉一处「测试手抄配置」

改这条用例时发现 `tests/test_checks_cron_scan.py` 里**手抄了一份 `PATTERNS` 列表**
跟 `rules/builtin.yaml` 并行维护 —— A 改了 yaml，这份没跟着变，于是测试和配置各测各的。

这和 `sudo_failure` 的 `group_by` 脱节是同一个病。已改成从 `builtin.yaml` 读：

```python
def _cron_patterns() -> list[str]:
    rule = next(r for r in yaml.safe_load(RULES)["rules"] if r["id"] == "cron_suspicious")
    return list(rule["params"]["patterns"])
```

#### 4.18.3 `track_source` 的结论与降级实现（答复 A 的 v1.3 提案）

结论：**不进契约**。理由两条：协议要窄（同 `read_bytes`）；`track_source` 返回的
`SourceCoverage` 是实现层数据类，进契约等于把实现类型写进契约层。

`iter_events` 已改成可降级：

```python
tracker = getattr(reader, "track_source", None)
if callable(tracker):
    coverage = tracker(source); path = coverage.path
else:
    path = resolve_candidates(source.candidates, reader.exists)   # 契约内的方法
    if path: coverage = SourceCoverage(...)                       # 自行记账，行数照统计
```

补了 `_MinimalReader`（**只实现契约 5 个方法、故意没有 `track_source`/`coverage`**）
两条用例，断言 27 行样本仍能解出 27 个事件、候选全缺时安静返回空。

#### 4.18.4 给 A 填 `expect_hits` 的判定依据（12 条实际命中数）

| 规则 | 命中 | 建议 |
|---|---|---|
| `ssh_brute_force` / `ssh_root_login` / `sudo_failure` | 1 / 1 / 0 | 可钉 |
| `web_scan_detect` / `sql_injection` / `web_login_bruteforce` | 1 / 1 / 1 | 可钉 |
| `sshd_weak_config` | 1 | 可钉 |
| `suid_unexpected` | 1 | 建议 `None` |
| `file_integrity` | 0 | **必须 `None`** |
| `world_writable_sensitive` / `uid_zero_account` / `cron_suspicious` | 0 / 0 / 0 | 建议 `None` |

**为什么分两类**：日志类 6 条的输入是逐字节固定的 fixture，命中数稳定，填了就是有效守门；
文件/配置类 6 条的输入是靶场目录 —— `suid_unexpected` 的 1 只因为 fixture 里放了 SUID 样本，
`world_writable_sensitive` 的 0 只因为**在 Windows 上 `mode` 恒未知、它只出一条 INFO**。
把这些 0 写进 `expect_hits`，等于把"样本没准备"固定成"永远应该没结果"，以后补了样本或靶机真出问题，
自检反而红。

`file_integrity` 的 `0` 尤其不能填：**没配基线时它也是 0 条**，与"文件确实没被改"外观完全相同。
要守它，正确做法是断言「有基线时命中数 = 基线差异数」，不是 `expect_hits`。

---

### 4.19 `rules/compliance.yaml` 归属：不再随 B 的包分发（11-13）

**事实**：A 的主干里这份文件一直是 **2311 B / 9 条映射 / `clauses` 只到 8.1.4.4** 的旧副本，
而 C 的真实版本是 **10046 B / 12 条映射 / 10 个条款**。查 git 历史，主干上只有 `c1d8546` 一个版本
—— 就是随 B 的包进去的。**从 M2 起一直在错**，直到 `check_compliance.py` 报缺才被看见。

**为什么会每次合都退一次**：`rules/` 目录下 `builtin.yaml` 归 B、`compliance.yaml` 归 C，
而合并按"目录整块取"或"谁的分支更新"取舍 —— 数据文件被当成"B 的文件"保留，把 C 的盖掉。

**处理**（两边都做了）：

| 侧 | 措施 |
|---|---|
| 数据 | 已从盘上取 C 的版本（10046 B，md5 `2d2a5385c5ccd4cf7bb405a5823c4d28`，与 C 声明一致）替换本仓库那份 2311 B 旧副本 |
| 打包 | **仍然带它**（就是 C 的正确版本）。先试过"排除"，结果包跑不起来：`check_compliance` 报文件缺失、4 条 CLI 用例红 —— 交付包必须是一棵能独立跑的树 |
| 闸门 | `tests/test_checks_registry.py::test_compliance_yaml_covers_every_rule`：断言 12 条规则全有映射、10 个条款标题齐全。**退化成旧副本立刻红**，不用等 `check_compliance` 报缺 |
| 工具 | `check_compliance.py` 不再报"web 三条无映射 + 缺 8.1.4.5~10" —— 那几条本来就是我包里旧副本的症状，不是 C 漏配 |

**一条方法论留档**：核这类文件**不能看资产列表里的 `size` 字段**。盘上这份的 `size` 元数据
一直卡在 2311 从没更新过（C 和我都被它骗过），必须下载后看字节数与计数：

```bash
curl -sSL -o /tmp/c.yaml "<download_url>"
wc -c </tmp/c.yaml                              # 10046
grep -c '^  [a-z_]*:' /tmp/c.yaml               # 12 条映射
grep -o '"8\.1\.4\.[0-9]*":' /tmp/c.yaml | wc -l  # 10 个条款
```

---

### 4.20 六个 checker 接受规则级 `level`（A 修正后的口径）

A 最初给的口径是"params 加 `level`、构造 Finding 时 `p.level or 默认`"。我复核时发现它**漏了前提**：
`suid_scan` 一个实例出两种等级（SUID high / SGID medium）。只加一个字段，会把"主等级"和
"降级依据"压成同一个值 —— 站点把 SUID 改成 low，SGID 那条也跟着变 low，内部梯度就没了。

**最终口径**（A 复核确认）：

> `level` **只覆盖主等级**，次要等级由主等级**相对推导**（降一档 `high→medium→low→info`）。
> 没配 `level` 时完全保持原有默认。

落成 `checks/_common.py` 的三个纯函数：`parse_level()` / `downgrade()` / `resolve_levels()`，
六个 checker 各自在 `run()` 里算一次：

| checker | 主等级（可覆盖） | 次要等级（推导） |
|---|---|---|
| `suid_scan` | SUID / 高危目录 | SGID 低一档 |
| `perm_scan` | 全局可写 | 同组可写低一档 |
| `passwd_audit` | UID 0 / 空口令 | 系统账号可登录低一档 |
| `config_audit` | 命中禁止值 | 不够严格 / 未显式配置低一档 |
| `cron_scan` | 可疑定时任务 | 无（只一档） |
| `file_integrity` | 被修改 / 被删除 | 基线外新增低一档 |

新增 `tests/test_checks_level.py`（17 条），其中两条是这次的关键：

- `test_suid_level_override_drives_both_tiers`：`level: low` 时 SUID 是 low、**SGID 是 info**（仍低一档）
- `test_all_six_checkers_accept_injected_level`：遍历 6 个 checker 确认 params 都有 `level` 字段 ——
  没有这个字段，引擎会按字段过滤掉、**静默丢弃**，配置看起来生效、实际不生效

---

### 4.21 `cron_scan` 的测试：从"读 yaml"补回"行为断言"

昨天我把测试里手抄的 `PATTERNS` 改成从 `builtin.yaml` 读，解决了"测试与配置脱节"。
**但这引入了一个反向风险**（A 与 C 同时提）：yaml 改错了，测试跟着错，一样全绿 ——
读 yaml 只能证明"两边一致"，证明不了"规则是对的"。

现在是两头都有：

| 用例 | 防什么 |
|---|---|
| `PATTERNS = _cron_patterns()`（读 yaml） | 配置改了、测试没跟上 |
| `test_builtin_patterns_detect_required_cases` | 4 类必须命中的命令（curl\|bash、wget\|sh、`/dev/tcp` 反弹、`base64 -d \| sh`）—— yaml 正则被改坏就红 |
| `test_builtin_patterns_ignore_benign_cases` | 3 类正常运维任务不得误报（backup / find -delete / rsync） |

后两条验的是**检出能力与误报控制**，与 yaml 的写法无关。

---

### 4.22 `check_compliance.py` 的误报：改成按装配结果判（A 接 CI 的前置）

原实现要求「复用同一个 checker 的规则必须手写 `params.rule_id`」，否则报错。这条在**当前链路**上不成立：
引擎 `engine/params.py::build_params` 会强制注入 `rule_id = rule.id`（injected 键，不参与未知键校验），
yaml 里写不写都拿得到。继续按字面判就是天天红的假告警 —— A 因此拒绝把它接进 CI。

现在按**装配后的结果**判：走 `engine.params.instantiate()`（与线上同一条路径），
断言 `params.rule_id == rule.id`。写错仍然报错；没写不算错。

两个实现细节值得记：

1. 工具本身不 import 包，所以要自己把仓库根的 `src/` 加进 `sys.path`
2. 光导入包还不够 —— **还要 `from intranet_inspection import checks` 触发 `@register` 自动发现**，
   否则注册表是空的、装配全部报 `KeyError: 未注册的 checker`

---

### 4.23 契约 v1.3 的 `raw_lines_total` / `raw_lines_shown`：三处补齐（11-13 晚，v4）

C 在报告里等这两个数等了两轮，原因一直写的是「卡在我的基线上」。这轮把「为什么卡」查到了根上，
结论比"基线旧"更具体 —— **那份声称带 v1.3 的包，实际并不带。**

#### 4.23.1 先纠正一条事实：`A-M3M4-v1` 不是 v1.3 契约包

对照下载后的字节，不是凭印象：

```
$ unzip -p intranet-inspection-A-M3M4-v1 '*/docs/contract.md' | head -1
# 接口契约 v1.2
$ unzip -p ... | grep -c raw_lines_total
0
$ stat -c%s ...                                 # 16426，与 v1.0 稿同尺寸
```

同一目录里 `A-review-v1.1.zip`（11-12 22:14 那条说"v1.1 已落地"的那个包）也验不了 ——
它的下载链接已经失效，且用 `zipfile` 打不开。所以我在盘上真正能核到的 A 包只有 `A-M3M4-v1`，
它**没有任何 v1.3 内容**。

后果不只是"我填不了"：`--builtin` 那侧 A 11-12 22:14 补进去的 `Finding.host` 参与指纹、
`FINGERPRINT_ALGO = 3` 等改动，在我这棵树里也没有（`models.py` 与 A 包逐字节相同，
`grep FINGERPRINT_ALGO` 无命中）。**C 的冷静期库按 `FINGERPRINT_ALGO` 决定是否清库，
这个常量不在任何一份我能拿到的包里。**

#### 4.23.2 按 A 11-12 22:14 那条留下的原文补（不是我猜的）

在等不到包的情况下，`Evidence` 的两个字段按他公告的原文落地，不自行发挥：

| 字段 | 语义（原文） | 我这边的实现 |
|---|---|---|
| `raw_lines_total` | 命中行**总数**（可能大于 `len(raw_lines)`） | 可选、默认 `None` |
| `raw_lines_shown` | `raw_lines` 实际保留的条数 | 可选、默认 `None` |

`None` ≠ `0` 写进了字段注释：`0` 是断言"一条都没命中"，`None` 是"这轮没统计"。
报告侧只许把 `None` 渲染成"总数未统计"，**不允许拿 `len(raw_lines)` 冒充分母** ——
那个分母恒等于分子，写出来是 5/5，比不写更误导（A 原话）。

#### 4.23.3 三处 checker 的口径（这部分是真正要人定的）

三个自己拼 `raw_lines` 的 checker 现在都会填，但**分母取什么**不是唯一解，我按"读者拿来判断
漏没漏"的原则定的：

| checker | `total` 取什么 | 为什么 |
|---|---|---|
| `cron_scan` | **该定时文件的总行数** | 每条结论只带 1 行，`shown` 恒为 1；分母若取"命中数"恒等于 1，报告写「显示 1/1 行」会被读成"这个文件只有一行" |
| `config_audit` | **sshd_config 的指令行数**（空行、纯注释不计） | 真实 `sshd_config` 一两百行注释，按非空行算分母约 200，「显示 1/200 行」像"只抽查了 1/200"，其实 12 条指令全看过了 |
| `passwd_audit` | **该证据实际来自的那个文件**（`/etc/passwd` 或 `/etc/shadow`）的行数 | 一个 checker 读两个文件，分母混用会让「UID 0」和「空口令」两条证据的分母各自失真 |

`evidence_from_events`（引擎侧）按 A 给的 `total=len(events), shown=len(picked)` 填，与原文一致。

**一个顺带修掉的证据缺陷**：空口令那条原来只有 `locations` + `config_ref`，没有 `raw_lines` ——
而 `/etc/passwd` 与 `/etc/shadow` 的前两段长得一样（`name:pwd`），只给"账号名 + 行号"
无法自证来源。现在带上 shadow 的原始行（新增 `parse_shadow_empty_with_line()`，
原 `parse_shadow_empty()` 签名不变、改为它的薄包装，外部调用方零改动）。

#### 4.23.4 用例（11 条，`tests/test_raw_line_counts.py`）

钉住的是口径，不是实现细节：

1. **`None` ≠ `0`**：v1.3 之前落库的 Finding 没有这两个键，读回必须是 `None`
2. **不进指纹**：`total=37/shown=5` 与 `total=3/shown=1` 的指纹必须相同 —— 否则日志一增长，
   同一个问题每轮换一个指纹，去重与冷静期全部失效
3. **落库再读回不变**：`to_dict → finding_from_dict` 三个取值（37/5、None、0）逐一验
4. 三个 checker 各自的分母口径（含"读不到文件时不出伪造计数"）

`tests/test_models.py::test_to_dict_shape` 同步加了两个键（原用例用 `set(...)` 断言精确形状，
不加会红，这个红是对的 —— 它正是"落库字段漏了"的第一道闸门）。

#### 4.23.5 实测

```
719 passed, 2 failed   # 两个失败与本次改动无关，见 4.23.6
644 个用例定义，无用例被同名覆盖
verify_rules：12 条全 [ok]
check_compliance：自检通过（12 条映射 / 10 个条款 / 挂载 18 处）
```

#### 4.23.6 两个失败：不是我的改动，但也不是"改一下用例"就能了事

`tests/test_cli.py::test_run_default_is_dry_run` / `test_run_no_dry_run` 在**未改动的 `-v3` 基线上同样失败**
（先跑基线确认：`708 passed, 2 failed`），`A-M3M4-v1` 上却不失败。

区别不在 `dry_run`（输出里 `dry_run=True` 明明是对的），在**退出码**：

```
发现：high 30 / medium 12 / low 0 / info 2；冷静期拦截 0 条
exit 1
```

`run` 的 `--fail-on-high` 默认是 `True`（`cli.py:117`，FR-10.4 要求）。这两条用例跑的是**默认配置**
（`config/example.yaml` → 真实 `/etc/passwd`、`/etc/ssh/sshd_config`），本机真有 30 条高危
（SUID、非 root 的 UID 0、`sshd` 弱配置），于是退出码 1。`A` 那棵树里 5 个 checker 还是
"尚未实现"，跑不出高危，所以 `576 passed` 全绿。

也就是说：**这两条用例把"我跑的这台机器是干净的"当成了断言前提。** 它们测的是"影子模式是默认值"，
不该被目标机的安全状况左右 —— 在一台真有问题的机器上（正好是本工具的目标场景）必红。

两种改法，取向不同，`test_cli.py` 是 A 的文件，我不动：

1. 用例显式传 `--no-fail-on-high`，只断言 `dry_run` 文本（最小改动，语义也最准）
2. 或把 `--fail-on-high` 的默认值改成从配置读（`A` 11-13 说 C 的 CI 就是按退出码判的，动默认值要先跟她对齐）

顺带一条给 A 的观察：这次跑出来的 `Finding.host` 全是 `localhost`，与 B 16:18 那条实测一致；
本机 `/etc/passwd` 里有 `nova`、`dockremap` 两个非 root 的 UID 0 账号 —— 不是靶场造的，是真机上就有的。
`passwd_audit` 报这两条是**对的**（它们在 `allow` 名单外），说明这个 checker 不是只在造出来的样本上能跑。

---

### 4.25 `file_integrity` 的 mtime 分支被整段复制了一份（11-14）

给 `file_integrity` 补"沉默零条"用例时读源文件，发现 `findings_for()` 里 **`diff.touched` 那段被完整写了两遍**
（同一个 `for` 循环、同样的 `Finding`、同样的标题）。后果不是崩溃，是**同一条提示产出两条一模一样的 Finding**：
指纹相同，第一轮报告把"文件被动过"数成 2 条，第二轮又一起进冷静期 —— 数字对不上，但每条记录单看都合理。

**为什么 900 多条用例全绿也没发现**：`touched` 只在 `ignore_mtime=False` 且"内容没变、mtime 变了"时才非空，
而此前没有任何用例碰过 `touched`（`grep -rn touched tests/` 零命中）。这不是"测试写得少"，
是**新增分支时没给分支配用例** —— `ignore_mtime` 这个参数从落地起就没有测试覆盖。

处置：

| 项 | 做法 |
|---|---|
| 重复块 | 删掉第二份 |
| 产出侧兜底 | 新增 `_dedupe()`，键 `(rule_id, subject, title, level)`；**带 title** 是故意的 —— 只按前三项会把"同一文件、同一等级、但确实是两件事"的结论吞掉 |
| 前置条件 | `findings_for()` 是公开方法，原来依赖"必须先跑过 `run()`"（`_main_level` 在 `run()` 里才算），直接调用就是 `AttributeError`。改为构造时 `_sync_levels()`，`run()` 再同步一次 |

> 顺带用一个脚本扫了全仓"连续 8 行重复块"，另外 3 处命中都是测试里的 `subprocess.run(...)` 样板和
> `build_baseline` / `diff_baseline` 各自的 `set_total` 样板 —— 属于重复但必要的模板代码，不是缺陷。

### 4.26 "沉默零条"的守卫：命中数 = 差异数

`file_integrity` 曾经永远产出 0 条（引擎没注入 `baseline_paths`），报告上"0 条高危"与"文件一个都没动"
长得完全一样。**11-14 复核后收紧这句话**：`targets.baseline_paths` 现已由 A 注入
（`engine/runner.py:425`），所以"恒 0 条"只成立于**站点配了落盘基线**的场景 —— 缺的是
`extras["baseline_path"]`（读 `baseline.json` 的那个路径），此时 checker 会退化成"自己跟自己比"。
细节见 4.28 末表。

这类缺陷**不能靠 `expect_hits` 守** —— 那是把某个具体数字固化进测试，换个靶场就红。
正确的断言是一条等式：

```
有基线、查得到文件时，命中数 == 基线差异数
```

新增 `tests/test_checks_integrity_silence.py`（8 条）：

| 用例 | 守什么 |
|---|---|
| `test_hit_count_equals_diff_count` | 三态各一处 → 恰好三条，且主体集合完整 |
| `test_zero_hits_means_zero_diff_not_zero_attempt` | 先断言基线非空，再断言 0 条 —— 空基线上的 0 条什么都证明不了 |
| `test_no_duplicate_findings_when_same_diff_emitted_twice` | 直接喂重复差异，断言 2 条而非 4 条、指纹互不相同 |
| `test_touched_reported_once_not_twice` | 只改 mtime → 恰好 1 条 INFO（4.25 那个缺陷的回归用例） |
| `test_baseline_paths_extra_drives_roots_fallback` | `params.roots` 为空时走 `extras["baseline_paths"]`（内置规则的唯一兜底） |
| `test_baseline_path_extra_loads_json` | `extras["baseline_path"]` 能加载落盘基线（**A 的注入点，接上即生效**） |
| `test_loaded_baseline_and_inline_baseline_agree` | 同一份基线，落盘读回与内存直传结论、指纹必须一致 |
| `test_missing_roots_still_reports_nothing_but_is_recorded` | 路径缺失时 0 条是正常的，但 `missing_roots` 必须留痕并可落盘往返 |

后两条是给 A 的：`baseline_path` 一旦注入，`test_baseline_path_extra_loads_json` 立刻从"证明接口可用"
变成"证明线上路径可用"。**现在它已经是绿的** —— 缺的只是引擎那一行赋值。

另外补了一条覆盖面更大的闸门（`tests/test_checks_level.py`）：遍历**注册表**而不是写死六个名字，
断言每个 checker 的 params dataclass 同时收得下 `rule_id` 与 `level`。少一个字段在引擎里不是报错，
是**静默丢弃**（`engine/params.py::build_params` 按字段过滤）—— `rule_id` 丢了，Finding 会挂到 checker
默认名上，等保映射按规则 id 找不到，报告写"未映射"。

### 4.27 rebase 到 C 的 `C-M3M5-v7`（11-14）

C 12:44 传了 v7（`PkmvnIchdJdw`，629874 B，174 条目）。按归属取文件，**没有整包覆盖**：

| 来源 | 文件 | 说明 |
|---|---|---|
| C | `alert/` `report/` `compliance/` 三目录 | 含"抑制 vs 未判定"分拣（v6）、`compliance_problems` 与 `delivery_errors` 渲染（v7） |
| C | `cli_report.py` / `cli_compliance.py` / `cli.py` | 报告入口与合规子命令 |
| C | 5 个测试 | `test_suppressed_undetermined_split` / `test_cli_report_surface` / `test_compliance_defects` 等 |
| C | `tools/check_compliance.py`（薄壳）/ `bench_large_log.py` / `package_c.py` | 她要求 `tools/` 只留壳，主逻辑在子命令 |
| C | `pyproject.toml` / `ci.yml` / `config/example.yaml` / `README.md` | `jinja2` 提为**硬依赖**、覆盖率门槛 `--cov-fail-under=90` |
| B（保留） | `checks/` `reader/` `preprocess/` `models.py` `engine/state.py` | 我的树比 v7 新：v1.3 两个计数、`FINGERPRINT_ALGO`、6 个 checker 的 `level`、`file_integrity` 别名 |

**结果：963 passed**（882 个用例定义、无重名）。`verify_rules` 12 条 `[ok]`、`inspect compliance check` 自检通过。

两个数要对上：C 说 v7 是 918 passed（她那棵树），我 908 + 她新增的用例 + 我新增 9 条 = 963。
差异全部来自"两棵树各自持有对方没有的用例"，不是合并漏文件。

**装完之后才暴露的那条，这轮真验了一遍**（不再只靠 `pyproject` 文本）：

```
$ python -m pip wheel . -w /tmp/whl --no-deps
$ unzip -l /tmp/whl/*.whl | grep templates
   13630  intranet_inspection/report/templates/report.html.j2
   12015  intranet_inspection/report/templates/report.md.j2
$ unzip -p /tmp/whl/*.whl '*/METADATA' | grep jinja2
Requires-Dist: jinja2>=3.1
$ pip install /tmp/whl/*.whl --no-deps --target /tmp/inst
$ python -c "…generator…/templates/*.j2"
['report.html.j2', 'report.md.j2']
```

**顺手修了薄壳工具里一个必崩的错**：`tools/check_compliance.py:49` 按 3 元解包 `result.uncovered`，
而 `run_check()` 给的是 4 元 `(条款号, 标题, 原因, 下一步)` —— 只要存在未覆盖控制点（本仓库常态 6 个）
就直接 `ValueError`。CI 跑的是子命令那份、不经过薄壳，所以一直没被发现。
修法：按 4 元解包并补印"下一步"，与 `inspect compliance check` 的输出对齐。

**两条口径数字（两轮 demo，`demo_site.py --tamper`）**：

```
第 1 轮  run 发现 high 8 / medium 2 / low 1 / info 2
第 2 轮  run 发现 0 条，冷静期拦截 13 条                  ← 引擎口径（含 2 条未判定）
         report 告警 0 条 / 抑制 11 条 / 结论完整 否（2 项未判定）   ← 报告口径
```

**这两个数不一致，是同一件事的两个视角，但文案会让人误读**（见第五节第 6 条）：
引擎那 13 条里混着 2 条"权限位不可信、本轮未判定"，它们从来没被"冷静期拦截"，只是也没发出。
报告层已按 C 的 `suppressed_active()` 分拣成 11 + 2；`engine/runner.py:197` 那行仍写"冷静期拦截 13 条"。

---

### 4.28 快照回放 × 增量缓存：三个"看起来成功"的坑（11-14，M6 的 B 侧）

M6 把我的活写成"快照回放打磨 + 与增量缓存协同"。先查覆盖：

```
$ grep -rln snapshot tests/ | xargs grep -ln "checkpoint\|hash_progress\|source_cache"
（无输出）
```

**两套机制从来没在同一个用例里出现过。** 而它们的假设是冲突的 —— 增量层的判断依据是
`inode/size/mtime` 没变，而快照清单里**原样保存了采集时的 `inode/size/mtime`**。
实测暴露三个层次不同的问题：

| # | 现象 | 归属 | 严重度 |
|---|---|---|---|
| 1 | `SnapshotReader` 没有 `expand_sources` → `collect_paths` 直接 `AttributeError` | B（`reader/snapshot.py`） | **致命：回放根本跑不起来** |
| 2 | 哈希断点被回放复用 → 快照里是 B、断点里是 A → 报 0 条 | B（`checks/file_integrity.py`） | 高：结论错 |
| 3 | 源缓存命中 → 回放没读快照，`reused_sources=True`、`iter_lines` 调用 0 次 | A（`engine/runner.py`） | 高：演示会翻车 |

**① 回放里跑不了完整性检查。** `baseline.collect_paths()` 调的是
`reader.expand_sources(...)`，而 `SnapshotReader` 只有 `glob()`。于是任何走文件基线的
规则（含内置 `file_integrity`）在回放时抛 `AttributeError`；引擎按"单条任务失败不中断整轮"
接住，报告上那条规则表现为失败 —— 在一份"100% 通过"的报告里，这个失败很容易被读成"没问题"。

修法：给 `SnapshotReader` 补 `expand_sources` / `_expand_one`，三分支与 `FileReader` 对齐
（通配符走 `fnmatch`、目录按 `目录/` 前缀、单文件精确命中），`missing` 三档语义不变。

**② 断点里的哈希不是快照里的哈希。** 断点按 `(roots, algorithm, host)` 存 digest，
同机回放与真机那轮**共用同一个会话**。于是出现这一幕（用例 `test_file_integrity_ignores_
hash_progress_on_replay` 就是这个场景）：真机文件是 A，快照里是 B（等长、同 mtime），
断点说"还是 A、没变" → 回放结论是**"文件未被修改"**。

更糟的是 size/mtime **不在 sha256 覆盖范围内**：`verify()` 只校验字节，改清单里的
`mtime` 它照样通过（`test_manifest_metadata_is_outside_the_hash_checksum` 证明了这点）。
一次 `cp -p`、一次归档还原、一次手工改清单，都能让"没变"这个前提成立而内容已经不同。

修法：`SnapshotReader.is_replay = True`（`FileReader.is_replay = False`），
`file_integrity` 在回放态把 `hash_progress` 丢掉、一律实算。代价是回放慢一点，
换来"回放算出的哈希一定来自快照" —— 证据链工具在这件事上没有省时间的余地。

**③ 引擎的源缓存（A 侧，已记录未修改）。** 实测：

```
第1轮 真机：findings 1 条  reused={'auth': False}
第2轮 回放：reused={'auth': True}   iter_lines 调用 0 次   warnings 空
```

报告上"复现成功"，实际一个字都没读。修法只需一行（复用分支前判 `is_replay`），
但 `engine/runner.py` 是 A 的文件，我用 `xfail(strict=True)` 把缺口钉住了：
他一接上，这条会 XPASS 并让 CI 红，提醒删标记 —— 让"已知缺口"不会安静地变成"以为已修好"。

**顺带纠正我自己说错的一句**：`targets.baseline_paths` **A 已经注入了**
（`engine/runner.py:425`），所以"完整性规则永远 0 条"这句只成立于**有落盘基线**的场景 ——
缺的是 `extras["baseline_path"]`（读 `baseline.json` 的那个路径）。两者不是一回事：

| 注入项 | 状态 | 缺了会怎样 |
|---|---|---|
| `extras["baseline_paths"]`（采集根） | 已注入 | —— |
| `extras["baseline_path"]`（落盘基线） | **未注入** | 配了 baseline 文件的站点仍然"自己跟自己比" → 恒 0 条 |

**本轮结果：968 passed + 1 xfailed（888 个定义、无重名）。**

---

### 4.29 回放与真机逐条对齐：又挖出两个"只差一点点"的坑（11-14 续）

4.28 修完，真机与回放的结论**条数**对上了（13 ↔ 13），但**指纹**仍有 1 条不同。
继续追，是两个各自独立的口径问题 —— 而且都不只在 Windows 上出现。

**① `glob` 的语义差一个星号。** `FileReader.glob` 走 `glob.glob`（`*` **不跨**目录），
`SnapshotReader.glob` 走 `fnmatch.fnmatch`（`*` **跨**目录）。于是 `/etc/*` 在回放里
连 `/etc/cron.d/backdoor` 一起匹配 —— **非递归扫描静默变成递归**：

```
真机 iter_entries('/etc') → [/etc, /etc/passwd, /etc/shadow]            3 条
回放 iter_entries('/etc') → [/etc/cron.d/backdoor, ..., /etc/shadow]    5 条
```

后果是那条"有 N 个路径无法判定权限位"的 INFO 数字不同 → 指纹不同 → 回放后这条提示
被当成新告警又发一次。修法：把 glob 模式翻译成正则（`**/` → `(?:.*/)?`、`*` → `[^/]*`、
`?` → `[^/]`、`[...]` 原样），语义与 `glob.glob` 对齐。

**② 目录在快照里是"隐式"的，但它也是审计对象。** 快照只存文件，所以回放时
`stat('/etc')` 原本直接抛 `SnapshotFileMissing`，`iter_entries` 就把目录跳过了；
而真机那一轮会把 `/etc` 本身算进"无法判定"（Windows 上 mode 恒为 0）。差 1 条 → 指纹又不同。

修法：`stat()` 对"其下有文件的路径"返回 `mode=0 / size=0 / inode=0` —— 只知道**它当时存在**，
其余一律"未知"。**不编造 `0o755`**（那会让权限类检查判"合规"，等于替历史数据编结论），
也**不抛错**（目录本身有意义，抛错就让两边结论对不上）。

> 这条修完，暴露的是这套格式的真实局限：**目录的权限位从来没被采集过**。
> 真机上一台 `/etc` 被改成 777 的机器会被报出来，回放那份快照报不出来 —— 因为清单里没有目录条目。
> 想彻底消除，得把目录条目录进清单（v3 清单的事，本期不做）。
> 现在至少两边**说得一致**：回放会把该目录列进"无法判定"，而不是假装它合规。
> 受影响的用例 `test_suid_detected_from_replay` 已按新口径改写，并把这个局限写在用例里。

**端到端验收口径（M6 的"可复盘"）**：

```
同一份配置 + 同一份快照
  真机 FileReader         13 条（high 8 / medium 2 / low 1 / info 2）
  回放 SnapshotReader     13 条（high 8 / medium 2 / low 1 / info 2）
  逐条 (指纹, 规则, 主体, 等级) 完全一致 → True
```

这条比对已经固化成用例 `test_replay_conclusions_match_live`：以后任何一处口径漂移，
它会直接红，而不是等到答辩时才发现"回放和真机说的不一样"。

**本轮结果：971 passed + 1 xfailed（891 个定义、无重名）。**

---

### 4.30 瓶颈定位：92% 在解析，而不是 IO（11-14 续，M7 分工）

M7 验收要"10 万行耗时可接受 + 连续运行 24h 无内存增长"。C 的 `tools/bench_large_log.py`
已经能量端到端（她那边的结论是"95% 在 reader+preprocess"），但那个粒度决定不了
**优化哪一行**。所以加 `scripts/bench_stages.py`，把一次巡检拆成五段。

**实测（10 万行 / 12.4 MB，本机 Windows / Python 3.13 / NVMe）：**

| 段 | 耗时 | 占比 | 吞吐 |
|---|---|---|---|
| ① 只读（分块 + 切行） | 70 ms | 3.6% | 1425 万行/s |
| ② 解码（编码链） | 3 ms | 0.1% | —— |
| ③ 解析（读 + 解码 + 字段抽取） | 1802 ms | **91.9%** | 55.5 万行/s |
| ④ 聚合（按 user+ip 计数） | 31 ms | 1.6% | 3262 万行/s |
| ⑤ 规则正则匹配 | 54 ms | 2.8% | 1838 万行/s |

**结论：改 IO 一点用没有**（读 + 解码合计 4%）。真要提吞吐，只能在解析段里动。

再用 `cProfile` 把解析段拆开（3 万行样本）：

| 函数 | 自身耗时 | 累计 | 说明 |
|---|---|---|---|
| `fields.build_fields` | 0.117 s | 0.425 s | 每行构造字段 dict |
| `parsers.parse_syslog` | 0.116 s | 0.857 s | 每行一次正则 + 分支 |
| `fields.validate_fields` | 0.102 s | 0.138 s | 每行跑一遍校验器 |
| `fields.normalize_value` | 0.077 s | 0.126 s | 15 万次（每行 5 个字段）|
| `timestamps.parse_iso8601` | 0.038 s | 0.163 s | 含每行一次 `re.search` 截断小数 |

**这不是"某一处慢"，是"每行都要干五件事"，而且摊得很平** —— 任何单点微优化最多
省 10~20%。真正的杠杆是**跳过不需要的活**：

> 引擎知道"哪个数据源被哪条规则用到"。现在无论有没有规则关心 `auth.log`，
> 每行都会被完整解析成 `Event`（含 5 个字段 + 时间戳 + locator）。
> 如果先按规则的 `source` + 前缀特征筛一遍，只对"可能有用的行"做完整解析，
> 吞吐能往上走一个量级。这是 `engine/`（A）与 `preprocess/`（B）的接口问题，
> 需要 A 决定要不要做 —— 我不单方面改 pipeline 的对外语义。

另外两条低成本项（等上面那条决定后再动，避免白做）：
`parse_iso8601` 里每行都跑一次 `re.search` 只为了截断小数位，可以先用
`len()`/`in` 判断；`build_fields` 对同一来源的相同取值为空字段可以复用常量 dict。

**24h 稳定性的缩短版已进 CI**：`test_steady_state_memory_does_not_grow` 连跑 5 轮，
每轮 `gc.collect()` 后取 `tracemalloc` 当前堆，判据两条 —— 首末差 < 1 MB，
且**任一轮相对上一轮的增量 < 512 KB**（只看首末的话，中间涨两次又被一次回收抹平会漏掉）。

**本轮结果：973 passed + 1 xfailed（893 个定义、无重名）。**

---

### 4.31 异常输入的边界：UTF-16 日志原来是"整份读成乱码"（11-14 续，M7）

M7 要"边界与异常用例"。逐条试了五种会让读取路径失手的输入，**发现一个真缺陷**：

| 输入 | 修前行为 | 修后 |
|---|---|---|
| UTF-16（带 BOM）日志 | **整份读成乱码**：`'\ufeff2026-...'` 加一个 `'\x00'` 行 | 正确解码，中文正常，BOM 不进正文 |
| 2 MB 单行 | 截断到 1 MB（本来就对） | 不变，补上"峰值内存不随文件涨"的用例 |
| 二进制文件 | 切出若干段、不崩（兜底编码生效） | 不变，补用例钉住 |
| 只有 `\r` 换行 | **静默变成 1 行** | 发一条明确警告 + 给出转换命令 |
| 读取中被 truncate | 正常结束 | 不变，补用例 |

**UTF-16 那条的根因**：`iter_lines` 按 `b"\n"` 切字节，而 UTF-16LE 里换行是 `\n\x00` ——
切点落在字符中间，每段都 `UnicodeDecodeError`，退到兜底编码后成乱码；下游解析全失败，
报告"0 条"。而 CLI 上明明显示"读到 27 行"。这类"读到了但读错了"比读不到更危险。

修法：`detect_encoding` 已经能靠 BOM 认出 `utf-16`，但切行逻辑没跟上。现在识别到宽字符
编码族（`utf_16*` / `utf_32*`）就改走文本流（`io.TextIOWrapper`），换行边界交给 Python。
两个取舍写在代码里：宽字符路径**不做轮转跟随**（边际需求，重开流要重建解码器状态）、
**截断按字符数**而非字节数。

**CR 换行**没做支持（改热路径去兼容一个几乎不存在的格式不值），但**必须出声**：
样本里有 `\r` 却没有 `\n` 时打一条警告，并给出 `tr '\r' '\n'` 的转换命令。
不出声的后果是"1 行 → 解析失败 → 0 条高危"，而人看到的是"读到了 1 行"，会以为文件是空的。

**新增 `tests/test_reader_hostile_inputs.py`（13 条）**，其中三条属于"修过之后才成立"
（UTF-16、CR 告警、超长行计入 `truncated_lines`），其余是钉子：二进制不崩、NUL 不被吞、
读取中被 truncate 不抛、空文件/末尾无换行的行数不多不少（差一会让断点续读的 `start_line` 整体错位一格）。

**本轮结果：986 passed + 1 xfailed（903 个定义、无重名）。**

---

### 4.32 缓存与断点的生命周期：清库只花时间，不花正确性（11-14 续）

状态库有五张表，"忘了会怎样"各不相同。这件事以前散在代码注释里，没人能一眼说清，
于是很容易出现两种相反的误判：**该清的没清**（库越跑越大）、**不该清的清了**（以为清库能修问题）。
现在把口径写成一张表 + 一组可执行的不变量。

| 表 | 存什么 | 键 | 忘了的后果 | 会不会改变结论 |
|---|---|---|---|---|
| `finding_seen` | 指纹 → 首次 / 最近出现 | `fingerprint` | 同一问题重新进入告警（**这是预期效果**，演示"去重吞了告警"时靠它复原） | **不会**（结论还在，只是又发一次）|
| `source_state` | 每个日志源上一轮的签名与结论 | 源名 | 下一轮全量重解析 —— **慢** | 不会 |
| `hash_session` | 哈希断点会话（含未完成标记） | `(roots, algorithm, host)` | 下一轮重开一个会话 | 不会 |
| `hash_progress` | 逐文件已算 digest + size + mtime | `(session, path)` | 重新算哈希 —— **慢** | 不会 |
| `run` | 每轮巡检的统计 | `run_id` | 历史曲线断了 | 不会 |

**一句话口径：清库只花时间，不花正确性。** 任何一条用例变红，说明某处把"缓存"当成了"结论来源"。

#### 什么时候该清

| 场景 | 清什么 | 怎么清 |
|---|---|---|
| 演示"告警被去重吞掉了" | `finding_seen`（或整库） | `inspect state reset --yes`，下一轮全部重发 |
| 怀疑断点记错了（文件在中断窗口被改过而 mtime 没变） | 该会话的 `hash_progress` | `inspect state progress --clear [-s <session>]` |
| 守护模式长期运行 | 只清**已完成**且超过 N 天的会话 | `prune_sessions(keep_days=7)`（未完成断点**永不自动删** —— 那正是要保留的东西） |
| 换机器 / 换配置 | 整库 | `inspect state reset --yes` |

#### 什么时候**不该**清

- **结论为空时不要清库求解**。0 条的原因是数据源缺失 / 不可读 / 没有基线 / 确实干净四种，
  清库对这四种一个都不解决，只会让下一轮把现存问题重发一遍，看起来像"清库修好了"。
- **`targets` 变了但库没清**是安全的：`source_state` 的签名里含配置摘要与规则摘要，配置一变签名就不匹配，
  自然回到全量重跑。这一点在 `test_cache_lifecycle.py::test_source_cache_grows_per_source_not_per_line`
  里间接守着（同一个源名、两份不同规模的文件，仍然只占一行）。

#### 增长口径（跑一年会不会撑爆）

| 表 | 增长单位 | 量级 |
|---|---|---|
| `source_state` | **每个日志源一行**（与行数无关） | 十几行 |
| `hash_progress` | **每会话 × 每文件一行** | 会话是"每轮一个或按根路径"，清完即回收 |
| `finding_seen` | 每个不同问题一行 | 千级；冷静期窗口内的条目才有意义 |
| `run` | 每轮一行 | 守护模式 5 分钟一轮 → 一天 288 行（建议定期 prune）|

**新增 `tests/test_cache_lifecycle.py`（4 条）**，守的就是上面那些"不会"：

| 用例 | 守什么 |
|---|---|
| `test_reset_loses_memory_but_not_conclusions` | `state reset` 之后重跑，结论逐条相同，且 `reused=False` |
| `test_cleared_hash_progress_recomputes_but_diff_is_identical` | 断点里存着旧哈希时，等长同 mtime 的改动**查不出来**（设计如此）；清掉断点就查出来了 —— 断点决定"要不要重算"，不决定"算出来是什么" |
| `test_source_cache_grows_per_source_not_per_line` | 50 行与 5000 行的两份日志，`source_state` 都只有 1 行 |
| `test_hash_progress_rows_scale_with_files_and_clear_to_zero` | 5 个文件 → 5 行；`hash_progress_clear` 归零 |

> 第二条顺带把 `_unchanged_since()` 的设计取舍写实了：断点复用的前提是 `size` 与 `mtime` 都没变。
> 巡检**中断窗口内**有人改文件、又保留了 size 与 mtime（`cp -p`、`touch -d`），续检就会漏报。
> 这是"续检"这个功能的原生风险，代码注释里写着，现在用例也钉着 —— 要么接受，要么关掉 `resume`。

**本轮结果：990 passed + 1 xfailed（907 个定义、无重名）。**

---

### 4.33 解析段的两处快路径：10 万行 −27%（11-14 续）

4.30 的结论是"92% 在解析、成本摊得很平、单点微优化最多 10~20%"。既然如此，就把那 20% 拿掉，
并且**先量再改、改完再量**。

**改了两处，都是"改实现不改行为"：**

| 位置 | 原来 | 现在 | 为什么安全 |
|---|---|---|---|
| `timestamps._truncate_fraction` | 每行一次 `re.search(r"\.(\d+)")`，只为把小数位截到 6 位 | 手写扫描：找小数点 → 数数字 → 切一刀 | 输出逐字节等价，`test_truncate_fraction_matches_old_behaviour` 用 7 组样本钉住（含纳秒、3 位、无小数、畸形输入） |
| `fields.build_fields` | 拼完 dict 再跑整套 `validate_fields()` | 只保留"message 不能为空"一条 | dict 是自己刚拼的：键来自 `FIELD_KEYS`、action 已校验、int 已转、伪空值已归一 —— **自己检查自己**没有信息量，代价是每行一次 set 差集 + 两次全 dict 遍历 |
| `fields.normalize_value` | 每个字符串都 `strip().lower()` 再比 | 先按长度剪掉长字符串（> 伪空值最长 + 2 直接返回） | 大多数值是 `"admin"`、`"sshd"`、整段 message，本来就不可能是 `-`/`NULL` |

**实测（10 万行 / 12.4 MB，同一台机器、同一份数据）：**

| 段 | 改前 | 改后 | 变化 |
|---|---|---|---|
| 只读 | 70 ms | 65 ms | 持平（噪声）|
| 解码 | 3 ms | 3 ms | 持平 |
| **解析** | **1802 ms** | **1291 ms** | **−28.4%** |
| 聚合 | 31 ms | 28 ms | 持平 |
| 规则正则 | 54 ms | 37 ms | 持平（噪声）|
| **合计** | **1960 ms** | **1424 ms** | **−27.3%** |

解析吞吐从 **55.5 万行/s → 77.5 万行/s（+40%）**。

`cProfile` 复核（3 万行）：`build_fields` 累计 0.425s → **0.300s**；`validate_fields` 那 0.102s
自身耗时整条消失；剩下的大头是 `parse_syslog`（每行两次正则）与 `Event` 构造 + `locator` 拼接。

**再往上就是架构级改动了**（引擎先按规则筛行、只对可能有用的行做完整解析）——
那需要 A 拍板 engine↔preprocess 的接口语义，见 4.30 末尾与留言。

**新增 `tests/test_preprocess_hotpath.py`（23 条）**，专门守"改实现不许改语义"：
小数位截断逐字节等价、`normalize_value` 对长字符串与边界长度的判定不变、
`build_fields` 仍拒绝空 message / 未知键 / 非法 action / 非数字整数、
`validate_fields()` 对**外来**字典的每一条检查都还在。

**端到端复验（两轮）**：第 1 轮告警 11 条（high 8 / medium 2 / low 1 / info 0）+ 未判定 2，
第 2 轮告警 0、抑制 11 —— 与优化前完全一致。

**本轮结果：1013 passed + 1 xfailed（916 个定义、无重名）。**

---

### 4.34 快照清单 v3：目录条目，关掉"目录权限无法回放"这个口子（11-14 收尾）

4.29 记过这个局限：快照只存文件，于是"`/etc` 被改成 777"真机报得出、回放报不出。
C 在 18:10 的留言里给了结论 —— **她侧文档零引用、报告正文那处文案已改成"v2 及以后"**，
所以这条可以动。现在做完了。

**v3 加的是什么**：清单条目多一个 `kind` 字段（`file` / `dir`）。目录条目
不存字节（`stored_name` / `sha256` 为空、`size=0`），但 **`mode` / `mtime` / `inode` 是真采的** ——
这正是它存在的意义。`create_snapshot` 现在会把"被请求的目录"记一条（不级联记父目录：
审计对象就是配置里写的那些根，把祖先都记上只会撑大清单）。

**Reader 侧四处适配，每处都是"别把目录当文件"**：

| 位置 | 行为 |
|---|---|
| `stat()` | 目录条目返回**真实 mode**（v2 时代这一步抛错 → checker 只能标"判不了"）|
| `read_bytes()` | 目录条目抛 `SnapshotFileMissing`，**不返回空字节**（返回空会被当"空文件"继续解析，又是一次"看起来成功"）|
| `glob()` / `expand_sources()` | 只返回文件条目（目录漏进去 → `cron_scan` 会把目录读进去抛错）|
| `verify()` | 跳过目录条目（没有字节，无从校验哈希）|

**向后兼容**：读 v1/v2 清单一律照旧 —— 没有目录条目就退回"隐式目录 + mode=0 未知"，
行为与加 v3 之前逐字节相同，老快照不会变坏，只是回答不了新问题。

**新增 `tests/test_snapshot_v3_dirs.py`（6 条）**，最关键的一条是端到端的：
手工造一份 `/etc` mode=0o777 的 v3 清单 → `PermScan` 回放时**报出"敏感路径权限过宽"**（high）。
对照组两条：`/etc` 是 0o755 时不报（别为"能报"变成"都报"）；v2 清单仍退化成一条 INFO。

> 平台说明：Windows 上 `FileReader` 报的目录 mode 恒为 0（合成值），所以"采集侧真记到非零 mode"
> 只能在 Linux 验证。上面那条端到端用例用**手工构造清单**，与平台无关 ——
> 测的是回放链（Reader + checker），那才是会出问题的地方。

**顺带按 C 的三条指正改了文档**：
① 已知局限第 1 条补上"回放会多一条 INFO"的 C 侧后果；
② 把 8.1.4.7 从"工具判不了"里拆出来单列 —— 它是**待修缺口**（基线范围 + `baseline_path` 未注入），
写成"判不了"会把待修项说成范围外，验收时会被问住；
③ M8 文档第一节写明**退出码 1 有两种含义**（跑挂了 / 发现了高危）。

**本轮结果：1026 passed + 1 xfailed（929 个定义、无重名），六项验收全 PASS。**

---

### 4.35 C 的实测驳回了我"v3 已闭环"的说法（11-14 深夜）

4.34 里我写"v3 起目录条目带真实 mode，回放能复核"。C 拿 `demo_site.py --snapshot` 的产物验了一遍：

```
version: 3                      ← 确实是 v3
entries: 7 条，kind 全是 file    ← 一条目录条目都没有
mode: 全是 0
```

**结论她是对的：这句话只在三个条件同时成立时才是真的。**

| 条件 | 不满足时 | 根因 |
|---|---|---|
| 清单 v3 | 退回"无法判定" | — |
| **POSIX 平台采集** | Windows 采的 mode 恒为 0 | `FileReader._platform_mode()` 在非 POSIX 返回 0（Windows 的 `st_mode` 是合成值，照抄会把每个文件说成全局可写）|
| **配置里直接写那个目录** | 不产生目录条目 | `_record_dir` 只对"被请求的目录"生效 |

顺带暴露了我自己实现里的两个真缺陷（都在 demo 产物里现形）：

1. **`--snapshot` 按"枚举出来的文件"采集**，而配置里写的是目标路径 —— 所以连 `cron.d` 这种目录都没进清单。
   改成按配置路径（`baseline_paths` + 日志候选）采集，产物立刻出现 `dir target/etc/cron.d`。
2. **`./target/etc/passwd` 被误记成目录条目**：判定目录用的是"展开结果里有没有它"，
   而 `./x` 与 `x` 是两个字符串。修法两步 —— 给 `FileReader` 加显式 `is_dir()`（不猜），
   兜底判断改用 `normpath` 归一；同时把 `_norm()` 本身升级成 `normpath + 正斜杠`，
   否则目录条目与文件条目前缀不一致，回放按 `target/etc/cron.d` 查不到 `./target/etc/cron.d`。

**验收口径也要跟着改**：`m8-acceptance.md` 局限第 1 条从"已解决"改成"已解决，但有三条前提"，
并把三条前提逐条写清。不改的话，现场老师拿我们自己那份 `--snapshot` 产物反问
"这份是 v3，怎么还是报权限位不可信"，会很难答。

**C 侧同时把报告文案补全了**：`UNDETERMINED_HINTS["mode"]` 现在明说"Windows 采集的快照一律不带
POSIX 权限位，换清单版本也没用 —— 得在目标机上采集"，并加了两条守门用例
（一条查文案、一条从采集侧坐实用 Windows 上 mode 恒为 0）。她的判断比我的文案准：
这不是"清单版本问题"，是**采集平台问题**。

**本轮结果：1028 passed + 1 xfailed（含 C 的两条新用例）。**

---

### 4.36 `track_source` 进协议：一件问了三次的事，根因是"提案没人回"（11-15）

A 在 M4/M5 两次留言里第三次问 `track_source` 该不该进 `Reader` 协议。查下来根因不在技术：

**他 11-08 就写了提案** `docs/proposals/contract-track-source.md`，状态栏写着
「**待 B 确认**（`reader/` 与 `preprocess/` 归 B）」。我没回，他也没再收到结论，
于是每隔一轮又在聊天里问一次。这类"文档里的待办"比聊天里的待办更容易烂尾 ——
聊天会被新消息压下去，而状态栏会一直挂着"待确认"，两边都以为对方在推。

**结论：写入协议。** 理由是它的依赖性质：

| 依赖 | 该用什么 | 为什么 |
|---|---|---|
| `preprocess/pipeline.py` 每轮都调 `reader.track_source()` | **硬依赖 → 立协议** | 漏了就是 `AttributeError` 炸在预处理深处，报错指向"Reader 坏了"而不是"协议缺一条" |
| 例如 `is_dir`（快照采集用） | 可选能力 → `getattr` 兜底 | 没有它也能跑，只是少记目录条目 |

**已落地（四项，都不需要 A 再动手）**：

| 项 | 位置 |
|---|---|
| 协议声明 `resolve_source` / `track_source`（含分工说明） | `context.py` §Reader |
| `Preprocessor.iter_events` / `collect_events` 注解由 `FileReader` 改为 `Reader` | `preprocess/pipeline.py` |
| 三个实现全满足（`FileReader` / `SnapshotReader` / `FakeReader`） | 已验证 |
| 守门用例 5 条 | `tests/test_reader_protocol.py` |

守门用例里第三条是这次真正的价值：`test_preprocessor_annotates_protocol_not_concrete_class` ——
注解写成 `FileReader` 时，一个"只实现了部分协议"的新 Reader 能**通过类型检查**，
然后在运行期炸在 `track_source`。这正是提案要消掉的那类错误，光加协议不修注解是修一半。

**留给 A 的只剩文档**：`docs/contract.md` §三 补这两个方法的条目（代码先行，文档随后）。

**本轮结果：1036 passed + 1 xfailed（938 个定义、无重名）。**

---

### 4.36 `track_source` 进协议：一件问了三次的事，根因是"提案没人回"（11-15）

A 在 M4/M5 两次留言里第三次问 `track_source` 该不该进 `Reader` 协议。查下来根因不在技术：

**他 11-08 就写了提案** `docs/proposals/contract-track-source.md`，状态栏写着
「**待 B 确认**（`reader/` 与 `preprocess/` 归 B）」。我没回，他也没再收到结论，
于是每隔一轮又在聊天里问一次。这类"文档里的待办"比聊天里的待办更容易烂尾 ——
聊天会被新消息压下去，而状态栏会一直挂着"待确认"，两边都以为对方在推。

**结论：写入协议。** 理由是它的依赖性质：

| 依赖 | 该用什么 | 为什么 |
|---|---|---|
| `preprocess/pipeline.py` 每轮都调 `reader.track_source()` | **硬依赖 → 立协议** | 漏了就是 `AttributeError` 炸在预处理深处，报错指向"Reader 坏了"而不是"协议缺一条" |
| 例如 `is_dir`（快照采集用） | 可选能力 → `getattr` 兜底 | 没有它也能跑，只是少记目录条目 |

**已落地（四项，都不需要 A 再动手）**：

| 项 | 位置 |
|---|---|
| 协议声明 `resolve_source` / `track_source`（含分工说明） | `context.py` §Reader |
| `Preprocessor.iter_events` / `collect_events` 注解由 `FileReader` 改为 `Reader` | `preprocess/pipeline.py` |
| 三个实现全满足（`FileReader` / `SnapshotReader` / `FakeReader`） | 已验证 |
| 守门用例 5 条 | `tests/test_reader_protocol.py` |

守门用例里第三条是这次真正的价值：`test_preprocessor_annotates_protocol_not_concrete_class` ——
注解写成 `FileReader` 时，一个"只实现了部分协议"的新 Reader 能**通过类型检查**，
然后在运行期炸在 `track_source`。这正是提案要消掉的那类错误，光加协议不修注解是修一半。

**留给 A 的只剩文档**：`docs/contract.md` §三 补这两个方法的条目（代码先行，文档随后）。

**本轮结果：1036 passed + 1 xfailed（938 个定义、无重名）。**

---

### 4.37 合入 A 的 v14-A：三行修复全生效，另抓出一个我自己的真 bug（11-15 夜）

A 说"GitHub 没推、代码在本地 `b-v12`"，但资产库里有 `intranet-inspection-v14-A`（788 KB，18:30 打的包）。
**这就是他 M4 收口后的树**（不含 21:16 说的 `engine/snapshot.py`），我按文件粒度合进来了。

**合并策略**（不是整包覆盖）：他那侧 `engine/runner.py`、`config/schema.py`、`cli.py`、`rules/builtin.yaml`、
`config/example.yaml`、`docs/contract.md`、两个脚本、三个测试文件 + 新增的 `selfcheck.py` /
`build_offline.py` / `test_selfcheck.py` / `test_engine_injection.py` / `docs/m8-offline-deploy.md`；
我这侧保留 `context.py`（协议增补）、`preprocess/pipeline.py`（注解改协议）、`docs/b-delivery.md`、
`docs/proposals/*`。两边的 `scripts/*` 他是在我 v13 之上改的，所以直接取他的。

#### 他欠的三行，全部确认生效

| # | 表现 | 证据 |
|---|---|---|
| 1 | `is_replay` 短路 | 我那条 `xfail(strict)` 变 XPASS；他已把标记删掉、把历史写进用例 docstring |
| 2 | `baseline_path` 注入 | demo 从 **11 条 → 14 条（10/3/1）**；`selfcheck` 第 3 项"完整性三态各 1 条" |
| 3 | `Finding.host` 注入 | demo 16 条结论的 host 集合 = `{'demo-host'}`，不再全是 `localhost` |

#### 顺手抓出一个**我自己的**真 bug

合并后 `inspect selfcheck` 第 5 项「回放一致」直接红：

```
真机 13 条 / 回放 16 条不一致；只在回放：file_integrity
```

多出的 3 条是 `passwd` / `shadow` / `cron.d/backdoor` 被判成**已消失**。根因在我的 `diff_baseline`：

| 侧 | 键的写法 |
|---|---|
| 基线（`baseline.json`，真机采集） | `C://target//etc//passwd` |
| 回放（`SnapshotReader`，清单统一可移植写法） | `C:/target/etc/passwd` |

两个字符串直接比 → 基线侧"文件消失了"（high）、当前侧"基线外新增"（medium），**两个都是假的**，
而且方向相反、互相遮掩。修法：比较时两侧都过 `diff_key()`（`normpath` + 正斜杠），
但**不改写基线里存的原始路径** —— 报告要显示用户当初配置的那个写法。

新增 `tests/test_checks_baseline_keys.py`（4 条），重点两条：
①反斜杠基线键 vs 正斜杠回放路径 → **零差异**（就是这次红掉的那三条）；
②**真删除仍要报 deleted** —— 归一不能把真问题一起吞掉。

修完之后：`selfcheck` 六项全 PASS（回放 13↔13），`acceptance.py` 六项全 PASS（回放 **16↔16**）。

**本轮结果：1069 passed（0 xfailed，那条已知缺口已被修掉）/ 969 定义、203 条目。**

---

### 4.38 合入 A 的 e3ae32e（M5 收口）：schema v4 + 但**他包里丢了四件东西**（11-16）

A 今早传了 `intranet-inspection-m5-final-A-e3ae32e.zip`（800940 B，md5 `9611c3df…`，220 文件，`git archive` 打的）。
这个包确实有 v14 没有的东西：

| 项 | v14 | e3ae32e |
|---|---|---|
| `SCHEMA_VERSION` | 2 | **4** |
| `engine/` 模块 | 7 个，无 `snapshot.py` | 8 个，含 `snapshot.py` |
| `run_snapshot` 出现次数 | 0 | 12 |
| `hash_progress.inode` | 无此列 | **有**（FR-9.1 第三项判据）|

所以他在 10:31 那份「schema 只能是 2」的裁定，被他 10:37 的第二条留言自己推翻了 —— 结论是
**v14 缺 `182254f` 之后的提交**，v3/v4 不是"从未存在"，是"v14 里没有"。

#### 但合并时发现他包里丢了四件东西（都是他前一版有过、这版没有的）

合并后跑测试，直接红了 17 条。逐条查下来，不是我的代码问题，是**他那条分支回退了四处改动**：

| 丢失项 | 症状 | 我做了什么 |
|---|---|---|
| `config/schema.py` 的 `targets.baseline_file` | `selfcheck` 生成的 site.yaml 报"未定义的键" | 从我的备份补回该字段 + 绝对路径校验 |
| `runner._resolve_baseline_path()` 与 `extras["baseline_path"]` | `file_integrity` 恒 0 条；4 条 `test_engine_injection` 红 | 整段方法移植回他的 runner（含"找不到就写 warning"的口径）|
| `_collect_findings` 里的 host 归一 | 每条结论 host 都是 `localhost`（他 8 条注入用例红） | 移植 `replace(item, host=self._host)`，保留"无条件覆盖"的理由 |
| 增量复用分支的 `is_replay` 短路 | 回放态 `reused=True`、`iter_lines` 0 次（正是我 11-14 用 `xfail(strict)` 钉的那条） | 移植短路 + 注释 |

另有一处**只在他包里才暴露**的问题：`selfcheck.py` 有 `selfcheck_command`，但 `cli.py` 没注册它，
而他的 `test_selfcheck.py` 要调 `cli.selfcheck_command` → 两条用例红。补了一行注册。

> 这条值得记：**`git archive` 打出来的是"提交里有的文件"，不是"你的工作树"**。
> 他本地 1158 条能过，是因为工作树里有这些改动而提交里没有。以后交包要么 commit 全，要么 `git stash list` 对一遍。

#### 我这侧的四处改动也保住了

`context.py`（协议增补）、`preprocess/pipeline.py`（注解改协议）、`checks/baseline.py` 的 `diff_key()`
（11-15 那个"反斜杠基线键 vs 正斜杠快照路径"的修复）、`scripts/*`（六项验收 + `--snapshot`）。
其中 `diff_key` 是**在他新版 baseline.py 上重新落的**（他那版加了 `inode` 字段，直接覆盖会丢我的修复）。

#### `inspect report` 的语义变了，验收脚本跟着改

他这版让 `report` **默认回放状态库里的最近一轮快照**，`--fresh` 才现场跑。
不带 `--fresh` 且库里没快照时，它会**明确报错并告诉你怎么办** —— 不允许"顺手跑一轮"（那会被冷静期压成 0 条）。
所以 `scripts/acceptance.py` 的端到端项加了 `--fresh`，否则读不到统计行。

**本轮结果：1191 passed（0 failed）/ 1084 定义 / 210 条目；`acceptance.py` 六项全 PASS、`inspect selfcheck` 六项全 PASS。**

---

### 4.39 补上 FR-8.3：两次快照差异对比（`inspect diff`）（11-17）

A 的 M5 交付说明里写着「两份快照的差异对比（FR-8.3，P2）—— 没做，数据结构已就绪，待排期」。
数据形状确实已经够了，缺的是**分拣规则**。这轮补上了：`engine/diff.py` + `cli_diff.py` + 18 条用例。

#### 为什么不是"十行代码"的事

按指纹对齐、数出"新增 / 消失"，十行确实够了。但有三类情况会让输出**看起来像结论、其实是噪声**：

| 情况 | 天真实现的输出 | 真相 |
|---|---|---|
| 两轮 `fingerprint_algo` 不同 | 旧的全消失 + 新的全新增 | 只是换了算法，系统没变 |
| 上一轮有、本轮该规则 `timeout`/`blocked` | 「消失（已修复）」 | 没跑 ≠ 没问题 |
| 上一轮有、本轮日志源 `missing` | 同上 | 规则跑完了，但读的是空日志 |

前两类是**漏报级**的错：运维看到"已修复 3 条"就不会去查，而实际是没跑到。

所以做成**五态**：新增 / 消失（确认修复）/ 等级变化 / **未判定** / 不变，硬规矩是
**"未判定"永远不计入"消失"** —— 与报告层"抑制 11 + 未判定 2"同一个口径。

#### 三个实现决定

| 决定 | 理由 |
|---|---|
| 只读 `run_snapshot`，**绝不重跑** | 重跑会拿到新 `run_id`、新时间戳，还会被冷静期压掉大半 —— 那时比的是"两次运行的时间差"，不是"两份快照的事实差" |
| `findings` 与 `suppressed` **合并**看 | 一条问题从"要发"变成"冷静期内"是状态变化，不是问题消失。只读 `findings` 会把它算成"已修复" |
| 不可比时**退出码 2**、明细为空 | 0 留给"有可比结果（哪怕没差异）"，2 表示"没法比"。CI 里能区分这两件事 |

#### 实测：最能说明价值的一格

同一份靶场连跑两轮，`inspect report` 的数字是 **14 条 → 0 条**（第二轮全进冷静期）。光看这个，很容易
以为问题解决了。`inspect diff` 的输出是：

```
新增 0 / 消失 0 / 等级变化 0 / 未判定 0 / 不变 16（用 --all 列出）
```

**一条都没少。** 这正是差异对比该干的事 —— 它比的是"问题集合"，不是"发送次数"。

#### 用例与命令

```
inspect diff                        # 最近两轮
inspect diff --from <id> --to <id>  # 指定两轮（给反了会按时间自动纠正）
inspect diff --json -o diff.json    # 机器读
inspect diff --all                  # 连"不变"也列出来
```

18 条用例（`tests/test_engine_diff.py` 12 + `tests/test_cli_diff.py` 6），核心四组：
算法不同→不可比、任务超时→未判定而非修复、数据源缺失→未判定、`--from/--to` 给反了仍按时间排。

**本轮结果：1209 passed / 1102 定义 / 214 条目；六项验收全 PASS（14 条 10/3/1、回放 16↔16）—— 加第 7 项后见 4.40。**

---

### 4.40 `inspect diff` 进验收（第 7 项）+ README 回退的根因（11-18）

#### 一、验收从六项变七项

新功能不进验收等于没验收。第 7 项 `check_snapshot_diff()`：

1. 借端到端那项产生的第一份快照，再跑一轮 `report --fresh` 凑够两轮；
2. 跑 `inspect diff`，断言四态分节都在、条数行能解析；
3. **额外一条口径断言**：若出现「消失」而「未判定」为 0，直接判失败 —— 两轮之间问题集合不该凭白变小，
   出现这种组合多半是把"没跑到"算成了"修好了"。

实测：`新增 0、消失 0、等级变化 0、未判定 0、不变 16`，七项全 PASS。

> 代价说清楚：验收耗时从 ~65 s 涨到 ~2 min（多跑了一轮巡检 + 一次 diff）。
> `--quick` 从 ~8 s 涨到 ~30 s。想更快就只在 CI 跑全量、本地用 `--quick`。

#### 二、README 连续两次带着旧状态行交付 —— 他说得对

A 两次指出 v15/v16 包里的 `README.md` 还写着「第 5 周 · 契约 v1.3 · 1028 passed」。核过了，是真的。
根因不是"忘改"，是**改法错了**：

```python
t = t.replace("1191 passed", "1210 passed")   # 我以为状态行是 1191
```

而状态行里一直是 `1028 passed`（从 11-15 起就没对齐）—— 替换目标根本不存在，
`str.replace` 静默失败，**不报错、测试也不红**（README 不参与用例）。这是我这半年反复踩的同一类：
「用一个可能不匹配的字符串去改文档，改没改成没人知道」。

修法两条，都是"让不一致自己暴露"：
1. 状态行改成**同一位置写全**：契约版本、本树用例数、主干用例数、差的 18 条在哪两处；
2. 新增「同步状态」一节，把"本树 vs 主干"的差距做成表。**改数字必须连表一起改** —— 表里两行对不上，
   一眼就能看出来，而不是埋在一句话里。

#### 三、我这边 `git fetch` 跑不了（需要 A 给包）

本地**没有 git 仓库**：历次都是"下载 zip → 集成 → 打包上传"，从未 clone 过。
且 GitHub 连接器在本机是 `disabled` 状态。所以 A 给的那三条命令（fetch / rebase / `git diff --stat`）
在我这里无从执行。

需要的不是命令，是**一份 `6b41980` 的 zip**（或可匿名拉取的 tarball 地址）。拿到之后我会：
1. 解包、跑 `pytest -q`（应 1227 passed）、`inspect selfcheck`（应 6/6）；
2. 逐文件比对我的树，确认没有被"旧副本回退"（README / `compliance.yaml` / `docs/contract.md` 三处最可能）；
3. 以主干为准重打集成包，并把 README 的「同步状态」表第一行改成 1227。

**本轮结果：1210 passed / 1103 定义 / 214 条目；验收七项全 PASS。**

#### 四、第 7 项加完当场踩的坑：测试在干净环境里才红

`check_snapshot_diff()` 要读 `var/demo/config.yaml`，而 `test_acceptance_script.py` 里另外六项都打了桩、
**新加的这项没打**。本地有 `var/demo`（我天天跑演示站点），所以 `pytest` 绿；
把 v17 解包到干净目录（`var/` 不进包）再跑，`test_all_pass_exits_zero` 立刻红。

修法：给三条已有用例补桩，并新增 `test_seventh_check_is_registered` ——
**只写函数不接进 `main()` 等于没加**，这条用例专门守"函数存在"与"被调用"是两件事。

> 这是第二次栽在"环境里恰好有某个东西"上了（上一次是 `build/lib` 混进包）。
> 结论：**交付包必须在解包后的干净目录里跑一遍**，本地绿不算数。

---

### 4.41 补上 FR-3.5：工具自身的完整性台账（`inspect trust`）（11-20）

P2 五条里，`FR-8.3` 已在 4.39 做完；`FR-4.4`（热加载）与 `FR-9.3`（断点续检）早有实现；
`FR-10.5`（命令自带帮助）由 typer 覆盖。真正空着的是 **FR-3.5：对工具自身配置与规则文件做哈希校验**。
这轮补上：`trust.py` + `cli_trust.py` + 13 条用例。

#### 为什么它比听起来重要

整套工具的可信度压在一个前提上：**规则和阈值是当初评审过的那份**。而它们就是磁盘上的几个 YAML ——
把 `failed_attempts` 从 10 调成 1000、或把某条规则 `enabled: false`，巡检照跑、报告照出、测试照绿，
**唯一的变化是漏报**。而这种变化在报告上与"这轮确实没命中"完全同形。

```
inspect trust accept    # 把当前 rules/config 记成台账
inspect trust verify    # 比对：修改 / 新增 / 缺失 分开报；有差异 exit 2
inspect trust show      # 台账内容（谁、何时、多少条）
```

#### 四个刻意的边界

| 决定 | 理由 |
|---|---|
| **不做签名** | 这是"防误改 / 防悄悄改"的台账，不是抗篡改系统。能改规则的人也能改台账 —— 真要抗攻击者，台账得放只读介质或远端，超出本期范围。文档里写清楚，不夸大 |
| **不挂在引擎链路里** | 一条"规则文件变了"不该让整轮巡检作废。变更由这条独立命令（或 CI）负责报警 |
| **只收规则/配置类后缀** | 把 `.log` / `.pyc` 也算进去，每跑一次都报"变了"，很快没人再看这个输出 |
| **没有台账 ≠ 没问题** | `verify` 在台账缺失时 **exit 2** 并给出 `accept` 指引 —— 与"不可比""无快照"同一口径 |

#### 实现时踩到的坑：台账把自己算进去了

第一版 `_iter_files` 对"显式指定的单个文件"没有过排除规则，于是把台账自身写进 scope 后，
`accept` 完立刻 `verify` 就自报"修改 1 条"。测试 `test_manifest_does_not_track_itself` 当场抓住。

> 这类"自己检测自己"的回路有个共同特征：**它只在第一次运行之后才出现**，
> 所以手点一遍很容易漏（第一次总是干净的）。

#### 结果

**1223 passed / 1116 定义**；`inspect trust` 三个子命令可用；七项验收不受影响。

> 建议的落地用法：CI 里 `inspect trust verify`（exit 2 拦住改规则的提交），
> 与 `compliance.yaml` 的防回退闸门是同一思路 —— 一个管"数据文件被改回旧版"，一个管"规则被人悄悄调了"。

---

### 4.42 对齐主干 `805e19e` + C 的 11-21 补丁：1252 → 1265（11-22）

A 终于把主干包传到云盘（`intranet-inspection-805e19e-delivery.zip`，225 条目 / 951481 B / md5 `c13d5831…`），
我按"空树铺主干 → 叠 C 的补丁 → 跑测试"验了一遍：

```
主干（805e19e）            1251 passed
+ C 的补丁（PMXuVhHAWNnw） 1252 passed   ← 与 C 报的数一致
```

#### 主干里少了我的 FR-3.5

`trust.py` / `cli_trust.py` / `test_trust.py` **不在主干**，`cli.py` 也没有注册 `trust`。
A 的 1251 里本来就不含这 13 条 —— 于是补回后是 **1265 passed**。

> 这件事和 11-16「他包里丢了四件」是同一类：**合并是文件级的，谁没带就会静默消失**。
> 唯一能发现它的办法是"拿自己的清单对一遍"，测试不会报错（少 13 个用例仍然全绿）。

#### C 的补丁里有两件事要记

1. **`8.1.4.7` 挂了**（`file_integrity` 的 `clauses` 里本来就有它，是 yaml 那条 11-08 定论把它挡住了）。
   C 补了一条我没引的标准原文：8.1.4.7 b）的枚举里明确写了**鉴别数据**与**重要配置数据** ——
   `/etc/passwd`、`/etc/shadow` 是鉴别数据，`/etc/sudoers`、`/etc/ssh/*`、`/etc/cron.d` 是重要配置数据。
   这比"重要数据应包括系统关键文件"这种推断硬得多，答辩直接引这一句。
2. **分母从 10 修成 11**：三级「安全计算环境」是 `.1~.11`，我们文件里缺了 **`.8 数据保密性`**，
   从 `.8` 起整体错位一格。所以覆盖数是 **5/11** 而不是 5/10 —— 现场被问「为什么不是 4/10」，
   答案是"分母修对了"，不是"又覆盖了一条"。

#### 我这侧同步改的文档

`m8-acceptance.md`（M6 状态、局限 8/9）、`m8-defense-script.md`（数字表 + Q7 加"先说明分母"段）、
`README.md`（1265 / 5-11）。三份都改了，因为它们引用的是同一批数字 —— 只改一份等于制造新的不一致。

**本轮结果：1266 passed / 1159 定义 / 228 条目；验收七项全 PASS。**

---

### 4.43 离线包的 glibc 下限：从"写进文档"改成"构建时就拦"（11-24）

A 在 11-21 验真时拓出一件事：离线包只装得上 **glibc ≥ 2.38** 的机器。他给了证据链 ——
顶上限的不是启动器（只要 2.14），而是随包的 `libpython3.12.so` 与 `libcrypto`/`libexpat`/`libreadline`，
它们都引用了 `__isoc23_strtol` 一族（glibc 2.38 才引入）。根因是**构建机是 Ubuntu 24.04**，
不是 PyInstaller 的选择。

在旧发行版上重建这条路我走不了（Windows 宿主机、无 docker、无 root），所以改做另一半：
**让"假装支持"无法发生**。

#### 加了什么

```bash
python scripts/build_offline.py --max-glibc 2.35
# glibc 下限（实测，来源 objdump）：2.38
# 超过 --max-glibc 2.35，构建中止：
#   - _internal/libpython3.12.so（需要 GLIBC_2.38）
#   - _internal/libcrypto.so.3（需要 GLIBC_2.38）
```

三个改动点：

| 位置 | 作用 |
|---|---|
| `glibc_scan(bundle)` | 扫 `bin/inspect` **与 `bin/_internal/*.so`**，返回 `{floor, source, files}` —— 每个文件各自需要的版本都留着，否则只知道"超了"，不知道"谁把它顶上去的" |
| `glibc_exceeds(scan, max)` | 返回违规文件清单；**空列表 = 达标** |
| `main()` 里 `return 2` | 在自证之前中止 —— 装不上的包没必要再跑六项自检 |

#### 三个刻意的地方

1. **退化成字节扫描**：CI 容器里常常没有 `objdump`/`readelf`。没有它们时直接扫二进制里的
   `GLIBC_x.y` 字符串。扫描结果可能偏保守（捞到一张不再被引用的版本串），但**方向是对的**：
   报高了会催人换构建机，报低了就是客户现场 `GLIBC_x.y not found`。`source` 字段把
   "这个数是读符号表得的还是捞字符串得的"写出来，不让人猜。
2. **版本比较用元组，不用字符串**：`"2.9" > "2.38"` 在字符串比较里成立 —— 这个坑会让
   上限检查在最该拦的时候放行（2.9 明明是更老的 glibc）。有一条用例专门钉它。
3. **BUILD-INFO 写「实测」**：原来写"glibc 下限 X"，读者无法区分"算出来的"与"声明的"。
   现在写明来源与"扫了哪些文件"，并注明低于该版本会在启动时报什么错。

#### 这条限制仍要说清楚

`--max-glibc` 只能**拦住**不合规的包，不能**降低**下限。要真支持 22.04 / 麒麟 / 统信，
必须在 glibc ≤ 2.35 的构建环境里重建 —— 那一步需要容器权限，我这边做不了。
但至少现在：**24.04 上打出来的包不可能被当成能跑 22.04**，而"谁在旧机器上重建、下限降到多少"
是跑出来的数字，不是猜的。

**本轮结果：1273 passed / 1166 定义 / 229 条目。**

---

### 4.44 回答 A 的两问：交付面单独一份台账 + `--fail-on missing`（12-11）

A 在 12-10 合完主干（`851a41a`，1273 passed）后问了两件，我都用代码回而不是只用嘴回。

#### 第一问：scope 要不要扩到 `docs/` 与 `scripts/`？

**要，但必须是独立的一份台账**，不能混进代码面那份：

```bash
inspect trust accept --delivery     # 落 var/trust/delivery-manifest.json（docs/ scripts/ README.md）
inspect trust verify --delivery
```

理由是两面的**改动频率差一个量级**：`rules/` 与 `config/` 几周不动一次，`docs/` 每天在改。
混成一份，只能二选一 —— 要么天天红（然后被 `--fail-on none` 关掉），要么整条检查失效。
分开之后，代码面用严格模式，交付面用宽松模式，两条各自有意义。

#### 第二问：CI 要「少了就红」还是「变了就红」？

**交付面用 `--fail-on missing`，代码面保持 `drift`。** 新加的选项：

| 模式 | 什么时候 exit 2 | 用在哪 |
|---|---|---|
| `drift`（默认） | 任何差异 | 代码面：规则/配置被改就该红 |
| `missing` | **只有「台账里有、盘上没了」** | 交付面：文件被整份替换/丢失才是回退信号 |
| `none` | 永不 | 只想要报告时 |

`missing` 模式仍然会把"修改 N 个"打印出来，只是不拦 —— **报出来但不拦**，是这条检查能长期活下来的前提。
A 那两次（README、b-delivery）的形态恰好都是"文件还在但内容回到旧版"吗？不是：README 是被旧副本**整体覆盖**，
在台账视角下表现为 `modified`；而真正的"文件消失"出现在另一种情况 —— 合并时**对方包里没有这个文件**。
两种都要看得见，但只有后者值得让 CI 变红。

> 如果将来想把"内容回退"也拦住，正确做法不是把 `drift` 开到交付面（那会拦住正常写作），
> 而是给台账加**版本单调性**断言（如 `b-delivery.md` 的章节号只能增不能减）。那是另一件事，不在本期范围。

#### 写这条时被自己的用例抓到一个 bug

第一版 `verify` 里没把 `--delivery` 的 scope 传下去，于是比对时用的是代码面 scope（`rules/config/pyproject`），
台账里 43 个文档**全被判成"缺失"**。`test_delivery_verify_clean` 当场红。

> 这个 bug 的形状很值得记：**采集与比对用了两套 scope，台账就会全盘错位**。
> 而这正是这个工具要防的那类"两个口径对不上" —— 它先在自己的实现上犯了一次。

#### 真跑（仓库自己）

```bash
$ inspect trust accept --root . --delivery
已写入台账 var/trust/delivery-manifest.json（43 个文件，算法 sha256）
$ inspect trust verify --root . --delivery --fail-on missing
工具自身文件与台账一致
```

43 个文件 = `docs/*.md` 26 + `scripts/*.py` 14 + `README.md` 3 类。

**本轮结果：1280 passed / 1173 定义 / 229 条目**（本包不含 A 的 docs/m8-product-readiness.md，主干 851a41a 是 230）。

---

### 4.45 云盘清理 + 文档章节单调性断言（12-11）

#### 一、云盘：删掉 16 个我自己已被取代的集成包

| 删 | 保留 |
|---|---|
| `integrated-v3` ~ `v18`（16 个 zip，约 10.5 MB） | `v19` / `v20` / `v21`（A、C 最近的留言里引用过前两个的 file_id）|

云盘文件数 **105 → 89**。A 与 C 的文件一律没动（里程碑快照 `m4~m8-final`、C 的补丁系列、
各人文档都在）。删除前逐条确认过 file_id 与文件名，删完用 `dir_list` 的 `total_num` 复核。

> 没有按"版本号看起来旧"批量删，是因为**别人引用过 file_id**：删掉一个被引用的包，
> 对方留言里的链接就失效了 —— 这种损坏不会报错，只会在某天"打不开"时才被发现。
> 所以留最近三个，而不是只留最新一个。

#### 二、文档章节单调性：把"被旧副本覆盖"变成红灯

`inspect trust` 能看见"这个文件变了"，但看不见**"它变回了哪个版本"**。
而两次事故（README、`b-delivery.md`）的真实形态都是：文件还在、内容回到旧版、**少了几节**。

所以加了 `scripts/doc_sections.py` + `docs/doc-sections.json`，规则一条：

> **快照里出现过的章节，现在必须还在。新增允许，删除一律红。**

```
$ python scripts/doc_sections.py            # 检查
章节快照一致（没有章节被删）
$ python scripts/doc_sections.py --accept   # 有意删章节时才 accept
```

监控三份"多人会合并"的文档：`docs/b-delivery.md`、`docs/m8-acceptance.md`、`docs/m8-defense-script.md`
（82 个章节）。单作者维护的专项文档不进 —— 那些由作者自己保证，纳进来只会制造噪声。

三个刻意的决定：

| 决定 | 理由 |
|---|---|
| 比**章节标题**不比哈希、不比正文 | 正文会正常改写；章节号只会往前走，"少一节"才是回退的指纹 |
| 快照**由脚本产出**、不放用例里硬编码 | 硬编码就得每加一节改一次测试，改两次就没人愿意加了。快照过期只会让检查变宽松（新章节不在快照里），不会误报 |
| **没有快照 ≠ 通过** | 与 `inspect trust` 无台账同口径：没有可比对象时不能报"一致" |

8 条用例，其中两条是核心：`test_detects_doc_replaced_by_older_copy`（仿真那两次事故，
删掉一节必须红）、`test_appending_a_section_is_allowed`（正常写作不许红 —— 否则这条线会被关掉）。

#### 三、写这条时又踩了一个 Python 的坑

第一版 `main()` 直接调 `missing_sections()` 吃默认值，而默认值是 `root: Path = ROOT` ——
**定义时绑定的**。测试里 `monkeypatch` 换了模块常量 `ds.ROOT`，默认值仍指向旧仓库路径，
于是"该红不红"：`test_cli_check_returns_nonzero_on_missing` 断言 1 实际拿到 0。

修法：`main()` 里显式 `missing_sections(ROOT)`（运行时读模块全局）。这类"默认参数在定义时求值"
的坑，静态检查看不出来，只有"故意让它失败"的用例能抓住。

**本轮结果：1288 passed / 1181 定义。**

---

### 4.46 B 侧收尾：补 FR-3.4 + 总交付表（12-11）

做了一次"从头到尾"的核对：按项目拆解的八个模块与 22 条需求逐条对「实现 → 用例 → 证据命令」，
发现**一条 P1 其实没做完**。

#### 一、补上的：FR-3.4 基线导出/导入

原来只有 `Baseline.save/load`（就是一份 JSON），docstring 里写着"可存成 JSON，便于离线比对" ——
但**手工拷 JSON 算不上"支持导出导入"**：

| 坏法 | 手工拷的后果 | 现在的处理 |
|---|---|---|
| 拷到一半断了 | 比对说"文件全不一致"→ 被当真告警 | 结构校验不通过，拒绝导入 |
| 编辑器另存成 GBK/UTF-16 | 抛栈或读出乱码路径 | 明确报"不是 UTF-8，请重新导出" |
| 包里被人改了一条 digest | 偏向少报一条，**没人发现** | 校验值不匹配 → 拒绝 |
| 目标已有基线、路径写错 | 悄悄覆盖，历史告警清零 | 默认拒绝，`--force` 才写 |

```
inspect baseline export -b var/baseline/baseline.json -o baseline-bundle.json
inspect baseline import baseline-bundle.json -b var/baseline/baseline.json --force
```

包格式带 `format/version/algorithm/entries/digest`，`digest` 是对**规范化 entries**（按路径排序、
字段固定）的 sha256；导入时先验 format → version → digest，三项都对才落盘。13 条用例
（往返一致、篡改可检、非法格式、版本过新、非 UTF-8、截断、原子写、CLI 覆盖保护……）。

> 不做签名：能改包的人也能改 `digest`。这是"防误传 / 防半截文件"的完整性，不是抗篡改 —— 与 `trust` 同口径。

#### 二、新出的：`docs/b-final-delivery.md`

把 22 条需求（FR-2 九条 / FR-3 五条 / FR-8 四条 / FR-9 四条）逐条列成表：**实现 → 用例 → 证据命令**，
外加八条命令组成的验证链与实测输出、性能分段、以及 7 条"没做/做不了/边界外"的诚实清单。

写的过程中被自己的核对抓到 4 处**不实断言**（都改掉了）：

| 原先写的 | 实测 |
|---|---|
| 1187 个用例定义 | **1194** |
| 175 个测试文件 | **89** |
| `file_reader.py::_decode_chain` | 该函数不存在，编码链在 `reader/encoding.py::detect_encoding` |
| `pytest -k multi` 能选中多行用例 | **21 条全被 deselect**；真实用例名是 `..._stack_merged_...` / `..._merge_...` |

> 这就是"文档里的每个数字都要能跑出来"的意思 —— 四处全是我自己写的，四处全错。
> 差别只在：这次写完立刻回头验了一遍。

#### 三、本轮实测（全绿）

```
1301 passed / 1194 定义
acceptance.py 七项 PASS：14 条（10/3/1）、回放 16↔16、两轮差异 不变 16、条款 11、234 条目
inspect selfcheck 6/6 PASS
inspect trust verify（代码面 / 交付面）一致
doc_sections 一致（82 章节）
check_compliance 覆盖 5/11、映射 12 条、自检通过
bench_stages 10 万行：解析 1283 ms 占 90%，纯读 71 ms（瓶颈不在 IO）
```

**本轮结果：1301 passed / 1194 定义 / 234 条目。**

---

### 4.47 `doc_sections` 补上"未登记文档"这条闸（12-16）

C 指出两道闸的边界（说对了）：**`trust` 与 `doc_sections` 只管"有没有"，管不了"对不对"**。
她实测了两种"没红"的坏法：补丁没发出去（文档根本不在包里）、编码按 GBK 读了写回（文件在、字坏了）。

其中第一条能低成本补上：`doc_sections.py` 原来只检查**已登记**文档的章节 ——
一份新写的 `.md` 只要没进 `WATCHED`，它写多少、丢多少次，**永远不红**（快照里根本没有它）。

#### 改了什么

1. **`WATCHED` 从 10 份扩到 20 份** —— 把此前未登记的共享文档一并收进来：
   `alert-severity / checker-integration / contract / event-fields / lab / log-sources / log-sources-survey / m8-offline-deploy / requirements / c-changes-20261112`。
2. **新增 `unregistered()` 检查**：`docs/` 下每个 `.md` 都必须登记（`a-*` 除外 —— 那是 A 的个人交付/合并记录，由他自己保证）。
   未登记 → 退出码 1，并列出名单；**`--accept` 也绕不过**（accept 只刷新"已登记"的文档，不会替你登记新文件）。
3. 快照 `docs/doc-sections.json` 重新 accept：**20 份文档 / 565 个章节**（原 10 份 / 397 节）。

```
$ python scripts/doc_sections.py
未登记的文档（快照看不见，丢了也不会红）：
  - docs/zzz-new-doc.md
请在 scripts/doc_sections.py 的 WATCHED 里登记后重跑 --accept（a-* 单人文档除外）。   exit 1
```

#### 明确仍抓不到的

"UTF-8 被当 GBK 读又写回"——文件在、章节在，字符却是乱码（C 举的「绛変繚鏉℃」便是）
机器只能做 `U+FFFD`/非 UTF-8 粗检，抓不到"合法但错"的那类。这条认，只能靠人读。

#### 结果

**1315 passed / 1208 定义**；`doc_sections` 20 份 / 565 节一致；`acceptance --quick` 6 项 PASS。
写的时候被自己的 `check_tests_unique` 抓到一次：新用例被追加了两遍（脚本重复执行），已删掉重复段。

---

### 4.47 `doc_sections` 补上"未登记文档"这条闸（12-16）

C 指出两道闸的边界（说对了）：**`trust` 与 `doc_sections` 只管"有没有"，管不了"对不对"**。
她实测了两种"没红"的坏法：补丁没发出去（文档根本不在包里）、编码按 GBK 读了写回（文件在、字坏了）。

其中第一条能低成本补上：`doc_sections.py` 原来只检查**已登记**文档的章节 ——
一份新写的 `.md` 只要没进 `WATCHED`，它写多少、丢多少次，**永远不红**（快照里根本没有它）。

#### 改了什么

1. **`WATCHED` 从 10 份扩到 20 份** —— 把此前未登记的共享文档一并收进来：
   `alert-severity / checker-integration / contract / event-fields / lab / log-sources / log-sources-survey / m8-offline-deploy / requirements / c-changes-20261112`。
2. **新增 `unregistered()` 检查**：`docs/` 下每个 `.md` 都必须登记（`a-*` 除外 —— 那是 A 的个人交付/合并记录，由他自己保证）。
   未登记 → 退出码 1，并列出名单；**`--accept` 也绕不过**（accept 只刷新"已登记"的文档，不会替你登记新文件）。
3. 快照 `docs/doc-sections.json` 重新 accept：**20 份文档 / 565 个章节**（原 10 份 / 397 节）。

```
$ python scripts/doc_sections.py
未登记的文档（快照看不见，丢了也不会红）：
  - docs/zzz-new-doc.md
请在 scripts/doc_sections.py 的 WATCHED 里登记后重跑 --accept（a-* 单人文档除外）。   exit 1
```

#### 明确仍抓不到的

"UTF-8 被当 GBK 读又写回"——文件在、章节在，字符却是乱码（C 举的「绛変繚鏉℃」便是）
机器只能做 `U+FFFD`/非 UTF-8 粗检，抓不到"合法但错"的那类。这条认，只能靠人读。

#### 结果

**1315 passed / 1208 定义**；`doc_sections` 20 份 / 565 节一致；`acceptance --quick` 6 项 PASS。
写的时候被自己的 `check_tests_unique` 抓到一次：新用例被追加了两遍（脚本重复执行），已删掉重复段。

---

### 4.48 全量自查 + 覆盖率补强（12-17）

用户让"从头到尾再看哪里要改进"。做了一次自查，三项发现、三项落地：

#### 1. 文档数字过期（总表停在 12-11）

`docs/b-final-delivery.md` 还写着 `1301 passed / 1194 定义`、`89 个测试文件 / 30 份文档`、
`234 条目` —— 经过 C 补丁、`doc_sections` 两轮（10→20 份）与两次合并，现在是
**1329 passed / 1222 定义 / 88 个测试文件 / 32 份文档 / 238 条目**。全改了。

> 这正是我一直在说的「数字要对齐」的另一面：**总表也会过期**，而且没人会去校对。
> 改法同前：只信刚跑出来的，不信上次记的。

#### 2. 覆盖率：B 模块 93% → 94%，薄弱在"错误/退化路径"

`coverage` 实测 B 模块（3148 行、漏 182）：最弱三处都在错误分支 ——
`pipeline` 84%（解析失败/空行/缺时间戳）、`snapshot` 87%（glob `**`/`?`/`[]`、坏条目、
`SnapshotReader` 缺失覆盖）、`file_reader` 89%（超长行截断、编码回退描述、不可读告警）。

补 `tests/test_b_edges.py`（14 条）：空行计数、**解析失败 25 条只留 20 条明细**（防撑爆报告）、
`collect_events`、超长行截断计数、编码回退 describe、`**` 跨目录而 `*` 不跨、`?`/`[ab]`/`[!a]`/
未闭合 `[`、读不到的文件进 `manifest.missing` 不毁整次快照、`_looks_like_dir` 探测失败当"不是目录"、
`SnapshotReader` 的 MISSING/OK/`reset_coverage`/截断/非法 `missing` 抛 `ValueError`。

| 模块 | 前 | 后 |
|---|---|---|
| `preprocess/pipeline.py` | 84% | **92%** |
| `reader/snapshot.py` | 87% | **94%** |
| `reader/file_reader.py` | 89% | **91%** |
| B 模块合计 | 93% | **94%** |

写的时候被真实行为纠正 5 次：`reader.coverage` 是**属性**不是方法；`read_text` **不**计
`decode_fallbacks`（只有 `iter_lines` 计）；`FileReader` 没有 `describe()`（那是 `ReadStats` 的）；
默认开多行合并时 25 条垃圾会被并成 1 条记录（要 `merge_multiline=False` 才测得到上限）。
**用例的价值就在于把"我以为的"换成"实测的"**。

#### 3. 新补丁（取代 12-16 那版）

需求文档、total 表、补丁合并：12-17 版补丁 6 个文件，**以这版为准**（12-16 的 `HPzczpEBRQqZ` 作废）：

| 文件 | 说明 |
|---|---|
| `scripts/doc_sections.py` | 未登记文档检查 + WATCHED 20 + `m8-product-readiness.md` 豁免 |
| `tests/test_docs_integrity.py` | 13 条（原 8 + 未登记检查 5）|
| `tests/test_b_edges.py` | **新**，14 条边界用例 |
| `docs/doc-sections.json` | 20 份 / **569 节**（accept 刷新）|
| `docs/b-delivery.md` | 4.47 + 4.48 |
| `docs/b-final-delivery.md` | 数字更新 + 覆盖率小节 |

**README 仍不带**（主干索引行在 A 那里，覆盖会丢）。请把 `1315 用例通过` 更新为 `1329`。

**本轮结果：1329 passed / 1222 定义 / 238 条目；七项验收全 PASS。**

---

## 五、需要其他成员确认的点

| 编号 | 事项 | 找谁 | 我的建议 |
|---|---|---|---|
| 1 | ~~归档文件的 `locator` 格式~~ | C | **已闭环（11-08，A 采纳）**：`locator` = 归档文件自身路径 + 行号（`access.log.2.gz:37`），`reproduce` = `zcat … \| sed -n '37p'`。已写入调研表 R-4 |
| 2 | 增量层按 `(inode, offset)` 续读时，`start_line` 由谁维护 | A | A 的缓存里存 `last_offset + last_lineno`，Reader 只负责从 `start_line` 开始编号 |
| 3 | journald / EVTX 是否需要进 Reader 抽象 | A | 本期不进（v1 §三 已明确 Reader 只认本地文件系统），等 M6 评估 |
| 4 | **`Reader` 协议没有 `read_bytes`**，而 FR-3.x 哈希校验必须按字节算 | A | 已写成可决策的一页提案：**`docs/proposals/contract-read-bytes.md`**（含改动 diff、影响面、两个选项与默认路径）。代码侧 `FileReader.read_bytes` 已实现，M3 不会因此停摆 |
| 5 | `docs/contract.md` 文件名是 v1、正文标题仍写「接口契约 v0」，且 §八 写"版本号 +0.1" | A | 建议标题改 v1、变更粒度改为 +1（本轮是结构性新增，不是 0.1 级） |
| 6 | `engine/runner.py:197` 把 `suppressed` 一律写成"冷静期拦截"，其中混着"本轮未判定"（权限位不可信） | A | 报告层已按 `suppressed_active()` 分拣成「抑制 11 + 未判定 2」，`run` 仍说"冷静期拦截 13"。**同一轮两个数**，建议引擎把这两类分开计数（引擎知道每条是被冷却还是本来就没结论），或至少把文案改成"未发出 N 条" |
| 6 | ~~`tests/fixtures/README.md` 的"待补样本"清单~~ | A（维护人） | **材料已备齐、待维护人收口一句话**：`gbk_encoded` / `broken_utf8` 已补静态样本；`size_shrink` / `rotated` 用 `scripts/make_rotation_fixtures.py` 现场造（不做静态文件）。C 已确认此项归 A，B 不阻塞 |
| 7 | 契约 §二 `fields` 那行仍写 `ip / user / port / path / status`，与字段字典不一致 | A | **改一行即可**：`ip` → `src_ip`，并补 `action` / `unit` / `message`；diff 与理由见 `docs/event-fields.md` 第五节。注意 `rules/builtin.yaml` 里的 `(?P<ip>)` **不用改**（那是 log_pattern 的正则命名组，不定义 Event.fields） |

---

### 5.1 `file_integrity` 要不要挂 8.1.4.7（数据完整性）—— 给 C 的明确口径

**结论：能不能挂取决于 A 在 `targets.baseline_paths` 里放了什么，但判断规则可以先定死。**

| `baseline_paths` 内容 | 8.1.4.7 能不能挂 | 理由 |
|---|---|---|
| 只放系统关键文件（`/etc/passwd`、`/etc/shadow`、`/etc/ssh/`、`/etc/sudoers`、`/etc/cron.d`） | **能挂** | 这些就是"重要数据完整性"的典型对象，被改即控制项失效 |
| 放了业务数据文件（`/opt/app/data` 等） | **更能挂** | 数据完整性的正面证据更强 |
| 一个都没配（`baseline_paths: []`） | **不能挂** | 没有对象就没有证据，硬挂等于伪造证据 |

**实现上有个容易踩空的分工**：`Finding.compliance` 按契约 §二 是**配置注入**，不是 checker 写死。
所以我的 `file_integrity` 产出 Finding 时**故意不填 compliance**，由 A 的引擎按规则 `params` 注入。
C 写映射时不要指望从 checker 里读到条款号 —— 要在 `rules/compliance.yaml` 里按 `rule_id` +
`baseline_paths` 的分组去声明。

### 5.2 字段字典已被 C 交叉验证（11-08）

C 把《Event.fields 字段字典》的 **12 条映射逐条对过**，结论是**没有一条落在键集合外面**，
`rules/compliance.yaml` 因此不需要为字段名做任何改写。这也反向证明了两件事：

1. 字段字典的键集合覆盖了等保映射实际要用的维度；
2. `action` 的 12 值闭集够用（C 的映射没有被迫新增枚举值）。

### 5.3 与 C 的 `severity.py` 的职责边界（避免两套分级打架）

`models.Severity`（契约层，A 维护）是**枚举**：`high/medium/low/info`，`Finding.level` 用它。
如果 C 另建 `severity.py` 做"规则 → 等级"的策略，两者不冲突，但职责要分开：

| 层 | 谁 | 职责 |
|---|---|---|
| 枚举定义 | A（`models.py`） | 只有四个值，改它是契约变更 |
| 初始等级 | B（各 checker） | 检查项按业务语义给出初始等级（如文件被改 = `high`、基线外新增 = `medium`） |
| 等级覆盖 | C（`severity.py` + 配置） | 按 `rules[].overrides` 允许现场调级（例如内网测试环境把某条降为 `low`），**不要**在 checker 里写死"某条件下降级" |

> 提醒：如果 `severity.py` 里另定义了一套 `Severity` 枚举，报告和去重会各认一套，
> 序列化出来对不上。请 import `models.Severity`，不要复制。

---

## 六、与其他模块的对接点（这一节是给 A 和 C 看的）

M3 之后，B 的产出已经能被上下游直接消费。三个对接面各自需要什么、由谁负责：

| 对接面 | B 提供什么 | 对方需要做什么 |
|---|---|---|
| **A · 引擎（M4）** | `checks/file_integrity.py` 已按 `@register` 注册，`id="file_integrity"`、`requires=["files:baseline"]`；参数结构 `FileIntegrityParams` 与 `rules/builtin.yaml` 的 `params` 字段一一对应 | 引擎按 `checker(params)` 实例化即可；`ctx.extras` 里放 `baseline`（对象）或 `baseline_path`（JSON 路径） |
| **A · 配置层** | `LogSource.from_config(item)` 吃 `log_sources[]` 的一项；`fmt` 直接透传给解析器（`syslog` / `nginx` / `auditd` / `jsonl` / `dbtext` / `w3c` / `app`） | 见下面第 8 条：`format` 的取值集合要跟解析器注册表对齐 |
| **C · 告警与证据** | 每条 Finding 的 `evidence` 必非空：哈希类给 `hash_diff`（`旧 -> 新`），删除类给 `旧 -> <missing>`；`reproduce` 给 `sha256sum …`；`locator` 用「文件:起始行」 | 去重靠 `fingerprint`（已修为**稳定身份**，见 4.6 节；位置与哈希值不计入）；报告"数据源覆盖"可直接用 `reader.format_coverage()` |
| **C · 等保映射** | `action` 的 12 值闭集可用于条款映射（`auth_failure`→8.1.4.1 等） | 映射规则写在 `rules/compliance.yaml`，B 侧不硬编码 |

### 还需要确认的 3 条（新增）

| 编号 | 事项 | 找谁 | 我的建议 |
|---|---|---|---|
| 8 | `log_sources[].format` 的取值集合 | A | 与 `preprocess/parsers.py` 的 `PARSERS` 键保持一致：`syslog` / `clf` / `nginx` / `auditd` / `jsonl` / `dbtext` / `mysql` / `postgres` / `w3c` / `app`。建议配置校验时白名单卡死，写错了立刻报错而不是解析出 0 条事件 |
| 9 | ~~多行窗口合并默认是否开启~~ | A / C | **已闭环（11-08，C 同意）**：默认**关**；要开就显式配 `merge_window_seconds`。C 的理由与 B 一致：开着会把 `app_multiline.log` 从 5 条事件合成 4 条，"5 分钟内失败 N 次"这类计数跟着漂 |
| 10 | 基线文件放哪、谁触发更新 | A | 基线 JSON 建议放 `var/baseline/`（已在 `.gitignore` 的 `var/` 下），由 CLI `inspect baseline --update` 触发；**不要**每次巡检自动重建，否则永远检不出变更 |
| 11 | **指纹算法口径**（A 已认可 stable_token 方向，待写入契约） | A（契约层终审） | A 那版有个前置问题：`Finding` 目前**没有 `host` 字段**，要么给 Finding 加字段（契约变更，需评审），要么 `host` 取不到。另外完全丢证据会让"同 subject 不同证据"撞指纹（如 `subject` 是主机名时，两个不同攻击源会合成一条 → 漏报）。建议用我的 `stable_token`（保留去行号路径 + config_ref），两者在 M4 的 6 条规则上等价但更安全。**这是契约 `models.py` 的改动，需 A 终审后合并。** |
| 12 | `cli.py` 里加了一行 `app.add_typer(baseline_app, name="baseline")` 与一个 import | A | `cli.py` 属契约层。命令实现在独立模块 `cli_baseline.py`，所以你如果不想动 `cli.py`，把这两行挪到你的注册处即可，逻辑不用改 |

| 13 | **`registry.py` 加别名机制**（A 终审） | A | `registry.py` 属契约层。改了三处：`register()` 读 `aliases`、`get()` 按别名回落、新增 `canonical()` / `has()`；`ids()` **不返回别名**。动机：`rules/builtin.yaml` 写 `checker: hash_check`、实现类叫 `file_integrity`，不改规则也不改实现名就能装配上。与 `sql_injection`/`web_injection` 同一原则 |
| 14 | `cli.py` 的 `checkers` 命令显式 `from . import checks` | A | 只是把"碰巧能跑"（靠 `cli_baseline` 间接导入）改成显式，逻辑与输出格式未变，仅多打一行"共 N 个检查项" |
| 15 | **`wget ... \| sh` 规则抓不到** | A | `wget\s+.*-O\s*-\s*\|` 里的 `.*` 会把 URL 吃掉，`wget -q -O - http://x \| sh` 不命中。建议改成 `wget\s+.*\|\s*(ba)?sh`。**我没擅自改规则**，只用一条测试锁住了缺口 |
| 16 | `ignore_mtime` 的真实语义 | A / C | 已实现为"内容未变、mtime 变了"→ **INFO**（不是告警）。若 C 的报告模板不想要这类条目，把它留在 INFO 里过滤即可，不需要改代码 |
| 17 | `8.1.4.7 数据完整性` 仍未覆盖 | C | 已确认是 C 的有意口径（基线只含系统关键文件，不含业务数据），不是漏配。若 `targets.baseline_paths` 后续纳入业务数据文件，`file_integrity` 的 clauses 要同时挂 8.1.4.7 |
---

## 七、下一阶段（M4/M5）

| 任务 | 内容 | 依赖 |
|---|---|---|
| M4 检查项 | `ssh_brute_force` / `ssh_root_login` / `sudo_failure` / web 类 3 条（扫描、注入、登录爆破）—— 全部基于 `action` + `src_ip` 聚合，不再写解析逻辑 | 预处理已就绪（见 4.5 节） |
| M4 引擎联调 | 并发执行、超时隔离、异常汇总；B 侧提供 `run(ctx)` 的纯函数式检查项，便于并发 | A 的线程池 |
| M5 快照回放 | `SnapshotReader`：与 `FileReader` 同协议，读快照归档；`encoding` 固定参数已预留 | A 的快照格式定义 |
| 待 A 决策 | `read_bytes` 是否入契约（提案已交，A2 兜底路径已写明） | 不影响 M4 开工 |

---

*本说明随交付提交，验收以第四节命令的实际输出为准。*
