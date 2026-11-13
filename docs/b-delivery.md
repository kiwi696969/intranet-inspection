# B · 第 1–2 周交付说明

| 项目 | 内容 |
|---|---|
| 负责人 | B（数据采集与完整性） |
| 覆盖里程碑 | M1（第 1 周，11-04~11-10）· M2（第 2 周，11-11~11-17）· **M3（第 3 周，预处理 + 哈希校验）** |
| 基线版本 | **骨架 v1 + 接口契约 v1**（初版按 v0 编写，已按 v1 §三/§5.3/§5.4 对齐，差异见第二节末尾） |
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

**当前全量 690 passed**；`verify_rules.py` 里 `sudo_failure` 从「命中 1 条」变为「命中 0 条」，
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

**合并结果：690 passed**（A 576 + B 的 5 个 checker 与相关修复 − 合并时删掉的过期用例），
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

合并包 `-v2`（**690 passed**）相对 `-v1` 只有三处差异，都跟 A 当晚的 `1080733` 有关。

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

## 五、需要其他成员确认的点

| 编号 | 事项 | 找谁 | 我的建议 |
|---|---|---|---|
| 1 | ~~归档文件的 `locator` 格式~~ | C | **已闭环（11-08，A 采纳）**：`locator` = 归档文件自身路径 + 行号（`access.log.2.gz:37`），`reproduce` = `zcat … \| sed -n '37p'`。已写入调研表 R-4 |
| 2 | 增量层按 `(inode, offset)` 续读时，`start_line` 由谁维护 | A | A 的缓存里存 `last_offset + last_lineno`，Reader 只负责从 `start_line` 开始编号 |
| 3 | journald / EVTX 是否需要进 Reader 抽象 | A | 本期不进（v1 §三 已明确 Reader 只认本地文件系统），等 M6 评估 |
| 4 | **`Reader` 协议没有 `read_bytes`**，而 FR-3.x 哈希校验必须按字节算 | A | 已写成可决策的一页提案：**`docs/proposals/contract-read-bytes.md`**（含改动 diff、影响面、两个选项与默认路径）。代码侧 `FileReader.read_bytes` 已实现，M3 不会因此停摆 |
| 5 | `docs/contract.md` 文件名是 v1、正文标题仍写「接口契约 v0」，且 §八 写"版本号 +0.1" | A | 建议标题改 v1、变更粒度改为 +1（本轮是结构性新增，不是 0.1 级） |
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
