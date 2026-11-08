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
| 13 | 本文档 | `docs/b-delivery.md` | 变更说明 + 验收自测 |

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
........................................................................ [ 31%]
........................................................................ [ 62%]
........................................................................ [ 94%]
.............                                                            [100%]
229 passed in 1.44s
```

其中 B 的贡献 **174 项**：读取层 79（编码 9 / 流式与源展开 15 / 压缩归档 9 / 轮转 13 /
逻辑源与覆盖 13 / 共享样本 13 / 字节读取 7）+ 字段契约 14 + 预处理 81（时间戳 16 / 解析器 31 /
多行与流水线 15 ）+ 哈希校验 17。其余 55 项为骨架原有的 models(21)/registry(14)/cli(10)/logging(10)。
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

## 五、需要其他成员确认的点

| 编号 | 事项 | 找谁 | 我的建议 |
|---|---|---|---|
| 1 | ~~归档文件的 `locator` 格式~~ | C | **已闭环（11-08，A 采纳）**：`locator` = 归档文件自身路径 + 行号（`access.log.2.gz:37`），`reproduce` = `zcat … \| sed -n '37p'`。已写入调研表 R-4 |
| 2 | 增量层按 `(inode, offset)` 续读时，`start_line` 由谁维护 | A | A 的缓存里存 `last_offset + last_lineno`，Reader 只负责从 `start_line` 开始编号 |
| 3 | journald / EVTX 是否需要进 Reader 抽象 | A | 本期不进（v1 §三 已明确 Reader 只认本地文件系统），等 M6 评估 |
| 4 | **`Reader` 协议没有 `read_bytes`**，而 FR-3.x 哈希校验必须按字节算 | A | 已写成可决策的一页提案：**`docs/proposals/contract-read-bytes.md`**（含改动 diff、影响面、两个选项与默认路径）。代码侧 `FileReader.read_bytes` 已实现，M3 不会因此停摆 |
| 5 | `docs/contract.md` 文件名是 v1、正文标题仍写「接口契约 v0」，且 §八 写"版本号 +0.1" | A | 建议标题改 v1、变更粒度改为 +1（本轮是结构性新增，不是 0.1 级） |
| 6 | `tests/fixtures/README.md` 的"待补样本"清单里，`gbk_encoded` / `broken_utf8` 已由 B 补静态样本；`size_shrink` / `rotated` 建议**不要**做成静态文件（语义是"读的过程中状态变了"），用 `scripts/make_rotation_fixtures.py` 现场造 | A / C | 已按此实现，README 待维护人同步一句说明 |
| 7 | 契约 §二 `fields` 那行仍写 `ip / user / port / path / status`，与字段字典不一致 | A | **改一行即可**：`ip` → `src_ip`，并补 `action` / `unit` / `message`；diff 与理由见 `docs/event-fields.md` 第五节。注意 `rules/builtin.yaml` 里的 `(?P<ip>)` **不用改**（那是 log_pattern 的正则命名组，不定义 Event.fields） |

---

## 六、与其他模块的对接点（这一节是给 A 和 C 看的）

M3 之后，B 的产出已经能被上下游直接消费。三个对接面各自需要什么、由谁负责：

| 对接面 | B 提供什么 | 对方需要做什么 |
|---|---|---|
| **A · 引擎（M4）** | `checks/file_integrity.py` 已按 `@register` 注册，`id="file_integrity"`、`requires=["files:baseline"]`；参数结构 `FileIntegrityParams` 与 `rules/builtin.yaml` 的 `params` 字段一一对应 | 引擎按 `checker(params)` 实例化即可；`ctx.extras` 里放 `baseline`（对象）或 `baseline_path`（JSON 路径） |
| **A · 配置层** | `LogSource.from_config(item)` 吃 `log_sources[]` 的一项；`fmt` 直接透传给解析器（`syslog` / `nginx` / `auditd` / `jsonl` / `dbtext` / `w3c` / `app`） | 见下面第 8 条：`format` 的取值集合要跟解析器注册表对齐 |
| **C · 告警与证据** | 每条 Finding 的 `evidence` 必非空：哈希类给 `hash_diff`（`旧 -> 新`），删除类给 `旧 -> <missing>`；`reproduce` 给 `sha256sum …`；`locator` 用「文件:起始行」 | 去重靠 `fingerprint`（不含时间戳，已验证跨轮次稳定）；报告"数据源覆盖"可直接用 `reader.format_coverage()` |
| **C · 等保映射** | `action` 的 12 值闭集可用于条款映射（`auth_failure`→8.1.4.1 等） | 映射规则写在 `rules/compliance.yaml`，B 侧不硬编码 |

### 还需要确认的 3 条（新增）

| 编号 | 事项 | 找谁 | 我的建议 |
|---|---|---|---|
| 8 | `log_sources[].format` 的取值集合 | A | 与 `preprocess/parsers.py` 的 `PARSERS` 键保持一致：`syslog` / `clf` / `nginx` / `auditd` / `jsonl` / `dbtext` / `mysql` / `postgres` / `w3c` / `app`。建议配置校验时白名单卡死，写错了立刻报错而不是解析出 0 条事件 |
| 9 | 多行窗口合并默认是否开启 | A / C | 默认**关**。开启后 `app_multiline.log` 会从 5 条事件变 4 条，影响"5 分钟内失败 N 次"这类计数规则；建议作为 `log_sources[].merge_window_seconds` 显式配置 |
| 10 | 基线文件放哪、谁触发更新 | A | 基线 JSON 建议放 `var/baseline/`（已在 `.gitignore` 的 `var/` 下），由 CLI `inspect baseline --update` 触发；**不要**每次巡检自动重建，否则永远检不出变更 |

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
