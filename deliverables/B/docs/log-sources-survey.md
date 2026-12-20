# 日志源与格式调研表

| 项目 | 内容 |
|---|---|
| 所属里程碑 | M1 第 1 周 · 框架与接口契约冻结 |
| 负责人 | B（数据采集与完整性） |
| 版本 | v1.1（按接口契约 v1 §5.3 增补"候选路径"约定与已固化样本清单） |
| 编制日期 | 2026-11-08 |
| 适用范围 | 直接支撑 FR-2.1 / 2.2 / 2.3 / 2.6 / 2.7 / 2.8，间接支撑 FR-6（证据链 locator）与 FR-9（增量） |
| 数据来源 | RFC 3164 / RFC 5424、Apache/nginx 官方文档、微软 W3C 扩展日志格式说明、logrotate 手册、auditd 记录字段参考；路径与容量按 Debian 系（含 Kali）与 RHEL 系分别标注 |

> **这份表解决什么问题**：预处理层（M3）要写多少个解析器、Reader 要支持哪些"读法"、
> 证据链里的 `locator` 能不能指回原始行，答案都在这张表里。表里没覆盖的日志源，
> 第 2 周之后默认不做承诺。

---

## 一、调研结论（先看这五条）

1. **真正需要写解析器的只有 6 类格式**：syslog（RFC3164/5424）、Web 访问日志（CLF/combined）、
   `key=value`（auditd / sudo / 内核 netfilter）、JSON 行、数据库文本日志、W3C 扩展（IIS）。
   其余多为此六类的变体，不再单开解析器。
2. **有 4 类"看起来是日志、实际不能按行读"的东西**，必须在 M2 就排除，否则预处理层会拿到二进制垃圾：
   `/var/log/wtmp`、`/var/log/btmp`、`/var/log/lastlog`、`systemd journal`（`.journal`）。
   前三个是 utmp 二进制结构，后者是 journald 私有容器格式。
3. **时间戳有三处必须特殊处理**：RFC3164 syslog **没有年份**；nginx/Apache 的 `$time_local` 自带时区；
   journald 与 Docker 用纳秒精度。三者都要在归一化到 UTC 时单独写分支（FR-2.4）。
4. **编码不是"统一 UTF-8"**：Linux 系主流 UTF-8；国产化/老设备导出常见 GBK/GB18030；
   Windows 文本日志多为 UTF-16LE（带 BOM），IIS 的 W3C 日志反而是 UTF-8。
   这直接决定 M2 的编码容错链顺序（见 `reader/encoding.py`）。
5. **优先级排序**：认证日志（auth/secure/auditd/Security.evtx）> Web 访问日志 > 应用 JSON >
   数据库/包管理 > 其余。P0 只覆盖前两类 —— 它们撑起"暴力破解""账号异常""越权访问"三条主线检出。
6. **同一个逻辑日志在两类发行版上文件名不同**（`auth.log` / `secure`），所以配置里不能写死单一路径。
   契约 v1 §5.3 定的做法是 `candidates` 按序探测、取第一个存在的；规则只引用逻辑名（`params.source: auth`）。
   本表的"典型路径"列就是这些候选列表的来源，读取层已按此实现（`reader/sources.py`）。

---

## 二、Linux 日志源清单

优先级：**P0** 本期必须可读可解析｜**P1** 应当支持｜**P2** 有时间再做。
"依据"列写 *文档* 表示按发行版/RFC 文档整理，*待实测* 表示需在靶机上抓样本确认（采集脚本见第五节）。

> **关于"关键字段"列**：这一列写的是**原始日志里能看到的字段**（例如 sshd 的 `from X port Y`、
> ufw 的 `SRC=`/`DST=`），用来判断"这个日志值不值得读"，**不是**归一化后的 `Event.fields` 键名。
> 归一化后到底用哪几个键（`user` / `src_ip` / `action` / `unit` / `message` …）由
> **`docs/event-fields.md`** 定义 —— 两份文档分工：本表管"原始长什么样"，字段字典管"归一化后叫什么"。

| 编号 | 日志源 | 典型路径 | 格式 | 编码 | 时间戳 | 滚动 | 关键字段 | 优先级 | 依据 |
|---|---|---|---|---|---|---|---|---|---|
| L-01 | 认证日志（Debian 系） | `/var/log/auth.log` | syslog RFC3164 | UTF-8 | `Mmm dd HH:MM:SS`（无年份） | logrotate 周/日 + gzip | ip / user / port / 结果 | P0 | 文档 |
| L-02 | 认证日志（RHEL 系） | `/var/log/secure` | syslog RFC3164 | UTF-8 | 同上 | logrotate + gzip | ip / user / port | P0 | 文档 |
| L-03 | 审计日志 | `/var/log/audit/audit.log` | `key=value`，`msg=audit(<epoch>:<seq>)` | ASCII/UTF-8 | epoch 秒.毫秒 | auditd 自身 `num_logs`/`max_log_file` | user / syscall / path / 结果 | P0 | 文档 |
| L-04 | 系统日志 | `/var/log/syslog`（Debian）`/var/log/messages`（RHEL） | syslog RFC3164 | UTF-8 | 同 L-01 | logrotate | 服务名 / 消息文本 | P0 | 文档 |
| L-05 | 内核日志 | `/var/log/kern.log`、`dmesg` | syslog，`[ 1234.567]` 相对时间 | UTF-8 | 内核相对秒（无墙钟） | logrotate | 设备 / OOM / 模块 | P1 | 文档 |
| L-06 | 防火墙（ufw/iptables） | `/var/log/ufw.log`、`/var/log/kern.log` | syslog + `SRC= DST= PROTO= SPT= DPT=` | UTF-8 | 同 L-01 | logrotate | ip / port / 动作 | P1 | 文档 |
| L-07 | cron | `/var/log/cron`（RHEL）、syslog（Debian） | syslog | UTF-8 | 同 L-01 | logrotate | user / 命令 | P1 | 文档 |
| L-08 | sudo | `/var/log/sudo.log`（需开启） | 文本 + `USER=; COMMAND=` | UTF-8 | `Mmm  d HH:MM:SS` | logrotate | user / 命令 / tty | P1 | 文档 |
| L-09 | 包变更 | `/var/log/dpkg.log`、`/var/log/apt/history.log`、`/var/log/yum.log` | 文本（空格分隔 / 段落） | UTF-8 | `YYYY-MM-DD HH:MM:SS` | logrotate（可关） | 包名 / 版本 / 动作 | P1 | 文档 |
| L-10 | nginx 访问 | `/var/log/nginx/access.log` | combined（CLF 扩展） | UTF-8 | `dd/Mmm/YYYY:HH:MM:SS ±ZZZZ` | 日切 + gzip（发行版配置） | ip / path / status / UA | P0 | 文档 |
| L-11 | nginx 错误 | `/var/log/nginx/error.log` | 文本，`YYYY/MM/DD HH:MM:SS [level] pid#tid: *cid msg` | UTF-8 | 本地时区，无偏移量 | 同上 | 级别 / 上游地址 | P1 | 文档 |
| L-12 | Apache 访问 | `/var/log/apache2/access.log`、`/var/log/httpd/access_log` | CLF / combined | UTF-8 | 同 L-10 | 同上 | 同 L-10 | P1 | 文档 |
| L-13 | 数据库 | `/var/log/mysql/error.log`、`/var/log/postgresql/*.log` | MySQL：`YYYY-MM-DDTHH:MM:SS.ffffff±ZZ:ZZ`；PG：`YYYY-MM-DD HH:MM:SS.mmm TZ [pid] LEVEL:` | UTF-8 | 带偏移 / 带时区名 | 自身参数轮转 | 账号 / 库名 / 语句 | P1 | 文档 |
| L-14 | 容器 stdout | `/var/lib/docker/containers/<id>/<id>-json.log` | JSON 行 `{"log","stream","time"}` | UTF-8 | RFC3339 **纳秒**，恒 UTC | 引擎自身（`max-size`） | 容器 id / stream | P1 | 文档 |
| L-15 | 应用日志（Java） | 业务自定义，常见 `/opt/app/logs/app.log` | 文本行 + **多行堆栈** | UTF-8 / GBK | `YYYY-MM-DD HH:MM:SS.mmm` | 按大小 + gzip | 级别 / 类名 / trace | P1 | 待实测 |
| L-16 | 应用日志（Python） | 同上 | 文本行 + `Traceback` 多行块 | UTF-8 | 依 logging 配置 | 按大小 | 级别 / 模块 | P1 | 待实测 |
| L-17 | 应用日志（JSON） | 同上，`*.jsonl` | 每行一个 JSON 对象 | UTF-8 | ISO8601 | 按大小 | 依业务字段 | P0 | 待实测 |
| L-18 | vsftpd / Samba | `/var/log/vsftpd.log`、`/var/log/samba/log.*` | vsftpd 双行对（`OK LOGIN` + `OK DOWNLOAD`） | UTF-8 | `Day Mon DD HH:MM:SS YYYY` | logrotate | user / ip / 文件路径 | P2 | 文档 |
| L-19 | IDS（可选） | `/var/log/snort/alert`、suricata `eve.json` | 文本 / JSON 行 | UTF-8 | 多种 | 自身 | 规则 id / 五元组 | P2 | 文档 |
| L-20 | systemd journal | `/var/log/journal/<machine-id>/*.journal`、`/run/log/journal/…` | **journald 二进制容器**，非文本 | — | 二进制时间戳（微秒） | journald 自身配额 | 全部 | P1（间接） | 文档 |

### 2.1 明确"不可按行读"的四类（M2 已拦截）

| 路径 | 真实格式 | 正确处理方式 | 本系统的处置 |
|---|---|---|---|
| `/var/log/wtmp` | utmp 定长记录（二进制） | `last` / `last -f` | 不纳入 Reader 行读取；如需登录历史，后续单独做 checker 调 `last` 输出 |
| `/var/log/btmp` | utmp（失败登录） | `lastb` | 同上；**不要**当文本读，会读出乱码还占用证据位 |
| `/var/log/lastlog` | 稀疏二进制 | `lastlog` | 同上 |
| `/var/log/journal/*.journal` | journald 私有格式 | `journalctl -o json` / `-o short-iso` | 不直读文件；由 `journalctl` 导出为文本/JSONL 再交给 Reader（见 4.1 建议） |

> 这四类如果在 M3 被当成普通文本读，预处理层会产出大量 `\x00` 乱码事件，进而污染告警。
> 结论写进 M2 的白名单：`reader` 遇到这些路径直接跳过并记录"格式不支持"，不计入失败。

---

## 三、Windows 日志源清单

| 编号 | 日志源 | 典型路径 | 格式 | 编码 | 时间戳 | 滚动 | 关键字段 | 优先级 |
|---|---|---|---|---|---|---|---|---|
| W-01 | 安全日志 | `%SystemRoot%\System32\winevt\Logs\Security.evtx` | EVTX 二进制（XML 视图） | 内部 UTF-16LE | 本地时区 + 高精度 | 引擎按大小覆盖 | 事件 ID / 账号 / 来源 IP | P0 |
| W-02 | 系统日志 | `…\Logs\System.evtx` | EVTX | 同上 | 同上 | 同上 | 7045 服务安装 / 7036 | P0 |
| W-03 | 应用日志 | `…\Logs\Application.evtx` | EVTX | 同上 | 同上 | 同上 | 应用崩溃 | P1 |
| W-04 | PowerShell 脚本块 | `…\Logs\Microsoft-Windows-PowerShell%4Operational.evtx` | EVTX，事件 4104 | 同上 | 同上 | 同上 | 脚本内容 | P1 |
| W-05 | Sysmon（如部署） | `…\Logs\Microsoft-Windows-Sysmon%4Operational.evtx` | EVTX | 同上 | 同上 | 同上 | 进程 / 网络 / 哈希 | P2 |
| W-06 | IIS 访问日志 | `C:\inetpub\logs\LogFiles\W3SVC1\u_exYYMMDD.log` | W3C 扩展（空格分隔 + `#Fields:` 头） | **UTF-8** | `date time`，**UTC** | 日切，不压缩 | ip / method / path / status | P1 |
| W-07 | 文本类应用日志 | 业务自定义 | 行文本，可能 UTF-16LE | UTF-16LE(BOM) / UTF-8 | 依配置 | 按大小 | 依业务 | P1 |

**W-01 关注的事件 ID**（供 M3 规则库对齐，本表只负责"能不能读到"）：

| 事件 ID | 含义 | 与等保/告警的关系 |
|---|---|---|
| 4624 / 4625 | 登录成功 / 失败 | 暴力破解、异常登录（高价值） |
| 4634 / 4647 | 注销 | 会话时长 |
| 4648 | 显式凭据登录 | 横向移动 |
| 4672 | 授予特殊权限 | 提权 |
| 4688 | 进程创建 | 可疑命令 |
| 4720 / 4726 | 创建 / 删除账号 | 账号管理 |
| 4732 / 4733 | 加入 / 移出管理员组 | 提权 |
| 1102 | **审核日志被清除** | 高危，必报 |
| 7045 | 新服务安装 | 持久化 |

> EVTX 不能按行读（是容器+分片结构）。M2 的处置与 journald 一致：**不直读二进制**，
> 由 PowerShell `Get-WinEvent -FilterHashtable ... | Export-Csv/ConvertTo-Json` 转成 JSONL 再进 Reader。
> 是否引入 `python-evtx` 这类第三方库，留到 M6 评估（零外网依赖约束 C-1 下，优先不加依赖）。

---

## 四、格式解析要点（预处理 M3 直接照这张表实现）

### 4.1 syslog（RFC3164 / RFC5424）—— 覆盖 L-01/02/04/05/06/07

```
Nov  8 13:09:48 kali sshd[1234]: Failed password for invalid user admin from 192.168.96.5 port 40122 ssh2
```

| 要点 | 说明 |
|---|---|
| 时间戳无年份 | 只能按"当前年"补齐；跨年回放会错，规则：若补出的时间比当前时间晚 30 天以上，减一年 |
| 日期补空格 | `Nov  8` 是双空格，切分必须按 `split(maxsplit=…)` 而不是固定列宽 |
| 无时区 | RFC3164 时间戳是**本地时间**，需读系统时区换算 UTC；RFC5424 自带 `Z`/`±ZZ:ZZ` |
| tag 提取 | `sshd[1234]:` → source=`sshd`，pid=1234；kernel 类日志无 tag |
| 结构 | `<PRI>` 前缀可能存在（RFC5424 必有），解析前先剥 |

### 4.2 Web 访问日志（CLF / combined）—— 覆盖 L-10/11/12

```
192.168.96.5 - - [08/Nov/2026:13:09:48 +0800] "GET /admin/login.php HTTP/1.1" 404 512 "-" "sqlmap/1.7"
```

| 要点 | 说明 |
|---|---|
| 带年份与时区 | `%d/%b/%Y:%H:%M:%S %z`，可直接 `strptime` 成 aware datetime |
| 引号内可能有空格 | 必须用"带引号的正则"切分，不能 `split()` |
| 空字段为 `-` | ip 为 `-` 表示未解析出，转字段时应置 None 而不是字符串 `"-"` |
| status 是核心 | 401/403 密集 → 越权探测；404 密集 → 目录扫描；500 密集 → 可能的注入 |
| UA 含敏感载荷 | sqlmap/nikto/nmap 等 UA 本身就是检出信号 |

### 4.3 `key=value` 文本 —— 覆盖 L-03/08

```
type=USER_AUTH msg=audit(1794113388.412:1201): pid=2345 uid=0 auid=1000 ses=3 msg='op=PAM:authentication acct="root" exe="/usr/sbin/sshd" res=failed'
```

| 要点 | 说明 |
|---|---|
| 时间是 epoch | `audit(1794113388.412:1201)` → 秒.毫秒 + 序列号，是唯一可靠排序依据 |
| 双引号包裹值 | 值里可能含空格，正则 `(\w+)=("([^"]*)"|\S+)` |
| `msg` 嵌套 | 外层 `msg=audit(...)` 与内层 `msg='op=…'` 同名，解析要取最后一次出现 |
| `res=` 是结论 | `success/failed` 直接映射告警级别 |

### 4.4 JSON 行 —— 覆盖 L-14/17

| 要点 | 说明 |
|---|---|
| 一行一对象 | 空行跳过；非 JSON 开头的行（如启动 banner）跳过并计数，不算解析失败 |
| 时间精度 | Docker 是 RFC3339 纳秒（9 位小数），`fromisoformat` 在 3.11+ 可解析，3.10 需截断到微秒 |
| 半行风险 | 读到文件尾部可能拿到写了一半的行 → **必须**判断行尾是否有换行符，没有则丢弃该行等下一轮 |
| 字段名不一致 | 用可配置的"时间字段候选表"：`time/ts/timestamp/@timestamp` |

### 4.5 多行事件 —— 覆盖 L-15/16（FR-2.3）

| 形态 | 起始行特征 | 续行特征 | 合并规则 |
|---|---|---|---|
| Java 堆栈 | `^\d{4}-\d{2}-\d{2}` 或 `ERROR/WARN/INFO` | `^\s+at ` / `^Caused by:` / `^\s+\.\.\. \d+ more` | 遇起始行则 flush 上一条 |
| Python traceback | `^Traceback \(most recent call last\):` | `^\s+File "` / `^[A-Za-z_.]+Error:` | 缩进续行 + 首个非缩进行结束 |
| 通用兜底 | — | 首字符为空格/tab 且上一条未超时 | 时间窗（默认 2s）+ 最大 200 行 |

> 合并后的 `Event.locator` 用**起始行**的 `file:line`，证据链取原始行时按行号区间回溯。

### 4.6 时间戳归一化（FR-2.4）

| 来源 | 原始形态 | 归一化动作 |
|---|---|---|
| RFC3164 | `Nov  8 13:09:48`（本地，无年） | 补年 → 按系统时区 → UTC |
| CLF / nginx | `08/Nov/2026:13:09:48 +0800` | `strptime` 带 `%z` → UTC |
| auditd | epoch 秒.毫秒 | `fromtimestamp(…, tz=UTC)` |
| journald / Docker | 微秒 / 纳秒，UTC | 截断到微秒 → UTC |
| IIS W3C | `2026-11-08 05:09:48`（UTC，无标记） | 直接标 UTC，**不要**再套本地时区 |
| 无时间戳的行 | 续行 / banner | 继承上一条事件时间，标记 `ts_inherited=True` |

---

## 五、滚动、编码、权限、容量

### 5.1 滚动命名（对应 `reader/rotation.py` 的归组规则）

| 方案 | 命名示例 | 新旧判断 | 备注 |
|---|---|---|---|
| logrotate 序号式 | `access.log` `access.log.1` `access.log.2.gz` | 序号越大越旧 | Debian/RHEL 默认，`rotate N` 控制保留份数 |
| 日期式 | `app.log-20261108.gz` | 日期越小越旧 | `dateext` 开启时 |
| copytruncate | 文件名不变，内容被截断 | inode 不变 + 文件变短 | nginx 若不开 reopen 就用这个，**必须**检测"变短" |
| 引擎自管 | Docker `max-size` / journald 配额 | 不看后缀 | 只做增量，不做归档补读 |
| 不滚动 | Windows EVTX | 按 `MaxSize` 覆盖 | 无归档概念 |

判据：**同目录下、以活动文件名为前缀、后缀为「.序号」或「-日期」，可带 .gz/.bz2/.xz**。
不满足的（如 `access.log.bak`）不纳入归档链 —— 避免把备份文件当成历史日志重复统计。

### 5.2 编码实测口径

| 环境 | 常见编码 | 处理 |
|---|---|---|
| Debian/Ubuntu/Kali、RHEL 系 | UTF-8 | 首选，直接解 |
| 国产化系统 / 老旧中间件导出 | GBK / GB18030 | 第二顺位；gb18030 是 gbk 超集，只需一条 |
| Windows 文本日志 | UTF-16LE（带 BOM） | BOM 识别后直接采信 |
| Windows IIS W3C | UTF-8（无 BOM） | 与 Linux 一致 |
| 二进制日志（wtmp/journal/evtx） | — | 不走解码链，直接排除 |

### 5.3 权限与"读不到"的处置（对应假设 A-1）

| 目标 | 典型权限 | 建议巡检账号 |
|---|---|---|
| `/var/log/auth.log`、`secure` | `0640 root:adm` / `root:root` | 加入 `adm` 组，或 sudo 单条只读命令 |
| `/var/log/audit/audit.log` | `0600 root:root` | 需 root 或 `CAP_DAC_READ_SEARCH` |
| journald | `systemd-journal` 组成员方可读全部 | 加入 `systemd-journal` 组 |
| EVTX | 需"事件日志读取者"权限 | 以管理员运行 |

**行为约定**：权限不足时记录一条 `info` 级"未能读取"，**不计入失败检查项、不中断整轮**
（已在 M2 落地：`ReaderError` 被 `expand_sources`/`iter_sources` 捕获并告警）。

### 5.4 容量与读取预算（支撑 NFR-1.1 / 1.4）

| 场景 | 日增量（估） | 单次全量读取 | 结论 |
|---|---|---|---|
| 小型内网单机 auth+syslog | 1 万 ~ 5 万行 | < 1s | M2 流式读取足够，无需增量 |
| 中型 Web 服务器 nginx access | 50 万 ~ 300 万行 | 3 ~ 20s | 走 FR-9 增量（按 inode+offset 断点），否则超 NFR-1.1 |
| 审计日志 auditd | 10 万 ~ 100 万行 | 1 ~ 7s | 同上 |

M2 实测（本机 Python 3.13，10.7MB / 10 万行 UTF-8）：**0.70s、峰值内存 0.2MB**，
证明"流式分块 + 逐行切分"路线满足 NFR-1.4（≤300MB）与 NFR-1.1 的一半预算。

---

## 六、实测采集（把"待实测"变成"已验证"）

仓库内附 `scripts/collect_log_samples.sh`，在靶机（Kali 192.168.96.128 / Metasploitable2）上执行，
只读地把各类日志的前 200 行拷到 `samples/`，并生成 `samples/manifest.txt`（路径、权限、大小、编码猜测）：

```bash
bash scripts/collect_log_samples.sh            # 默认输出到 ./samples
ls samples/ && head -3 samples/manifest.txt
```

用途有三：
1. 回填本表"依据"列的 *待实测*；
2. 作为 M3 预处理层的真实回归样本（比手写 fixture 靠谱）；
3. 作为 M7 性能测试的输入素材。

> 脚本对源文件只做 `head`/`stat`，不写、不改、不删目标系统文件（铁律 3）。

### 6.1 已固化的样本（不依赖靶机，CI 可跑）

`tests/fixtures/logs/` 下已有 A/C 构造的 4 份日志样本，加上 B 本期补的 2 份边界样本，
静态覆盖了"格式"与"编码"两条线；行为类场景（轮转、截断、10 万行）用脚本现场生成：

| 样本 | 覆盖点 | 来源 |
|---|---|---|
| `auth_ubuntu24.log`（27 行） | syslog + ISO8601 高精度时间戳（Ubuntu 24.04 / RHEL 9） | A/C 造 |
| `auth_centos7_secure.log`（15 行） | syslog + 传统时间戳、日期空格补位（CentOS 7） | A/C 造 |
| `nginx_access.log`（14 行） | combined 格式、UA 含载荷、URL 编码注入串 | A/C 造 |
| `app_multiline.log`（12 行） | Java 堆栈多行结构 | A/C 造 |
| `gbk_encoded.log`（4 行） | **GBK 中文日志** → 走 gb18030 分支 | B 补 |
| `broken_utf8.log`（3 行） | **混入非法字节的行** → 单行降级，其余行不受累 | B 补 |
| 轮转/截断场景 | inode 变化、文件变短 | `scripts/make_rotation_fixtures.py` 现场造 |
| 10 万行性能样本 | NFR-1.1 / 1.4 基准 | `scripts/make_huge_log.py` 生成（不进 git） |

> 为什么轮转不做成静态文件：它的语义是"读的过程中文件状态变了"，静态文件无法表达；
> 做成静态样本反而会让人误以为"读一个变短的文件"就等于"检测到轮转"。

---

## 七、风险与待确认项

| 编号 | 问题 | 影响 | 建议处置 | 找谁确认 |
|---|---|---|---|---|
| R-1 | journald 是二进制容器，Reader 无法"按行读" | 系统日志可能整块缺失 | 约定由 `journalctl -o json` 导出为 JSONL，Reader 只吃导出文件；契约不变 | A（是否纳入 Reader 抽象） |
| R-2 | EVTX 同上，且需管理员权限 | Windows 侧覆盖率低 | M6 再评估 `python-evtx`；本期用 `ConvertTo-Json` 中转 | A / C |
| R-3 | 契约 §三 `iter_lines(path)` 未留 `encoding`/`follow_rotation` 参数位 | 快照回放时编码可能漂移 | 已用**仅关键字、带默认值**的方式扩展，协议签名不变，无需改契约 | A 确认即可 |
| R-4 | 归档文件的 `locator` 怎么写（`access.log.2.gz:37`？） | 证据链里的行号要能被人手工复现 | **已确认（2026-11-08，A 采纳本表建议）**：`locator` = 归档文件自身路径 + 行号，如 `access.log.2.gz:37`；`reproduce` = `zcat access.log.2.gz \| sed -n '37p'`。不再另加"这是归档"的标记位 | 已闭环 |
| R-8 | 归一化后的 `Event.fields` 键名与原始日志字段不是一回事 | 各解析器各写各的键名，M4 写 checker 时才发现对不上 | 已出《Event.fields 字段字典》：**`docs/event-fields.md`**（核心 5 键 + 可选 6 键 + 12 个 action 枚举），本表只描述"原始格式"，不复述归一化键名 | 已闭环（契约 §二 那行待 A 终审） |
| R-5 | copytruncate 模式下"读到的重复行"如何避免重复计数 | 可能导致同一告警重复触发 | M2 已检测 `truncated` 事件；M4 增量层按 `(inode, offset)` 去重 | A |
| R-6 | 无年份的 RFC3164 跨年回放 | 时间判断偏一年 | 按 4.1 的"晚 30 天回退一年"规则处理，并写单测 | B（本期实现） |
| R-7 | 半行（写到一半的日志行） | 解析出残缺 JSON | 行尾无换行则丢弃等下一轮；M2 已保证只产出完整行 | B（本期实现） |

---

## 八、对下游模块的交付承诺

| 下游 | 承诺内容 |
|---|---|
| M3 预处理 | 6 类解析器的字段抽取规则已给出（第四节），样本由第六节脚本采集 |
| M4 引擎 | `iter_lines` 保证行号连续、只产出完整行、超长行截断并计数 |
| M5 快照回放 | 提供 `encoding` 固定参数，保证回放时解码方式与首次执行一致 |
| M6 等保映射 | 认证类日志（L-01/02/03、W-01）与"8.1.4.1 身份鉴别"等条款的对应由 C 落表 |
| M7 性能 | 读取层已给出 10 万行基准数据，可直接用于报告 |

---

*本表由 B 维护，随实测样本回填更新；格式层面的结论变更需同步 M3 负责人。*
