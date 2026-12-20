# Event.fields 字段字典

| 项目 | 内容 |
|---|---|
| 负责人 | B（数据采集与完整性，preprocess 归属） |
| 版本 | v1.0 |
| 日期 | 2026-11-08 |
| 回答的问题 | A 问的「`Event.fields` 那 7 个键名（ts/host/user/src_ip/action/unit/message）」 |
| 适用 | M3 预处理层产出 `Event` 时、所有 checker 读取 `Event.fields` 时 |
| 状态 | **已定稿，可直接按此实现**；需 A 在契约 §二 同步一行（见第五节） |

---

## 一、先纠正一处错位：那 7 个键里有 2 个不在 `fields` 里

`Event` 是**两层结构**，`ts` 和 `host` 早就存在于顶层，再放进 `fields` 就是同一份数据存两处，
checker 会分裂成 `event.ts` 和 `event.fields["ts"]` 两种写法 —— 这是最容易埋下的长期坑。

| 分类 | 键 | 说明 |
|---|---|---|
| **顶层**（契约 §二 已定，不动） | `ts` `source` `host` `fields` `raw` `locator` | `source` 是**配置里的逻辑源名**（`auth` / `nginx_access`），`host` 是主机名 |
| **`fields` 内**（本文定义） | 见第二节 | 从日志正文里抽出来的业务属性 |

所以正确说法是：**顶层 6 个字段 + `fields` 里 5 个核心键（+ 6 个可选键）**，
而不是"7 个键"。那 7 个里 `user` / `src_ip` / `action` / `unit` / `message` 采纳进 `fields`，
`ts` / `host` 归位到顶层。

## 二、核心键（5 个，每条 Event 都必须有，取不到填 `None`）

| 键 | 类型 | 语义 | 取值示例 |
|---|---|---|---|
| `user` | `str \| None` | 涉及的账号。登录/提权类取操作账号；无账号概念时 `None` | `admin`（含 invalid user）、`root`、`msfadmin` |
| `src_ip` | `str \| None` | 来源 IP，**只留 IP 不含端口**，保留原文写法（不转整数） | `192.168.96.1` |
| `action` | `str` | 归一化动作，**必须是第三节枚举里的值**，不得自造 | `auth_failure` |
| `unit` | `str \| None` | 产生该行的组件/单元：syslog 的 tag、journald 的 `_SYSTEMD_UNIT`、容器名 | `sshd`、`sudo`、`nginx`、`kernel` |
| `message` | `str` | 去掉时间戳与头部之后的正文。**可与 `raw` 不同**：`raw` 是整行原文（证据用），`message` 是正文（规则匹配用） | `Failed password for invalid user admin from 192.168.96.1 port 51234 ssh2` |

> `user` 与 `src_ip` 允许 `None`，但**不允许字符串 `"-"`**。Web 日志里的 `-` 表示"无值"，
> 直接保留会让 `user == "-"` 的告警出现在报告里，人还得自己翻译一遍。

## 三、`action` 枚举（12 个，闭集）

| 值 | 什么时候用 | 典型来源 |
|---|---|---|
| `auth_success` | 认证成功（登录/密钥登录/PAM 通过） | `Accepted password/publickey`、auditd `res=success` |
| `auth_failure` | 认证失败（含无效用户） | `Failed password`、`authentication failure`、auditd `res=failed` |
| `sudo_command` | 成功执行提权命令 | `sudo: … COMMAND=/bin/cat` |
| `sudo_failure` | 提权鉴权失败 | `sudo: … 3 incorrect password attempts`、`pam_unix(sudo:auth): authentication failure` |
| `http_request` | 一次 HTTP 请求（成败看 `status`） | nginx/apache/IIS access log |
| `exec` | 进程/命令执行 | auditd `type=EXECVE`、Sysmon 1 |
| `file_change` | 文件内容变更 | 一般来自 FR-3 哈希通道，不产 Event；应用日志自报时用 |
| `config_change` | 配置变更 | 应用日志自报 |
| `service_install` | 服务/驱动安装 | Windows 7045、systemd `Reloading` |
| `account_change` | 账号增删改、加入特权组 | 4720/4726/4732 |
| `log_clear` | 日志被清空 | Windows 1102（**高危，必报**） |
| `other` | 以上都不贴切 | 兜底，**不允许出现空串** |

规则只应基于 `action` 做分支，不再各自写正则去猜"这行到底是成功还是失败"。
**这是本字典最大的价值**：把"成功/失败"的判断收敛到预处理层一处。

## 四、可选键（6 个，按日志类型出现，没有就 `None`）

| 键 | 类型 | 语义 | 出现场景 |
|---|---|---|---|
| `port` | `int \| None` | 来源端口（**整数**，不是字符串） | sshd `port 51234`、ufw `SPT=` |
| `path` | `str \| None` | URL 路径（含 query，不解码） 或 文件路径 | nginx `%r`、auditd `name=` |
| `status` | `int \| None` | HTTP 状态码 / 命令退出码 | nginx `$status`、IIS `sc-status` |
| `method` | `str \| None` | HTTP 方法 | `GET` / `POST` |
| `ua` | `str \| None` | User-Agent 原文 | `Nikto/2.1.6`、`sqlmap/1.7`（本身就是检出信号） |
| `user_valid` | `bool \| None` | 账号是否存在。`invalid user X` → `False`，正常账号 → `True` | sshd；**用户名枚举**的判据，别丢 |
| `dst_ip` | `str \| None` | 目的 IP，预留给连接类/防火墙日志 | ufw `DST=`、netstat 类 |

## 五、三套命名怎么对齐（这是 A 真正要的答案）

同一个概念现在有三种写法，逐一处置：

| 来源 | 现有写法 | 处置 | 要改的地方 |
|---|---|---|---|
| 接口契约 v1 §二 | `fields`：`ip / user / port / path / status` | **改**：`ip` → `src_ip`；补上 `action` / `unit` / `message` | 一行，见下方 diff |
| `rules/builtin.yaml` | `(?P<ip>\S+)` + `group_by: ip` | **不改** | 那是 `log_pattern` 的**正则命名组**，作用域仅限该规则内部，不定义 `Event.fields` |
| A 对话里列的 7 键 | `ts / host / user / src_ip / action / unit / message` | **部分采纳**：`ts`/`host` 移到顶层（本来就在）；其余 5 个进 `fields` | 无 |

契约 §二 需要的最小改动（**请 A 终审后合入**）：

```diff
-| `fields` | `dict` | 抽取字段：ip / user / port / path / status | B | checker |
+| `fields` | `dict` | 抽取字段，键名与类型见 `docs/event-fields.md`：
+|          |        | 核心 5 键 user / src_ip / action / unit / message（可 None，但不用 "-"），
+|          |        | 可选 6 键 port / path / status / method / ua / user_valid / dst_ip | B | checker |
```

**为什么坚持 `src_ip` 而不是 `ip`**：防火墙/连接类日志里天然有 `SRC=` 与 `DST=` 两个地址，
叫 `ip` 到那天必须二选一改一次名，所有 checker 跟着返工；现在叫 `src_ip`，
将来加 `dst_ip` 是纯增量。改名成本现在最低（只有一行契约 + 我的预处理层还没写）。

## 六、各格式抽取映射（M3 直接照这张表写）

真实样本取自 `tests/fixtures/logs/`，下面每一行都是**现有样本里真实存在的行**。

### 6.1 syslog（sshd / sudo）—— 覆盖 L-01/02/04

```
2026-11-08T13:21:02.401221+08:00 lab-ubuntu sshd[2048]: Failed password for invalid user admin from 192.168.96.1 port 51234 ssh2
```

| 键 | 值 | 抽取依据 |
|---|---|---|
| `ts`（顶层） | `2026-11-08T05:21:02.401221Z` | ISO8601 带偏移 → 转 UTC |
| `host`（顶层） | `lab-ubuntu` | 时间戳后第一个 token |
| `unit` | `sshd` | `tag[pid]:` 的 tag，PID 丢弃 |
| `action` | `auth_failure` | `Failed password` |
| `user` | `admin` | `for invalid user (\S+)` / `for (\S+) from` |
| `user_valid` | `False` | 出现 `invalid user` |
| `src_ip` | `192.168.96.1` | `from (\S+)` |
| `port` | `51234` | `port (\d+)` → int |
| `message` | `Failed password for invalid user admin from … ssh2` | 冒号后全部 |

### 6.2 nginx combined —— 覆盖 L-10

```
192.168.96.129 - - [08/Nov/2026:13:19:12 +0800] "GET /admin.php HTTP/1.1" 404 162 "-" "Nikto/2.1.6"
```

| 键 | 值 | 备注 |
|---|---|---|
| `action` | `http_request` | 固定 |
| `src_ip` | `192.168.96.129` | 首字段 |
| `user` | `None` | 第二、三字段是 `-` → `None`，**不要写成 `"-"`** |
| `method` | `GET` | 请求行切分 |
| `path` | `/admin.php` | 含 query 时不解码（`%27` 原样保留，注入特征要留着） |
| `status` | `404` → int | |
| `ua` | `Nikto/2.1.6` | 扫描器 UA 直接可判 |
| `unit` | `nginx` | 来自逻辑源 `format`，不是行内 |
| `port` | `None` | combined 格式不含客户端端口 |

### 6.3 auditd（key=value）—— 覆盖 L-03

```
type=USER_AUTH msg=audit(1794113388.412:1201): pid=2345 uid=0 auid=1000 msg='op=PAM:authentication acct="root" exe="/usr/sbin/sshd" res=failed'
```

| 键 | 值 | 备注 |
|---|---|---|
| `ts` | epoch `1794113388.412` → UTC | 唯一可靠时间源 |
| `unit` | `audit` | |
| `action` | `auth_failure` | `res=failed`；`res=success` → `auth_success` |
| `user` | `root` | `acct="…"` 优先，退化到 `uid=` |
| `src_ip` | 视 `addr=` 而定，无则 `None` | 该行没有 `addr=` |
| `message` | 内层 `msg='…'` 的内容 | 内外两层 `msg` 同名，取**最后一次**出现 |

### 6.4 JSON 行 / 应用日志 —— 覆盖 L-14/17、L-15

```
2026-11-08T13:22:01.123+08:00 ERROR [http-nio-8080-exec-3] com.example.AuthFilter - Authentication failed for user msfadmin
```

| 键 | 值 | 备注 |
|---|---|---|
| `unit` | `com.example.AuthFilter` | 或配置里的应用名 |
| `action` | `auth_failure` | `Authentication failed` |
| `user` | `msfadmin` | `for user (\S+)` |
| `message` | 堆栈合并后的完整正文 | 多行合并由 M3 做，`locator` 取**起始行** |

Docker 的 `{"log","stream","time"}`：`time` → `ts`（纳秒截到微秒），`log` → `message`，
`stream` 不进 fields（无 checker 用），需要时从 `raw` 里取。

### 6.5 不应产出 `Event` 的日志

`wtmp` / `btmp` / `lastlog` / `*.journal` / `.evtx` 是二进制容器（见调研表 2.1 节），
**由读取层直接排除**，不进预处理，自然也没有 fields 的问题。

## 七、验收断言（M3 用这三条卡住）

```python
# 1. 键集合必须收敛：不允许出现字典外的键
assert set(ev.fields) <= CORE_KEYS | OPTIONAL_KEYS

# 2. 核心键必须存在（值可以是 None，键不能缺）
assert set(CORE_KEYS) <= set(ev.fields)

# 3. action 必须在枚举内，message 非空
assert ev.fields["action"] in ACTIONS
assert ev.fields["message"]
```

对应的可执行常量已落到 `src/intranet_inspection/preprocess/fields.py`（M3 直接用），
并有 `tests/test_preprocess_fields.py` 覆盖上面三条 + 七键归位逻辑。

---

*本字典由 B 维护。若要加键，先说明「哪个 checker 需要它、用现有键为什么不行」，再改本文与 `fields.py`。*
