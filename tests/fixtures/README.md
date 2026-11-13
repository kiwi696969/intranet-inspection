# 测试样本说明

这些是**手工构造的日志样本**，用于单元测试和 CI。所有样本不含任何真实主机数据，
IP 使用 `192.168.96.0/24`（靶场网段，RFC1918 私有）和 `203.0.113.0/24`（RFC5737 文档专用段）。

## 为什么需要这批样本

`FileReader` / `preprocess` / `checks` 的测试**不能依赖真实机器**：

- CI 跑在 GitHub 的 runner 上，那里没有你的靶场，也没有 `/var/log/auth.log`
- 真实日志内容每天都在变，写成断言第二天就挂
- 权限、轮转、编码这些边界情况，真实环境里等不到

所以先把样本固化在这里，任何人 clone 下来都能跑全部测试。

## 样本清单

| 文件 | 覆盖的日志格式 | 主要用途 |
|---|---|---|
| `logs/auth_ubuntu24.log` | syslog，**ISO8601 高精度**时间戳 | Ubuntu 22.04+/24.04、RHEL 9 的认证日志 |
| `logs/auth_centos7_secure.log` | syslog，**传统**时间戳 | CentOS 7/8、Ubuntu 20.04 的 `/var/log/secure` |
| `logs/nginx_access.log` | nginx combined | Web 攻击痕迹识别、字段抽取 |
| `logs/app_multiline.log` | 应用日志，含 Java 堆栈 | 多行事件合并 |

## 两套时间戳格式必须都支持（最容易踩的坑）

同一份认证日志，不同发行版写出来的时间戳格式完全不同：

```
# Ubuntu 24.04 / RHEL 9（高精度 ISO8601）
2026-11-08T13:21:02.401221+08:00 lab-ubuntu sshd[2048]: Failed password for ...

# CentOS 7 / Ubuntu 20.04（传统格式，注意日期是空格补位的 "Nov  8"）
Nov  8 13:21:02 lab-centos7 sshd[2048]: Failed password for ...
```

已实测确认：Ubuntu 24.04 的 `/etc/rsyslog.conf` 里**没有** `$ActionFileDefaultTemplate
RSYSLOG_TraditionalFileFormat` 指令，即默认输出高精度格式。老系统则有这条指令。

预处理模块的时间解析必须同时吃这两种，**并且传统格式没有年份**——需要按「当前年份，
跨年时回退一年」的规则补全。这个细节不写对，12 月底做的测试到 1 月就报错。

## 预期检出结果（供 C 写断言）

### `auth_ubuntu24.log` —— 27 行

| 规则 | 预期 | 依据 |
|---|---|---|
| `ssh_brute_force` | **触发，critical** | 192.168.96.1 失败 13 次（阈值 10），且第 17 行出现 Accepted → `success_after_fail` 升级 |
| `ssh_root_login` | **触发，medium** | 第 19 行 root 从 192.168.96.129 登录成功 |
| `sudo_failure` | **不触发** | 失败 3 次，阈值 5，属对照组 |
| `ssh_brute_force`（203.0.113.45） | **不触发** | 失败 3 次，未达阈值，属对照组 |

这份样本是故意同时包含「正例 + 反例 + 升级场景」的。断言时要注意：
`ssh_brute_force` 应产出 **1 条**（按 IP 聚合），不是 13 条。

### `auth_centos7_secure.log` —— 15 行

| 规则 | 预期 | 依据 |
|---|---|---|
| `ssh_brute_force` | **触发，critical** | 失败 11 次 + 第 12 行 Accepted root |
| `ssh_root_login` | **触发，medium** | 第 12 行 |

注意第 14 行的 sudo 格式与 Ubuntu **完全不同**：

```
# CentOS 风格
Nov  8 13:22:40 lab-centos7 sudo:   msfadmin : 3 incorrect password attempts ; TTY=pts/0 ...

# Ubuntu 风格
2026-11-08T13:24:10 lab-ubuntu sudo: pam_unix(sudo:auth): authentication failure; logname=...
```

`sudo_failure` 的正则要能同时匹配这两种，否则在 CentOS 上永远 0 告警。

### `nginx_access.log` —— 14 行

| 规则 | 预期 | 依据 |
|---|---|---|
| `web_scan_detect`（待实现） | **触发** | 5 条 Nikto UA + 探测 `/admin.php` `/.git/config` `/backup.zip` `/shell.php` |
| `sql_injection`（待实现） | **触发** | 2 条 sqlmap UA + `%27%20OR%20%271%27%3D%271` / `SLEEP(5)` |
| `web_login_bruteforce`（待实现） | **触发** | 同一 IP 对 `/login` 3 次 401 后 1 次 200 |

这三条规则还没写进 `rules/builtin.yaml`，**归 B**（web 类检测）。样本已就位。

### `app_multiline.log` —— 12 行，预期合并为 5 条事件

| 原始行 | 预期 |
|---|---|
| 1–8 | **合并为 1 条事件**（`ERROR` + 6 行 Java 堆栈 + `... 27 more`） |
| 9 | 1 条 |
| 10–11 | 1 条（WARN 上传 + ERROR 拦截，同一次请求，可合并可不合，按时间间隔判断） |
| 12 | 1 条 |

判定依据：以时间戳开头的行为新事件起点，不以时间戳开头的续行归入上一条。
**续行必须以 `\t` 或空格开头**才能被识别为堆栈，这是 Java/Python 堆栈的共同特征。

样本里第 10 行的 `../../../etc/cron.d/backdoor.sh` 是路径穿越痕迹，留意不要被当作
正常文件名过滤掉。

## 使用方式

```python
# tests/test_reader.py
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures" / "logs"

def test_read_auth_log():
    events = list(reader.iter_lines(str(FIXTURES / "auth_ubuntu24.log")))
    assert len(events) == 27
```

**不要在测试里写 `open()`**——用 `ctx.reader`，或用 `FileReader` 直接指向这里。
这是契约铁律 1 的要求，也让快照回放能复用同一批测试。

## 样本来源与"待补"的现状

**已补（B，11-08）**：`gbk_encoded.log`、`broken_utf8.log` —— 静态样本，直接提交，见 `test_reader_encoding.py`。

**不做成静态文件**：`auth.log.size_shrink`、`auth.log.rotated`。

这两者的语义是「**读取过程中文件状态变了**」——截断发生在 `stat` 之后、读取之前；轮转发生在两次巡检之间。静态文件无法表达这种时序，即使造出来，测的也只是"文件变小了会怎样"，而不是真正的截断检测逻辑。

正确做法是用 `scripts/make_rotation_fixtures.py` **在现场造**：脚本按时间线依次写文件、rename、truncate，让被测代码经历真实的状态迁移。这样测试才和线上一致。

**用脚本生成、不进 git**：`huge_10w.log`（`scripts/make_huge_log.py`）。产出落在 `tests/fixtures/logs/_generated/`，已在 `.gitignore` 中忽略——体积大、可重建，提交进去只会让 clone 变慢。

---

## 待补样本

**清单已清零（A 维护，11-12 核对）**。早先挂在这里的四项，逐项是这样落地的：

| 场景 | 状态 | 落地方式 |
|---|---|---|
| `gbk_encoded.log` / `broken_utf8.log` | ✅ 已补 | 静态样本进 git，见 `test_reader_encoding.py` |
| `auth.log.size_shrink`（读取中截断） | ✅ 已知做法 | **不做静态文件**，`scripts/make_rotation_fixtures.py` 现场造时序 |
| `auth.log.rotated`（两次巡检间轮转） | ✅ 已知做法 | 同上 |
| `huge_10w.log`（10 万行） | ✅ 已知做法 | `scripts/make_huge_log.py` 生成到 `_generated/`，不进 git |

后三项刻意不提交静态文件：它们要测的是「**读取过程中状态变了**」这种时序，静态文件表达不了；提交进去只会让 clone 变慢，还会让人误以为"读一个变短的文件就等于检测到截断"。

再要加新场景时直接往这张表里加一行，并写清「静态样本 / 脚本现场造」二选一 —— **别只在代码里造数据却不在表里留名字**，下一个人排查时会重复造一遍。
