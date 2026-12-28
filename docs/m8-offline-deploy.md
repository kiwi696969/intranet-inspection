# M8 离线部署：无外网、无 Python 的机器怎么装

> 一句话：拷一个目录过去，跑 `sh deploy/install.sh`，它自己会告诉你装没装好。
> 目标机上**不需要 Python**、**不需要联网**、**不需要 root**（能写安装目录就行）。

这份文档管的是"**装**"这件事。开发机上的六项验收（`scripts/acceptance.py`）管的是
"**写对没有**"，两者不能互相替代，理由见 §7。

---

## 1. 包长什么样

```
intranet-inspection-0.1.0-linux-x86_64/
├── bin/
│   ├── inspect                 # 冻结的可执行文件（内含 Python 3.12 运行时）
│   └── _internal/              # 依赖与 .so，PyInstaller 产物，别单独拷走 inspect
├── rules/
│   ├── builtin.yaml            # 12 条检测规则
│   └── compliance.yaml         # 等保 GB/T 22239-2019 三级映射
├── config/
│   ├── site.yaml.tmpl          # 演示站点的配置模板（含 @APP@ 占位符）
│   └── example.yaml            # 全部配置项的注释样例
├── demo/                       # 可直接跑的靶场：target/ 被检对象、logs/ 日志、baseline/
├── deploy/
│   ├── install.sh              # 装机：校验 → 展开路径 → 自检
│   └── verify.sh               # 复检：版本 → 配置 → 自检 → 靶场一轮
├── docs/                       # 本文件、验收与复盘、接口契约、用户手册
├── MD5SUMS
└── BUILD-INFO.txt              # 构建环境、glibc 下限、构建期自证结果
```

`bin/inspect` 与 `bin/_internal/` 是**一个整体**。只拷 `inspect` 那一个文件会在启动时
报 "Failed to load Python DLL" —— 这类错误看起来像"环境不兼容"，实际是拷贝不完整。

---

## 2. 构建（在联网的开发机 / 构建机上）

```bash
python scripts/build_offline.py            # 一条命令：冻结 → 装配 → 自证 → 出 zip
python scripts/build_offline.py --no-verify   # 只构建，跳过自证（调试用，交付别这么干）
```

脚本做四件事，任何一步失败都会**非零退出**，不会留下一个"看起来完整"的包：

| 步骤 | 做什么 | 失败会怎样 |
|---|---|---|
| 冻结 | PyInstaller `--onedir`，带上 `report/templates/*.j2` | 出报告时 `FileNotFoundError`（源码树里永远复现不了） |
| 装配 | `bin/ rules/ config/ demo/ docs/ deploy/` + `MD5SUMS` | 少文件 |
| 自证 | 把包拷到**与构建路径无关的临时目录**，跑 `install.sh` + `selfcheck` + 靶场一轮 | 构建直接失败 |
| 出清单 | `BUILD-INFO.txt`（含实测 glibc 下限） | — |

### 2.1 两条容易被忽略的要求

**① 构建机需要联网。** 依赖从 PyPI 装（typer / rich / pyyaml / pydantic / jinja2 / pyinstaller）。
这正是"离线包"存在的意义：**构建时联网，部署时不联网**。

**② 构建用的解释器必须带 `libpython*.so`。** pyenv 默认编译出来的是静态库
`libpython3.11.a`，PyInstaller 会直接拒绝：

```
ERROR: Python was built without a shared library
```

这不是能绕过去的限制 —— 冻出来的二进制要在目标机上**动态加载**解释器，静态库加载不了。
脚本会自己找：当前解释器不行就找一个带共享库的系统 Python（如 `/usr/bin/python3`）建 venv，
再用 `virtualenv` 兜底（Debian 最小安装常常没有 `ensurepip`）。两条路都断了才报错。

### 2.2 为什么是 onedir 而不是 onefile

onefile 每次启动都要把内置运行时解压到 `$TMPDIR`。加固过的机器上 `/tmp` 常挂 `noexec`，
一解压就 "Permission denied" —— 而这台机器上你多半连 strace 都没有。
onedir 只 mmap 自己的 `_internal/`，不受 `TMPDIR` 策略影响，启动也快一个数量级。
代价是"一个目录"而不是"一个文件"，对交付不构成问题。

---

## 3. 部署（在目标机上）

```bash
# 1) 拷过去（U 盘 / scp / 堡垒机文件通道都行），解压
unzip intranet-inspection-0.1.0-linux-x86_64.zip
cd intranet-inspection-0.1.0-linux-x86_64

# 2) 装（默认装到当前目录，不需要 root；要装到 /opt 就先把目录挪过去再跑）
sh deploy/install.sh

# 3) 想直接敲 inspect
ln -s "$PWD/bin/inspect" /usr/local/bin/inspect
```

> 用 tar 打包时会自带权限位；zip 在部分工具下会丢 `+x`，所以 `install.sh`
> 里专门补了一次 `chmod +x bin/inspect` —— 不补的话目标机上第一次执行就是
> "Permission denied"，而那一刻人往往会先怀疑是文件坏了。

`install.sh` 做四步，任何一步失败都会停下并说明原因：

1. **完整性校验**（`md5sum -c MD5SUMS`）—— 在展开占位符**之前**做。
   顺序不能反：展开过再校验必然对不上，那样"包坏了"和"装过了"会变成同一个现象。
2. **展开 `@APP@`** —— 安装路径不可能在构建期知道，所以配置与基线里的绝对路径
   在构建期统一写成 `@APP@`，装机时就地替换成真实路径。
3. **补可执行位** —— zip 传输会丢 `+x`。
4. **自检**（`inspect selfcheck`，六项）。不过就非零退出。

> `config/site.yaml` 已存在时**不覆盖**。改过配置的人不会被自己的第二次安装打回原形。

---

## 4. 装完怎么用

```bash
inspect selfcheck                                   # 六项装机自检
inspect config show -c config/site.yaml             # 配置被理解成什么（含默认值与路径解析）
inspect run    -c config/site.yaml --no-fail-on-high  # 跑一轮
inspect report -c config/site.yaml --no-fail-on-high  # 跑一轮并出 HTML/MD 报告
```

演示靶场（`demo/`）跑出来应该是 **14 条（high 10 / medium 3 / low 1）**：

```bash
inspect run -c config/site.yaml --no-fail-on-high
# 发现：high 10 / medium 3 / low 1 / info 0；冷静期拦截 0 条
```

> 第二轮再跑会是 **0 条 + 冷静期拦截 14 条**，这是对的：同样的 14 个问题不重复通知。
> 数字变小不是"修好了"，报告里"抑制 N 条"那一行才是解释。

---

## 5. 六项自检：每项在防什么

`inspect selfcheck` 不依赖源码树、不依赖 pytest（目标机上都没有），
它现场造一个一次性站点、跑完一轮、出报告、再回放一遍。

| # | 检查项 | 装错了会出现什么 |
|---|---|---|
| 1 | 运行环境 | 非 UTF-8 locale 打印中文时 `UnicodeEncodeError`；非 POSIX 平台权限位恒 0 |
| 2 | 规则装配 | 规则文件没跟着包走 → 0 条规则、`run` 空跑 |
| 3 | 端到端巡检 | 基线路径口径分裂 → `file_integrity` 恒 0 条，而报告上看不出来 |
| 4 | 报告生成 | `*.j2` 模板没打进包 → 第一份报告就 FileNotFoundError |
| 5 | 回放一致 | 快照漏采被扫的目录 → 回放比真机多一条"未判定" |
| 6 | 目录可写 | 装到只读目录 / 用普通用户跑 → 去重记忆落不了盘，下一轮重复发告警 |

### 退出码

| 码 | 含义 | 现场怎么办 |
|---|---|---|
| 0 | 六项全 PASS | 装好了 |
| 1 | 有 FAIL | 看表里那一行，查 §6 对照表 |
| 2 | 有 SKIP | **不算通过** —— 有检查项因环境不满足根本没跑 |

> SKIP 单独一个非零退出码是有意的。把"没跑"和"跑过了"混在同一个绿色结论里，
> 与契约 §5.4 说的"`0 条` 和没查同形"是同一个坑。

---

## 6. 故障对照

| 自检输出 | 根因 | 处置 |
|---|---|---|
| `规则文件缺失：.../rules/builtin.yaml` | 只拷了 `bin/` | 整个目录拷全 |
| `11 个 checker 未注册` | 冻结时漏了 checker 模块（`pkgutil` 在冻结核里发现不到） | 用 `build_offline.py` 构建（它会生成显式 import 的入口脚本）；手写 spec 会踩这个坑 |
| `只出 0 条结论` / `这几条规则一条结论都没出` | 规则启用列表为空、或 checker 没注册 | `inspect config show` 看 `规则：N 条，启用 M 条` |
| `完整性检查出 0 条` | `targets.baseline_file` 没配或路径不对 → 基线没加载 | `inspect baseline show -c <配置>`；按提示 `inspect baseline accept --roots ...` 建基线 |
| `完整性检查出 10 条（5 high + 5 medium）` | 基线键与 `baseline_paths` **写法不一致**（相对 vs 绝对） | 两边用同一套绝对路径重建基线 |
| `报告生成 FAIL ... templates/` | 模板没随包分发 | 用 `build_offline.py` 构建（`--add-data` 已带） |
| `回放一致 FAIL（只在回放：suid_unexpected）` | 快照没采到被扫的**目录**（只采了文件） | 把该目录本身也列进 `targets.baseline_paths` |
| `目录可写 FAIL` | 安装目录属主是 root，你用普通用户跑 | `chown -R <用户> <安装目录>`，或装到用户主目录下 |
| `终端编码 ... UnicodeEncodeError` | `LANG=C` / cron 里没设 locale | `export LANG=C.UTF-8`（CLI 已内置 UTF-8 兜底，仍报错说明 stdout 被别的程序接管了） |
| 启动即 `GLIBC_2.xx not found` | 目标机 glibc 比构建机老 | 见 §8，需在更老的发行版上重建 |

---

## 7. 和 `scripts/acceptance.py` 的关系

| | `acceptance.py`（开发机） | `inspect selfcheck`（目标机） |
|---|---|---|
| 需要 Python | 需要 | **不需要**（已冻结） |
| 需要源码树 | 需要（`tests/`、`tools/`） | 不需要 |
| 检查范围 | 六项，含**全量用例**（1251 条）、等保映射自检、打包复检 | 六项，含端到端一轮 + 回放一致 + 报告生成 |
| 谁跑 | 开发者 / CI | 装机的人 |

两者**故意重叠但不互相替代**：用例全绿证明"代码对"，装机自检证明"这份包装对了、
在这台机器上跑得起来"。把后者省掉，交付现场就只剩一句"我这台是好的"。

---

## 8. 已知局限（都是真的，不是免责声明）

| 局限 | 具体到数字 | 怎么绕 |
|---|---|---|
| **平台绑定** | 本包只出 `linux-x86_64`；PyInstaller 产物不能跨 OS/架构 | 目标机是 Windows/ARM，就必须在对应平台上重跑 `build_offline.py` |
| **glibc 下限** | 本包实测 **2.17**（2026-12-28 在 CentOS 7 / `manylinux2014` 容器重建；当日读数链：Ubuntu 24.04 2.38 → Debian 10 2.28 → CentOS 7 **2.17**）。**能跑**：CentOS 7(2.17) / RHEL 7、Ubuntu 18.04(2.27) / 20.04(2.31) / 22.04(2.35) / 24.04、Debian 9~13、RHEL/Rocky 8+、麒麟 V10、统信 UOS —— 即所有 glibc ≥ 2.17 的发行版 | 重建步骤见 §8.1 / §8.2；glibc < 2.17（CentOS 6 2.12、Ubuntu 12.04 2.15 等已 EOL）才需更老构建机或目标机 venv |
| **不是单文件** | `bin/` 是目录（装后约 52 MB / zip 21.3 MB / 101 条目，glibc 2.17 版；2.28 中间版为 26 MB / 13.4 MB / 102 条目） | 用 tar 保留权限位更稳 |
| **首启稍慢** | 实测 `inspect version` 0.29–0.31 s，六项自检 0.68 s（onedir，页缓存冷时） | 无（比 onefile 每次解压快一个数量级） |
| **`sed -i` 是 GNU 语法** | `install.sh` 在 macOS 上会报 `invalid option -- i` | Linux 目标机不受影响；macOS 上手工替换 `@APP@` |
| **演示靶场是"造的"** | `demo/` 里的 passwd/日志是固定内容，不是这台机器的真实状态 | 真巡检改 `config/site.yaml` 的 `targets` 指向真实路径 |

> glibc 那个数字是构建时从二进制的符号版本里读出来的（`BUILD-INFO.txt`），不是估的。
> 只扫启动器会得到一个**乐观到危险**的 2.14 —— 真正把下限顶上去的是
> `_internal/libpython3.12.so`，所以脚本扫整个 `_internal/`。

### 8.1 重建记录：glibc 2.38 → 2.28（2026-12-28）

构建机就是这台 Windows 的 WSL2 `Ubuntu-24.04` 里**已装好的 Docker 29.1.3**（不需要 Docker Desktop / Windows 管理员权限）。
镜像走 `docker.m.daocloud.io`（本网络直连 Docker Hub 超时）；Debian 10 的 apt 源已迁 archive，`binutils` 从 `archive.debian.org` 装。
`scripts/build_offline.py` 一行未改：

```bash
docker run --name mk-builder docker.m.daocloud.io/library/python:3.10-slim-buster bash -c '
cat > /etc/apt/sources.list <<LIST
deb http://archive.debian.org/debian buster main
deb http://archive.debian.org/debian-security buster/updates main
LIST
apt-get -o Acquire::Check-Valid-Until=false update -qq && apt-get install -y -qq binutils
python -m pip install -q --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple \
  pyinstaller typer rich pyyaml pydantic jinja2'
docker commit mk-builder inspect-builder:glibc228 && docker rm mk-builder

docker run --rm -v "$PWD":/work -w /work inspect-builder:glibc228 \
  python scripts/build_offline.py --python "$(command -v python)" --max-glibc 2.28
```

本次实测（2026-12-28，主干 `23215d1`）：

| 项 | 值 |
|---|---|
| glibc 下限 | **2.28**（`objdump -T` 扫 `bin/inspect` 与 `_internal/*.so`，来源 objdump） |
| 冻结解释器 | Python 3.10.12（Debian 10）/ PyInstaller 6.22.3 `--onedir` |
| 产物体积 | 26.1 MB（101 文件）→ zip **102 条目 / 13.4 MB**，md5 `4ec0866711140500d354513aeb6c12e6` |
| 构建期自证 | 换路径安装成功；`selfcheck` 6/6 PASS；靶场 14 条（high 10 / medium 3 / low 1 / info 0）；报告 31 KB；基线三态未变形 |

> 备注：`quay.io/pypa/manylinux2014_x86_64`（glibc 2.17）镜像可拉，但它自带的
> `/opt/python/cp310-cp310` 是静态 libpython（`Py_ENABLE_SHARED=0`），被
> `build_offline.py` 的 `_has_shared_lib` 直接拒绝；要出 2.17 包需在该镜像里自编译共享库 Python（**同日已完成，见 §8.2**）。

### 8.2 再往下：glibc 2.17（CentOS 7）重建记录（2026-12-28）

CentOS 7 基座是 `quay.io/pypa/manylinux2014_x86_64`（glibc 2.17）。它自带的 `/opt/python/cp310-cp310` 是静态 libpython，
所以先在该镜像里**自编译共享库 CPython 3.10.12**（OpenSSL 用 EPEL7 的 `openssl11` 1.1.1k），再跑同一个构建脚本：

```bash
# ① 基座准备：CentOS 7 源切清华 centos-vault；SCLo 源在 vault 已 403 → 禁用；装 devel 依赖
docker run --name mk-builder217 quay.io/pypa/manylinux2014_x86_64:latest bash -c '
sed -i -e "s|^mirrorlist=|#mirrorlist=|g" \
       -e "s|^#\?baseurl=http://mirror.centos.org/centos/\$releasever|baseurl=https://mirrors.tuna.tsinghua.edu.cn/centos-vault/7.9.2009|g" \
       -e "s|^#\?baseurl=http://vault.centos.org/centos/\$releasever|baseurl=https://mirrors.tuna.tsinghua.edu.cn/centos-vault/7.9.2009|g" \
       /etc/yum.repos.d/CentOS-Base.repo
sed -i "s|^enabled=1|enabled=0|g" /etc/yum.repos.d/CentOS-SCLo-*.repo 2>/dev/null || true
yum -y -q --disablerepo="centos-sclo-*" install sqlite-devel libffi-devel xz-devel bzip2-devel \
  readline-devel gdbm-devel ncurses-devel openssl11 openssl11-devel'
docker commit mk-builder217 inspect-builder:centos7-base && docker rm mk-builder217

# ② 自编译 CPython 3.10.12（--enable-shared + openssl11）；源码取自
#    mirrors.tuna.tsinghua.edu.cn/python/3.10.12/Python-3.10.12.tgz，解到 /py-src
docker run --name py-build -v /root/py-src:/py-src inspect-builder:centos7-base bash -c '
mkdir -p /opt/openssl11/include /opt/openssl11/lib
ln -sfn /usr/include/openssl11/openssl /opt/openssl11/include/openssl
ln -sfn /usr/lib64/openssl11/libssl.so /usr/lib64/openssl11/libcrypto.so /opt/openssl11/lib/
cd /py-src && tar xzf Python-3.10.12.tgz && cd Python-3.10.12
./configure --prefix=/opt/py310 --enable-shared --with-openssl=/opt/openssl11 \
  LDFLAGS="-Wl,-rpath,/opt/py310/lib -Wl,-rpath,/usr/lib64/openssl11"
make -j18 && make install
/opt/py310/bin/python3 -m pip install -q --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple \
  pyinstaller typer rich pyyaml pydantic jinja2'
docker commit py-build inspect-builder:glibc217 && docker rm py-build

# ③ 同一个 build_offline.py，只换解释器与上限
docker run --rm -v "$PWD":/work -w /work inspect-builder:glibc217 \
  /opt/py310/bin/python3 scripts/build_offline.py --python /opt/py310/bin/python3 --max-glibc 2.17
```

实测（2026-12-28，主干 `4b484d1`）：

| 项 | 值 |
|---|---|
| glibc 下限 | **2.17**（`objdump -T` 扫 `bin/inspect` 与 `_internal/*.so`） |
| 构建环境 | CentOS 7 基座 / CPython 3.10.12（`--enable-shared`，自编译）/ OpenSSL 1.1.1k（EPEL7 `openssl11`）/ SQLite 3.7.17 / PyInstaller 6.22.3 |
| 产物体积 | 装后 52.1 MB（100 文件）→ zip **101 条目 / 21.3 MB**，md5 `0579a5cad1167d9e422b3b53acf533b3` |
| 构建期自证 | 换路径安装成功；`selfcheck` 6/6 PASS；靶场 14 条（high 10 / medium 3 / low 1 / info 0）；报告 31 KB；基线三态未变形 |

> 自证本身就跑在 glibc 2.17 的 CentOS 7 容器里 —— 等价于 CentOS 7 真机验证。
> glibc < 2.17 只剩 CentOS 6（2.12）/ Ubuntu 12.04（2.15）这类已 EOL 的系统，不再追。

---

## 9. 这轮踩到的三个坑（写下来免得下次重踩）

1. **`pkgutil.iter_modules` 在冻结环境里发现不到模块。** 包里的 `checks/__init__.py`
   靠它自动发现 checker，冻结后 `__path__` 指向的目录根本不存在（模块在 PYZ 归档里），
   于是一个 checker 都没注册 —— 而失败形态是"**跑成功了，0 条结论**"，不报错。
   解法：构建期在源码树上把名单算出来，写进入口脚本显式 import。包里的代码没动。
2. **基线的键会随安装路径变。** 基线里存的是绝对路径，装到 `/opt/xxx` 之后
   与配置里的路径对不上 → 同一批文件同时被判"消失"和"新增"（5 个文件刷 10 条假告警）。
   解法：构建期把构建路径改写成 `@APP@`，装机时统一展开。自证项里"精确断言 10/3/1"
   就是为了让这种漂移在构建时红掉，而不是到现场。
3. **`0 条` 对 `0 条` 的回放"一致"是假通过。** 空集合永远是自己的子集。
   自检里单独判了一条：真机一条结论都没有时，回放一致直接 FAIL。
4. **glibc 下限由构建机决定，不由 PyInstaller 决定。** Ubuntu 24.04 上编译出来的
   `libpython3.12.so` / `libcrypto.so.3` / `libexpat.so.1` / `libreadline.so.8` / `libsqlite3.so.0`
   各自引用了 `__isoc23_strtol / strtoul / sscanf / wcstol` —— 那是 glibc **2.38** 才引入的
   C23 兼容符号。而 `bin/inspect` 启动器本身只要 **2.14**，所以"只扫启动器"会得到一个
   乐观到危险的结论（§8 已说明扫描必须覆盖 `_internal/`）。
   **换 Python 小版本、加 `--exclude-module`、删掉 `_internal/` 里的库副本都解决不了**：
   `libpython` 必须随包，它自己就带这批符号；而最小镜像里连 `libexpat.so.1` 都没有，
   删了更起不来。唯一解是在更老的发行版上构建。
