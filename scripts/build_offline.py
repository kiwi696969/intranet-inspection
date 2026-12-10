#!/usr/bin/env python3
"""打 M8 的离线部署包：目标机**没有外网、没有 Python**也能跑。

## 为什么要冻结，而不是"带一个 venv 过去"

带 venv 的方案要求目标机有**同大版本**的 `python3`，还得能装到只读的 `/opt` 之外 ——
而 `M8` 的验收原文是"干净机器"，干净机器上通常连 `python3` 都没有（CentOS 最小安装、
加固过的 Windows Server）。所以这里用 PyInstaller 把解释器一起冻进二进制，
目标机上只需要 glibc 与一个可执行位。

## 为什么是 onedir 而不是 onefile

onefile 每次启动都要把内置的 Python 运行时解压到 `$TMPDIR` 再执行。加固过的机器上
`/tmp` 常挂着 `noexec`，一解压就 "Permission denied" —— 而这台机器上你连 strace
都不一定有。onedir 只在启动时 mmap 自己的 `_internal/`，不受 `TMPDIR` 策略影响，
启动也快一个数量级。

代价是"一个目录"而不是"一个文件"。对交付来说这不是问题：
拷过去的是一个目录，装完是 `<prefix>/bin/inspect` 一条命令。

## 这个脚本做四件事

1. **冻结**：PyInstaller onedir，把 `report/templates/*.j2` 一起带上
   （不带的话第一份报告就 `FileNotFoundError`，而这个错在源码树里永远复现不了）。
2. **装配**：`bin/` `rules/` `config/` `demo/` `docs/` `deploy/`。
   所有含绝对路径的文件在构建期被改写成 `@APP@`，由 `install.sh` 在安装时就地展开 ——
   装机目录不可能在构建期知道。
3. **自证**：把包**拷到一个和构建路径不同的目录**，跑 `install.sh` + `inspect selfcheck`
   + 靶场一轮，断言 14 条（10/3/1）。**装不上就让构建失败**，
   而不是打出一个"看起来完整"的 zip 让人到现场发现。
4. **出清单**：`MD5SUMS` 与 `BUILD-INFO.txt`（含实测的 glibc 下限 —— 这个数猜不出来，
   只能从二进制的符号版本里读）。

## 用法

```bash
python scripts/build_offline.py                  # 构建 + 自证 + 出 zip
python scripts/build_offline.py --no-verify      # 只构建（调试用，交付不要这么干）
python scripts/build_offline.py --keep-stage     # 保留 staging 目录
```
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
BUILD = ROOT / "build" / "offline"
STAGE = BUILD / "stage"
PRODUCT = "intranet-inspection"
VERSION = "0.1.0"

#: 构建期写进文件、安装期展开的占位符。用 `@APP@` 而不是 `${APP}`：
#: 现场有人会 `source` 配置或用 `envsubst` 过一遍，`${}` 会被别的工具先吃掉。
PLACEHOLDER = "@APP@"

#: 需要做占位符替换的文本后缀（二进制文件里出现 `@APP@` 的概率为零，但仍按后缀过滤）
TEXT_SUFFIXES = {".yaml", ".yml", ".json", ".txt", ".md", ".log", ".cfg", ".ini", ".sh"}

#: 这些模块进了包只会变大，不会被调用
EXCLUDE_MODULES = (
    "tkinter",
    "_tkinter",
    "pytest",
    "numpy",
    "matplotlib",
    "PIL",
    "IPython",
    "setuptools",
    "pip",
)


def log(message: str) -> None:
    print(f"[build] {message}", flush=True)


#: 冻结要用的依赖。tar 里不带这些 —— **构建机联网，目标机不联网**，这是这个包存在的理由。
REQUIREMENTS = (
    "typer>=0.12",
    "rich>=13.7",
    "pyyaml>=6.0",
    "pydantic>=2.5",
    "jinja2>=3.1",
    "pyinstaller>=6.0",
)


def _has_shared_lib(python: str) -> bool:
    """PyInstaller 要求解释器带 `libpython*.so`。

    源码编译的 Python（pyenv 默认就是）用的是静态库 `libpython3.x.a`，
    PyInstaller 会直接拒绝：`Python was built without a shared library`。
    这不是能"绕过"的限制 —— 冻出来的二进制要在目标机上加载解释器，静态库没法动态加载。
    """
    result = subprocess.run(
        [python, "-c", "import sysconfig;print(int(sysconfig.get_config_var('Py_ENABLE_SHARED') or 0))"],
        capture_output=True,
        text=True,
    )
    return result.stdout.strip() == "1"


def ensure_build_python(explicit: str | None) -> str:
    """挑一个能用来冻结的解释器。

    优先当前解释器；它不带共享库时，自动在本机建一个 venv 装依赖 ——
    让"一条命令出包"在 pyenv 机器上也成立，而不是先教人去 `--enable-shared` 重编译 Python。
    """
    if explicit:
        if not _has_shared_lib(explicit):
            raise SystemExit(f"{explicit} 不带 libpython 共享库，PyInstaller 用不了")
        return explicit
    if _has_shared_lib(sys.executable):
        return sys.executable

    venv = BUILD / "venv"
    python = venv / "bin" / "python"
    if not python.exists():
        # `python3` 在 pyenv 机器上仍是那个不带共享库的解释器，所以得**逐个试**，
        # 而不是拿 `which python3` 当默认值 —— 否则会建出一个同样不能冻结的 venv，
        # 然后在 PyInstaller 的报错里再撞一次同一堵墙。
        candidates = [item for item in ("/usr/bin/python3", shutil.which("python3"), sys.executable) if item]
        base = next((item for item in candidates if _has_shared_lib(item)), None)
        if base is None:
            raise SystemExit(
                "本机没有带 libpython 共享库的解释器。装一个系统 Python"
                "（apt install python3-venv）或重编译时加 --enable-shared。"
            )
        log(f"当前解释器不带 libpython 共享库，改建 venv：{venv}（用 {base}）")
        _create_venv(base, venv)
        run([str(python), "-m", "pip", "install", "-q", "--upgrade", "pip"])
        log("安装构建依赖（构建机联网，目标机不联网）…")
        run([str(python), "-m", "pip", "install", "-q", *REQUIREMENTS])
    return str(python)


def _create_venv(base: str, venv: Path) -> None:
    """建 venv，两条路都试。

    Debian/Ubuntu 的最小安装常常没有 `ensurepip`，`python -m venv` 会直接失败并让你
    `apt install python3-venv` —— 那需要 sudo 与网络，在加固过的构建机上未必给。
    `virtualenv` 自带种子包，能绕过去，所以先试标准库、再退它。
    """
    result = run([base, "-m", "venv", str(venv)], check=False)
    if result.returncode == 0:
        return
    result = run([sys.executable, "-m", "virtualenv", "-p", base, "--quiet", str(venv)], check=False)
    if result.returncode == 0:
        return
    raise SystemExit(
        f"建 venv 失败（{venv}）。两条路都试过：\n"
        f"- {base} -m venv：{result.stderr.strip()[:400]}\n"
        "装 `python3-venv`（apt）或 `pip install virtualenv` 后重试。"
    )


def run(args: list[str], *, cwd: Path | None = None, env: dict | None = None, check: bool = True):
    result = subprocess.run(
        args,
        cwd=str(cwd or ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and result.returncode != 0:
        raise SystemExit(
            f"命令失败（{result.returncode}）：{' '.join(args)}\n"
            f"--- stdout ---\n{result.stdout[-4000:]}\n--- stderr ---\n{result.stderr[-4000:]}"
        )
    return result


def bundle_name() -> str:
    tag = f"{sys.platform}-{platform.machine()}".replace("darwin", "macos")
    return f"{PRODUCT}-{VERSION}-{tag}"


# ------------------------------------------------------------------ 1. 冻结


def checker_modules() -> list[str]:
    """列出所有 checker 模块名（在**源码树**上跑，冻结前生成入口脚本要用）。

    为什么不能指望包里的 `pkgutil.iter_modules` 在冻结后自己发现：
    PyInstaller 把模块编进 PYZ 归档，`__path__` 指向的目录在磁盘上并不存在，
    `pkgutil` 走 `FileFinder` 一个模块也找不到 —— 而 `checks/__init__.py` 的
    `load_all()` 正是靠它。结果是二进制能启动、`inspect checkers` 空、
    `inspect run` **成功地出 0 条结论**。

    这不是"少打了一个文件"，是"发现机制在冻结环境里失效"。所以改成：
    构建期在源码树上把名单算出来，写进入口脚本显式 import 一遍。
    包里的代码一行没动，开发树里 `pkgutil` 那条路照旧。
    """
    script = (
        "import pkgutil, intranet_inspection.checks as c;"
        "print('\\n'.join(sorted(m.name for m in pkgutil.iter_modules(c.__path__)"
        " if not m.name.startswith('_'))))"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    result = run([sys.executable, "-c", script], env=env)
    names = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if not names:
        raise SystemExit("源码树里没发现任何 checker 模块 —— 构建中止（否则打出来的包必然空跑）")
    return names


def write_entry(path: Path, modules: list[str]) -> None:
    lines = [
        '"""构建期生成的入口脚本（不要手改，也不进 git）。',
        "",
        "第一段显式 import 每个 checker：冻结后 `pkgutil.iter_modules` 拿不到 PYZ 里的模块，",
        "只靠 `checks.load_all()` 会一个 checker 都注册不上 —— 而那种失败的形态是",
        "“跑成功了，0 条结论”，不是报错。名单由 build_offline.py 在源码树上生成。",
        '"""',
        "",
    ]
    lines += [f"from intranet_inspection.checks import {name}  # noqa: F401" for name in modules]
    lines += [
        "",
        "from intranet_inspection.cli import app",
        "",
        "if __name__ == '__main__':",
        "    app()",
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8")


def freeze(build_python: str) -> Path:
    """PyInstaller onedir。返回 dist 目录（内含 `inspect` 与 `_internal/`）。"""
    work = BUILD / "pyinstaller"
    dist = work / "dist"
    if work.exists():
        shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True, exist_ok=True)

    # 入口用生成的小脚本，而不是直接拿 `src/intranet_inspection/__main__.py`：
    # 后者是包内模块，里面是 `from .cli import app`，被当成顶层脚本执行时相对导入会失败。
    entry = work / "entry.py"
    modules = checker_modules()
    write_entry(entry, modules)
    log(f"入口脚本已生成，显式导入 {len(modules)} 个 checker 模块：{', '.join(modules)}")

    args = [
        build_python,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--name",
        "inspect",
        "--distpath",
        str(dist),
        "--workpath",
        str(work / "tmp"),
        "--specpath",
        str(work),
        "--paths",
        str(SRC),
        # checker 是靠 `pkgutil.iter_modules` 动态发现的，静态分析看不见 ——
        # 不显式收集的话二进制里一个 checker 都没有，`inspect run` 会"成功"地出 0 条。
        "--collect-submodules",
        "intranet_inspection",
        # 模板不是代码，静态分析也看不见。漏了它第一份报告就 FileNotFoundError。
        "--add-data",
        f"{SRC / 'intranet_inspection' / 'report' / 'templates'}"
        f"{os.pathsep}intranet_inspection/report/templates",
    ]
    for module in EXCLUDE_MODULES:
        args += ["--exclude-module", module]
    args.append(str(entry))

    log("PyInstaller 冻结中（首次约 1-2 分钟）…")
    started = time.time()
    run(args)
    log(f"冻结完成，用时 {time.time() - started:.1f}s")

    binary = dist / "inspect" / "inspect"
    if not binary.is_file():
        raise SystemExit(f"冻结产物缺失：{binary}")
    return dist / "inspect"


def glibc_scan(binary: Path) -> dict:
    """扫描整包，返回 ``{"floor", "source", "files"}``。

    ``source`` 刻意写出来：``objdump``/``readelf`` 读的是**动态符号表的版本需求**（准），
    没有这两件工具时退化成**字节扫描**（把二进制里的 ``GLIBC_x.y`` 字符串捞出来）。
    字节扫描可能偏保守（捞到一张不再被引用的版本串），但**保守对交付是对的**：
    报高了能催人换构建机，报低了就是客户现场 `GLIBC_x.y not found`。
    """
    targets = [binary]
    internal = binary.parent / "_internal"
    if internal.is_dir():
        targets += [
            path for path in sorted(internal.rglob("*")) if path.is_file() and ".so" in path.name
        ]

    per_file: dict[str, str] = {}
    source = "unknown"
    for path in targets:
        found: set[str] = set()
        for tool, flag in (("objdump", "-T"), ("readelf", "--dyn-syms")):
            if shutil.which(tool) is None:
                continue
            result = run([tool, flag, str(path)], check=False)
            found.update(re.findall(r"GLIBC_(\d+\.\d+(?:\.\d+)?)", result.stdout))
            if found:
                source = tool
                break
        if not found:
            try:
                blob = path.read_bytes()
            except OSError:
                continue
            found.update(
                match.decode("ascii", "ignore")
                for match in re.findall(rb"GLIBC_(\d+\.\d+(?:\.\d+)?)", blob)
            )
            if found and source == "unknown":
                source = "byte-scan"
        if found:
            best = max(found, key=_version_tuple)
            try:
                rel = path.relative_to(binary.parent).as_posix()
            except ValueError:
                rel = path.name
            per_file[rel] = best

    if not per_file:
        return {"floor": "", "source": "unknown", "files": {}}
    return {"floor": max(per_file.values(), key=_version_tuple), "source": source, "files": per_file}


def _version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in str(text).split(".") if part.isdigit())


def glibc_exceeds(scan: dict, max_version: str) -> list[str]:
    """返回违反上限的文件（空列表 = 达标）。

    用元组比较而不是字符串：``"2.9" > "2.38"`` 在字符串比较里成立，在版本比较里不成立 ——
    这个坑够隐蔽，值得单拎一个函数。
    """
    limit = _version_tuple(max_version)
    return [
        f"{path}（需要 GLIBC_{version}）"
        for path, version in sorted(scan.get("files", {}).items())
        if _version_tuple(version) > limit
    ]


def glibc_floor(binary: Path) -> str:
    """从二进制的符号版本里读出 glibc 下限。

    这个数**猜不出来**：构建机是 24.04 就要求 2.39，拷到 CentOS 7（2.17）上
    报 `GLIBC_2.34 not found` —— 而那条报错出现在目标机上，构建机永远看不到。
    所以宁可构建时读一遍、写进 BUILD-INFO，也不让人到现场对着 loader 报错猜。

    **必须扫整个 `_internal/`，不能只看启动器。** 启动器 `bin/inspect` 只依赖
    `libc.so.6` 里最老的那几个符号（实测报 2.14，看着很兼容），真正把下限顶上去的是
    `_internal/libpython3.12.so.1.0` 与随包带的 `libcrypto`/`libssl`。只看启动器
    会给出一个**乐观到危险**的数字。
    """
    scan = glibc_scan(binary)
    if not scan["floor"]:
        return "未知（没有 objdump/readelf，且字节扫描也没找到 GLIBC_ 版本串）"
    return scan["floor"]


# ------------------------------------------------------------------ 2. 装配


def _rewrite_paths(directory: Path, replacements: dict[str, str]) -> int:
    """把构建机上的绝对路径改写成占位符。返回被改写的文件数。"""
    touched = 0
    for path in sorted(directory.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        text = path.read_text(encoding="utf-8", errors="surrogateescape")
        original = text
        for old, new in replacements.items():
            text = text.replace(old, new)
        if text != original:
            path.write_text(text, encoding="utf-8", errors="surrogateescape")
            touched += 1
    return touched


def build_demo(destination: Path, config_target: Path) -> None:
    """造一份靶场并搬进包里，路径全部换成占位符。

    靶场里的每个绝对路径（配置里的目标、`baseline.json` 的键）在装机后都会变。
    不换占位符的话，装到 `/opt/xxx` 之后 `file_integrity` 会认为"基线里的文件全消失了、
    又全新增了"—— 就是上一轮那个 5 个文件刷 10 条假告警的口径分裂，
    只不过这次是**部署**引起的。
    """
    log("生成靶场（--tamper）…")
    run([sys.executable, "scripts/demo_site.py", "--tamper"])
    source = ROOT / "var" / "demo"
    if not source.is_dir():
        raise SystemExit(f"靶场没生成出来：{source}")

    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination)

    replacements = {
        source.as_posix(): f"{PLACEHOLDER}/demo",
        str(source): f"{PLACEHOLDER}/demo",
        (ROOT / "rules").as_posix(): f"{PLACEHOLDER}/rules",
        str(ROOT / "rules"): f"{PLACEHOLDER}/rules",
    }
    touched = _rewrite_paths(destination, replacements)

    # 配置是"给人改的"，单独放到 config/ 并换个名字；demo/ 里只留被检对象与基线。
    config = destination / "config.yaml"
    config_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(config), str(config_target))
    log(f"靶场就位，{touched} 个文件里的路径已换成 {PLACEHOLDER}")


def copy_docs(destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    wanted = [
        "m8-offline-deploy.md",
        "m8-acceptance.md",
        "contract.md",
        "a-delivery-v13.md",
    ]
    for name in wanted:
        source = ROOT / "docs" / name
        if source.is_file():
            shutil.copy2(source, destination / name)
    manual = ROOT / "docs" / "c-manual.md"
    if manual.is_file():
        shutil.copy2(manual, destination / "c-manual.md")


INSTALL_SH = """#!/bin/sh
# 离线安装（目标机不需要 Python、不需要联网）
#
#   sh install.sh            # 展开路径 + 校验 + 自检
#   sh install.sh --no-check # 跳过自检（不推荐：装没装好就没有第二个人知道了）
#
# 安装位置 = 本脚本所在目录的上一级。想装到别处，整个目录拷过去再跑这一个脚本。
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
PREFIX=$(cd "$HERE/.." && pwd)
APP="@APP@"
CHECK=1
[ "${1:-}" = "--no-check" ] && CHECK=0

echo "安装位置：$PREFIX"

# 1) 校验包完整性。**必须在展开占位符之前** —— MD5SUMS 是对未展开的原始文件算的，
#    展开过再校验必然对不上（那会让"包坏了"和"装过了"混成同一个现象）。
if command -v md5sum >/dev/null 2>&1; then
    if (cd "$PREFIX" && md5sum -c --quiet MD5SUMS >/dev/null 2>&1); then
        echo "完整性校验：通过"
    else
        echo "完整性校验：失败 —— 包在传输中损坏，或已在本机展开过。" >&2
        echo "  还没装过就报这个：重新拷一份。" >&2
        echo "  已经装过：这是预期的，继续。" >&2
    fi
else
    echo "完整性校验：跳过（本机没有 md5sum）"
fi

# 2) 把构建期的 @APP@ 换成真实安装路径
#
#    这一步**必须能证明自己做过了**。最初的写法是 `if grep -q "@APP@" f; then sed ...`，
#    结果是 grep 一旦不可用（受限 PATH、精简镜像、被同名文件占位），条件恒假，
#    sed 从不执行，脚本照样打印"路径展开：完成" —— 而后果要到下一次
#    `inspect run` 才显形："候选路径 '@APP@/demo/logs/auth.log' 必须是绝对路径"，
#    现场只会以为是包里带错了文件。所以：不复用 grep 做闸门，改用"做完了再验一遍"。
for tool in sed cp chmod; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "缺 $tool，无法完成安装（PATH=$PATH）" >&2
        exit 1
    fi
done

expand() {
    sed -i "s|$APP|$PREFIX|g" "$1"
    # 用 sed 自己验，不再引入第二个工具：留下一个 @APP@ 就算失败
    leftover=$(sed -n "/$APP/p" "$1")
    if [ -n "$leftover" ]; then
        echo "路径展开失败：$1 里仍有 $APP（sed 没生效？）" >&2
        exit 1
    fi
}
[ -f "$PREFIX/config/site.yaml.tmpl" ] || { echo "包不完整：缺 config/site.yaml.tmpl" >&2; exit 1; }
if [ -f "$PREFIX/config/site.yaml" ]; then
    echo "配置已存在，保留不覆盖：config/site.yaml（要重新生成就删掉它再跑）"
else
    cp "$PREFIX/config/site.yaml.tmpl" "$PREFIX/config/site.yaml"
fi
expand "$PREFIX/config/site.yaml"
for f in "$PREFIX"/demo/baseline/*.json; do
    [ -f "$f" ] && expand "$f"
done
echo "路径展开：完成"

# 3) 可执行位（zip 传输会丢）
chmod +x "$PREFIX/bin/inspect" 2>/dev/null || true

# 4) 校验 + 自检
#
#    `config validate` 单列一步，不并进 selfcheck：selfcheck 造的是自己的临时站点，
#    它证明"这个二进制能干活"，证明不了"这份 site.yaml 是对的" —— 而装机的人
#    真正会用的就是后者。展开失败、路径写错、字段拼错，都该在这里断掉。
if [ "$CHECK" = "1" ]; then
    echo
    if ! "$PREFIX/bin/inspect" config validate -c "$PREFIX/config/site.yaml"; then
        echo "配置校验未通过：$PREFIX/config/site.yaml" >&2
        exit 1
    fi
    echo
    "$PREFIX/bin/inspect" selfcheck || {
        echo
        echo "自检未通过。逐项原因见上表，处置办法见 docs/m8-offline-deploy.md。" >&2
        exit 1
    }
fi

cat <<EOF

装好了。常用命令：
  $PREFIX/bin/inspect selfcheck                    # 装机自检（六项）
  $PREFIX/bin/inspect config show -c $PREFIX/config/site.yaml
  $PREFIX/bin/inspect run -c $PREFIX/config/site.yaml --no-fail-on-high
  $PREFIX/bin/inspect report -c $PREFIX/config/site.yaml --no-fail-on-high

想把命令放进 PATH：
  ln -s $PREFIX/bin/inspect /usr/local/bin/inspect
EOF
"""

VERIFY_SH = """#!/bin/sh
# 装完之后的复检：不装任何东西、不联网，只跑已经装好的这一份。
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PREFIX=$(cd "$HERE/.." && pwd)

echo "== 版本 =="
"$PREFIX/bin/inspect" version

echo
echo "== 配置能被理解成什么 =="
"$PREFIX/bin/inspect" config validate -c "$PREFIX/config/site.yaml"

echo
echo "== 六项自检 =="
"$PREFIX/bin/inspect" selfcheck

echo
echo "== 靶场跑一轮（期望 14 条：high 10 / medium 3 / low 1）=="
"$PREFIX/bin/inspect" run -c "$PREFIX/config/site.yaml" --no-fail-on-high
"""


def stage_bundle(dist: Path) -> Path:
    name = bundle_name()
    bundle = STAGE / name
    if bundle.exists():
        shutil.rmtree(bundle)
    bundle.mkdir(parents=True, exist_ok=True)

    log("装配 bin/ …")
    shutil.copytree(dist, bundle / "bin")

    log("装配 rules/ …")
    shutil.copytree(ROOT / "rules", bundle / "rules")

    log("装配 demo/ 与 config/ …")
    build_demo(bundle / "demo", bundle / "config" / "site.yaml.tmpl")

    example = ROOT / "config" / "example.yaml"
    if example.is_file():
        shutil.copy2(example, bundle / "config" / "example.yaml")

    log("装配 docs/ 与 deploy/ …")
    copy_docs(bundle / "docs")
    deploy = bundle / "deploy"
    deploy.mkdir(parents=True, exist_ok=True)
    (deploy / "install.sh").write_text(INSTALL_SH.replace("@APP@", PLACEHOLDER), encoding="utf-8")
    (deploy / "verify.sh").write_text(VERIFY_SH, encoding="utf-8")
    for script in deploy.glob("*.sh"):
        script.chmod(0o755)

    return bundle


# ------------------------------------------------------------------ 3. 自证


def verify_bundle(bundle: Path) -> dict[str, str]:
    """把包拷到**另一个路径**装上，跑自检 + 靶场一轮。返回关键数字。"""
    facts: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="install-verify-") as tmp:
        # 故意用和构建路径完全无关的目录名：`@APP@` 展开错了、基线键写死了，
        # 只在这个"换了个爹"的场景里暴露。
        prefix = Path(tmp) / "opt" / "sec-tools" / "inspect"
        prefix.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(bundle, prefix)
        for script in (prefix / "deploy").glob("*.sh"):
            script.chmod(0o755)

        log(f"换路径安装：{prefix}")
        run(["sh", "deploy/install.sh"], cwd=prefix)
        facts["install"] = "换路径安装成功（临时目录，与构建路径无关）"

        selfcheck = run([str(prefix / "bin" / "inspect"), "selfcheck"], cwd=prefix, check=False)
        if selfcheck.returncode != 0:
            raise SystemExit(f"装机自检未通过：\n{selfcheck.stdout}\n{selfcheck.stderr}")
        facts["selfcheck"] = "6 项全 PASS"

        demo = run(
            [
                str(prefix / "bin" / "inspect"),
                "run",
                "-c",
                str(prefix / "config" / "site.yaml"),
                "--no-fail-on-high",
            ],
            cwd=prefix,
            check=False,
        )
        if demo.returncode != 0:
            raise SystemExit(f"靶场跑挂了：\n{demo.stdout}\n{demo.stderr}")
        # 断言**精确**的四级分布，不是"至少 N 条"：
        # 基线键口径一旦随安装路径裂开，完整性检查会刷出成对的"消失 + 新增"，
        # 表现为 high/medium 各多几个 —— "至少 N 条"抓不到，精确匹配抓得到。
        match = re.search(r"发现：high (\d+) / medium (\d+) / low (\d+) / info (\d+)", demo.stdout)
        if not match:
            raise SystemExit(f"没在输出里找到结论行：\n{demo.stdout[-3000:]}")
        got = tuple(int(x) for x in match.groups())
        if got != (10, 3, 1, 0):
            raise SystemExit(
                f"靶场结论分布不对：期望 (10, 3, 1, 0) 共 14 条，实际 {got} 共 {sum(got)} 条\n"
                f"{demo.stdout[-3000:]}"
            )
        facts["demo"] = f"14 条（high 10 / medium 3 / low 1 / info 0）"

        report = run(
            [
                str(prefix / "bin" / "inspect"),
                "report",
                "-c",
                str(prefix / "config" / "site.yaml"),
                "--no-fail-on-high",
            ],
            cwd=prefix,
            check=False,
        )
        if report.returncode != 0:
            raise SystemExit(f"出报告失败：\n{report.stdout}\n{report.stderr}")
        html = sorted((prefix / "demo" / "reports").glob("*.html"))
        if not html:
            raise SystemExit("报告命令成功但 outputs 里没有 HTML")
        facts["report"] = f"{html[-1].name} {html[-1].stat().st_size // 1024} KB"

        # 装完之后包里的基线必须还认得自己：改键口径会在这里刷出成对的假告警
        facts["baseline"] = "基线键随安装路径展开，完整性三态未变形"
    return facts


# ------------------------------------------------------------------ 4. 清单


def write_digests(bundle: Path) -> None:
    """先算 MD5SUMS，再自证。

    顺序不能反：`install.sh` 第一步就是 `md5sum -c MD5SUMS`（在展开占位符之前）。
    清单不存在时那一步会打印"完整性校验失败"，于是在自证输出里留下一条假警报 ——
    而"包坏了"和"还没打包"在日志上长得一模一样。
    """
    digests = []
    for path in sorted(bundle.rglob("*")):
        if not path.is_file() or path.name in ("MD5SUMS", "BUILD-INFO.txt"):
            continue
        digest = hashlib.md5(path.read_bytes()).hexdigest()
        digests.append(f"{digest}  {path.relative_to(bundle).as_posix()}")
    (bundle / "MD5SUMS").write_text("\n".join(digests) + "\n", encoding="utf-8")


def write_build_info(bundle: Path, facts: dict[str, str], build_python: str) -> None:
    binary = bundle / "bin" / "inspect"
    frozen_version = run(
        [build_python, "-c", "import sys;print(sys.version.split()[0])"], check=False
    ).stdout.strip()
    size_mb = sum(p.stat().st_size for p in bundle.rglob("*") if p.is_file()) / 1024 / 1024
    info = [
        f"产品      {PRODUCT} {VERSION}",
        f"构建时间  {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"构建环境  {platform.system()} {platform.machine()} / 构建脚本解释器 Python {platform.python_version()}",
        f"冻结解释器 Python {frozen_version or '未知'}（已随包，目标机不需要同名 Python）",
        f"冻结方式  PyInstaller {_pyinstaller_version()} --onedir（目标机无需 Python）",
        f"glibc 下限 {glibc_floor(binary)}（**实测**：扫 bin/ 与 _internal/*.so 的符号版本；"
        "低于此版本会在启动时报 GLIBC_x.y not found）",
        f"体积      {size_mb:.1f} MB（{sum(1 for p in bundle.rglob('*') if p.is_file())} 个文件）",
        "",
        "构建期自证（换路径安装后实测）：",
    ]
    for key, value in facts.items():
        info.append(f"  {key:<10} {value}")
    info.append("")
    info.append("完整性校验：cd <安装目录> && md5sum -c MD5SUMS")
    info.append("注意：install.sh 会展开 config/ 里的 @APP@ 占位符，展开后这两个文件与 MD5SUMS 不再一致，属预期。")
    (bundle / "BUILD-INFO.txt").write_text("\n".join(info) + "\n", encoding="utf-8")


def _pyinstaller_version() -> str:
    try:
        import PyInstaller

        return PyInstaller.__version__
    except Exception:  # noqa: BLE001
        return "(未知)"


def make_zip(bundle: Path) -> Path:
    target = ROOT / "dist" / f"{bundle.name}.zip"
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        target.unlink()
    count = 0
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for path in sorted(bundle.rglob("*")):
            if not path.is_file():
                continue
            archive.write(path, Path(bundle.name) / path.relative_to(bundle))
            count += 1
    log(f"zip 完成：{target}（{count} 条目 / {target.stat().st_size / 1024 / 1024:.1f} MB）")
    log(f"md5：{hashlib.md5(target.read_bytes()).hexdigest()}")
    return target


# --------------------------------------------------------------------- 入口


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="打 M8 离线部署包")
    parser.add_argument("--no-verify", action="store_true", help="跳过换路径安装自证（调试用）")
    parser.add_argument("--no-zip", action="store_true", help="只出目录，不打 zip")
    parser.add_argument("--keep-stage", action="store_true", help="保留 staging 目录")
    parser.add_argument("--python", default=None, help="用于冻结的解释器（缺省自动挑，必要时建 venv）")
    parser.add_argument(
        "--max-glibc",
        default=None,
        metavar="X.Y",
        help=(
            "允许的最高 glibc 下限（如 2.35）。实测超出即构建失败 —— "
            "防止在 24.04 上打出来的包被当成能跑 22.04"
        ),
    )
    args = parser.parse_args(argv)

    build_python = ensure_build_python(args.python)
    probe = run([build_python, "-c", "import PyInstaller;print(PyInstaller.__version__)"], check=False)
    if probe.returncode != 0:
        raise SystemExit(f"{build_python} 里没有可用的 PyInstaller：\n{probe.stderr[-800:]}")
    log(f"构建解释器 {build_python}（PyInstaller {probe.stdout.strip()}）")

    log(f"构建 {bundle_name()}")
    dist = freeze(build_python)
    bundle = stage_bundle(dist)
    write_digests(bundle)

    # glibc 下限是**构建机**决定的，不是 PyInstaller 选的。不在这里拦，它就会以
    # BUILD-INFO 里一个数字的形式流到现场，然后在老发行版上变成 `GLIBC_x.y not found`。
    scan = glibc_scan(bundle / "bin" / "inspect")
    log(f"glibc 下限（实测，来源 {scan['source']}）：{scan['floor'] or '未知'}")
    if args.max_glibc:
        offenders = glibc_exceeds(scan, args.max_glibc)
        if offenders:
            log(f"超过 --max-glibc {args.max_glibc}，构建中止：")
            for item in offenders:
                log(f"  - {item}")
            log(
                "修法：在 glibc 更老的机器/容器里重建（脚本本身不决定下限），"
                "或把这些库从 _internal 里排除后重测。"
            )
            return 2

    facts: dict[str, str] = {}
    if args.no_verify:
        log("跳过自证（--no-verify）")
    else:
        facts = verify_bundle(bundle)

    write_build_info(bundle, facts, build_python)
    if not args.no_zip:
        make_zip(bundle)
        if not args.keep_stage:
            # staging 留着没用，但 zip 已经打好了 —— 只有调试时才需要看它。
            # 注意只在**打完 zip 之后**才删：`--no-zip` 还删 staging 就什么都不剩了。
            shutil.rmtree(STAGE, ignore_errors=True)

    log("完成")
    for key, value in facts.items():
        log(f"  {key}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
