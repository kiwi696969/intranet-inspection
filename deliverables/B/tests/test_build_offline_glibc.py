"""离线包的 glibc 下限：扫得准、比得对、超了能停。

## 为什么这个函数值得单独立一份测试

下限**猜不出来**：构建机是 Ubuntu 24.04 就打进去 2.38，拷到 22.04（2.35）上启动即
`GLIBC_2.38 not found` —— 而这条报错只出现在目标机，构建机永远看不到。
所以把"实测下限"写进 BUILD-INFO 还不够，必须能在构建时就**因为超限而失败**。

这份文件守三件事：

1. **扫描覆盖 `_internal/`**：启动器只要 2.14（看着很兼容），顶上限的是随包的
   `libpython*.so` 与 `libcrypto`。只看启动器会给出乐观到危险的数字；
2. **没有 binutils 也要能扫**（退化成字节扫描）：CI 容器里常常没装 `objdump`，
   有扫描结果总比"未知"强，且字节扫描偏保守，方向是对的；
3. **版本比较用元组不用字符串**：`"2.9" > "2.38"` 在字符串比较里成立 —— 这个坑
   会让上限检查在最该拦的时候放行。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_offline as bo  # noqa: E402


def _fake_bundle(tmp_path: Path, *, launcher: str = "2.14", libs: dict[str, str] | None = None) -> Path:
    """造一个最小 bundle 目录：`bin/inspect` + `_internal/*.so`（内容是假 ELF 字节）。"""
    bundle = tmp_path / "bundle"
    (bundle / "bin").mkdir(parents=True)
    (bundle / "bin" / "inspect").write_bytes(b"\x7fELF\x00" + f"GLIBC_{launcher}".encode() + b"\x00")
    internal = bundle / "bin" / "_internal"   # 真实布局：bin/inspect + bin/_internal/*.so
    internal.mkdir()
    for name, version in (libs or {}).items():
        (internal / name).write_bytes(b"\x7fELF\x00" + f"GLIBC_{version}".encode() + b"\x00")
    return bundle


@pytest.fixture(autouse=True)
def _no_binutils(monkeypatch):
    """强制走字节扫描：CI 上没有 objdump/readelf 时也必须能给出结果。"""
    monkeypatch.setattr(bo.shutil, "which", lambda name: None)


def test_scan_covers_internal_libs_not_just_launcher(tmp_path):
    """启动器只要 2.14，但 `_internal/libpython.so` 要 2.38 → 下限必须是 2.38。"""
    bundle = _fake_bundle(tmp_path, launcher="2.14", libs={"libpython3.12.so": "2.38"})

    scan = bo.glibc_scan(bundle / "bin" / "inspect")

    assert scan["floor"] == "2.38", "只看启动器会给一个乐观到危险的下限"
    assert scan["files"]["_internal/libpython3.12.so"] == "2.38"
    assert scan["source"] == "byte-scan"


def test_floor_without_binutils_is_still_reported(tmp_path):
    bundle = _fake_bundle(tmp_path, launcher="2.17")
    assert bo.glibc_floor(bundle / "bin" / "inspect") == "2.17"


def test_empty_bundle_reports_unknown(tmp_path):
    bundle = tmp_path / "empty"
    (bundle / "bin").mkdir(parents=True)
    (bundle / "bin" / "inspect").write_bytes(b"not an elf")

    assert bo.glibc_scan(bundle / "bin" / "inspect")["floor"] == ""
    assert "未知" in bo.glibc_floor(bundle / "bin" / "inspect")


def test_exceeds_lists_offenders_only(tmp_path):
    bundle = _fake_bundle(
        tmp_path,
        launcher="2.14",
        libs={"libpython3.12.so": "2.38", "libssl.so.3": "2.34"},
    )
    scan = bo.glibc_scan(bundle / "bin" / "inspect")

    offenders = bo.glibc_exceeds(scan, "2.35")

    assert len(offenders) == 1
    assert "libpython3.12.so" in offenders[0]
    assert "libssl" not in "".join(offenders), "2.34 没超 2.35，不该出现在违规列表里"


def test_exceeds_uses_numeric_not_string_comparison(tmp_path):
    """`"2.9" > "2.38"` 在字符串里成立 —— 版本比较必须按数字段。"""
    bundle = _fake_bundle(tmp_path, launcher="2.9")
    scan = bo.glibc_scan(bundle / "bin" / "inspect")

    assert bo.glibc_exceeds(scan, "2.35") == [], "2.9 低于 2.35，字符串比较会误判为超限"


def test_exact_limit_is_allowed(tmp_path):
    bundle = _fake_bundle(tmp_path, launcher="2.35")
    scan = bo.glibc_scan(bundle / "bin" / "inspect")

    assert bo.glibc_exceeds(scan, "2.35") == [], "等于上限应放行（≤ 语义）"


def test_scan_ignores_non_library_files(tmp_path):
    """`_internal` 里的数据文件（如 `.dat`）不该被当成库来算版本。"""
    bundle = _fake_bundle(tmp_path, launcher="2.14", libs={"libcrypto.so.3": "2.38"})
    (bundle / "bin" / "_internal" / "base_library.zip").write_bytes(b"GLIBC_9.99")

    scan = bo.glibc_scan(bundle / "bin" / "inspect")

    assert scan["floor"] == "2.38"
    assert all(not name.endswith(".zip") for name in scan["files"])
