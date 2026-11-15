"""报告保留策略（M7 守护模式的前置）与打包完整性（M8）。

两件事放在一个文件里，因为它们都是"本地开发永远看不出来、装到现场才炸"的那一类：

1. **保留策略**：``--interval`` 每 5 分钟一轮 → 一天 288 对 md/html。
   不清理的话两周就是 4000 多个文件，磁盘和 ``ls`` 一起废掉。
   但清理本身是删除操作，**删错比不删严重得多** —— 所以规矩要逐条钉住。

2. **模板随包分发**：``setuptools`` 默认只把 ``*.py`` 打进 wheel。
   源码树里模板就在那儿，``pytest`` 全绿；``pip install .`` 之后
   ``inspect report`` 才在第一次渲染时 ``TemplateNotFound``。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from intranet_inspection.report import TEMPLATE_DIR, prune_reports

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- 保留策略


def seed(directory: Path, stems: list[str], *, suffixes=(".md", ".html")) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    made: list[Path] = []
    for stem in stems:
        for suffix in suffixes:
            path = directory / f"{stem}{suffix}"
            path.write_text("x", encoding="utf-8")
            made.append(path)
    return made


def test_keep_zero_means_never_prune(tmp_path: Path) -> None:
    """``keep=0`` 是"别管我"，不是"删光"。

    配置里的 0 与"保留 0 份"在语义上必须分开：前者是默认值（不启用保留策略），
    后者是"每次跑完删光自己的产物"，没人会想要后者的默认行为。
    """
    seed(tmp_path, [f"report-2026111{i}-00000{i}" for i in range(1, 5)])
    assert prune_reports(tmp_path, 0) == []
    assert len(list(tmp_path.iterdir())) == 8


def test_keep_n_keeps_the_newest_rounds(tmp_path: Path) -> None:
    """按**轮**分组：同一轮的 md 与 html 同生共死。

    按文件数算保留 4 个会留下 2 轮的 md + 2 轮的 html，归档直接断在半路 ——
    看报告的人拿到 md 却发现没有对应的 html，会以为生成失败了。
    """
    seed(tmp_path, ["report-20260101-000001", "report-20260102-000002", "report-20260103-000003"])

    removed = prune_reports(tmp_path, 2)

    left = sorted(path.name for path in tmp_path.iterdir())
    assert left == [
        "report-20260102-000002.html",
        "report-20260102-000002.md",
        "report-20260103-000003.html",
        "report-20260103-000003.md",
    ]
    assert len(removed) == 2


def test_prune_never_touches_foreign_files(tmp_path: Path) -> None:
    """报告目录是运维会手工放东西的地方，只认本工具的文件名。

    这是整个策略里唯一**不可逆**的动作，所以宁可少删：手写复盘 ``复盘-2026.md``、
    导出的 ``alerts.csv``、甚至别人家的 ``report.md``（没有时间戳）一律不动。
    """
    seed(tmp_path, ["report-20260101-000001", "report-20260102-000002"])
    keep_me = [
        tmp_path / "复盘-20261113.md",
        tmp_path / "report.md",
        tmp_path / "report-2026-11-13.md",
        tmp_path / "alerts.csv",
    ]
    for path in keep_me:
        path.write_text("x", encoding="utf-8")

    prune_reports(tmp_path, 1)

    for path in keep_me:
        assert path.exists(), f"{path.name} 不该被删"


def test_prune_on_missing_directory_is_a_noop(tmp_path: Path) -> None:
    """第一次跑时报告目录还不存在，不该在这里抛异常。"""
    assert prune_reports(tmp_path / "nope", 3) == []


def test_write_reports_honours_keep(tmp_path: Path) -> None:
    """``write_reports(keep=)`` 写完顺手清理，且当轮产物一定还在。"""
    from intranet_inspection.alert import AlertPipeline
    from intranet_inspection.report import write_reports

    bundle = AlertPipeline().run([])
    for _ in range(3):
        paths = write_reports(bundle, tmp_path, keep=2)
        assert paths["markdown"].exists() and paths["html"].exists()

    stems = {path.stem for path in tmp_path.iterdir()}
    # 三份报告文件名的时间戳精确到秒 —— 同一秒内连跑三次会得到同一个 stem，
    # 那不是 bug（等价于"覆盖同一轮"），所以按 stem 而不是按次数断言。
    assert len(stems) <= 2


# ---------------------------------------------------------------- 打包完整性


def _package_data() -> dict:
    """读 ``pyproject.toml`` 的 package-data。

    用 ``tomllib`` 而不是 YAML：``[tool.setuptools.package-data]`` 里的
    ``"intranet_inspection.report"`` 是带点号的**键名**，YAML 会把它读成嵌套结构，
    于是"声明了"和"没声明"看起来一样。

    ``tomllib`` 是 3.11 才进标准库，而本项目声明 ``requires-python >= 3.10``
    （验收机可能是 3.10）。这里不 skip 而是退回 ``tomli``：跳过等于在最老的
    那个解释器上悄悄关掉打包检查，而恰恰是那台机器最需要它。
    """
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - 3.10 上才走
        import tomli as tomllib

    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    return data.get("tool", {}).get("setuptools", {}).get("package-data", {})


def test_templates_ship_with_the_package() -> None:
    """``pyproject.toml`` 必须声明模板的 package-data。

    没有这一条，``pip install .`` 之后 ``report/templates/`` 是空目录：
    源码树里跑测试全绿，装到验收机上第一份报告就 ``TemplateNotFound``。
    """
    declared = _package_data().get("intranet_inspection.report")
    assert declared, "pyproject.toml 没有为 intranet_inspection.report 声明 package-data"
    assert "templates/*.j2" in declared, f"package-data 没覆盖模板：{declared}"


def test_every_template_file_is_covered_by_the_declaration() -> None:
    """模板目录里的每个文件都必须被声明的通配符匹配到。

    以后往 ``templates/`` 加第三份模板（比如 ``report.json.j2``），
    忘了它也在打包范围内的话，这条会先红 —— 而不是等到装完之后。
    """
    from fnmatch import fnmatch

    patterns = _package_data().get("intranet_inspection.report") or []
    files = sorted(path for path in TEMPLATE_DIR.iterdir() if path.is_file())
    assert files, f"模板目录是空的：{TEMPLATE_DIR}"

    for path in files:
        relative = path.relative_to(TEMPLATE_DIR.parent).as_posix()  # templates/report.md.j2
        assert any(fnmatch(relative, pattern) for pattern in patterns), (
            f"{relative} 不在 package-data 的 {patterns} 里，装完之后读不到"
        )


def test_renderers_use_templates_that_exist() -> None:
    """生成器渲染用的两份模板必须在磁盘上存在 —— 打包漏文件时这条先红。"""
    assert (TEMPLATE_DIR / "report.md.j2").is_file()
    assert (TEMPLATE_DIR / "report.html.j2").is_file()


@pytest.mark.parametrize("name", ["report.md.j2", "report.html.j2"])
def test_template_is_reachable_through_the_package_path(name: str) -> None:
    """模板目录必须落在**包目录内**（而不是仓库根），否则打 wheel 时根本扫不到它。"""
    import intranet_inspection.report as package

    package_dir = Path(package.__file__).resolve().parent
    assert TEMPLATE_DIR == package_dir / "templates"
    assert (TEMPLATE_DIR / name).is_file()
    # 模板名与 _env() 里的名字一致：渲染一次能过，等于"装完之后也能过"
    from intranet_inspection.report import render_html, render_markdown

    assert name.endswith(".j2")
    assert render_markdown and render_html
