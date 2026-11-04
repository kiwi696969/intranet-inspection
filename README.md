# 内网安全巡检与日志告警系统

运行于内网的轻量级安全巡检工具，零外网依赖。对主机日志、文件完整性、配置合规做周期性巡检，
输出**可解释告警（证据链）**与**等保 2.0 合规证据**，支持**快照回放**与**增量巡检**。

> 当前状态：第 1 周 · 接口契约冻结阶段，仅有目录骨架与契约定义，功能未实现。

## 团队与分工

| 代号 | 负责模块 |
|---|---|
| A · 架构与核心引擎 | 项目框架 · 配置解析 · 多线程巡检引擎 · 增量巡检与状态缓存 · 系统集成与测试 |
| B · 数据采集与完整性 | 文件日志读取 · 日志数据预处理 · 哈希校验 · 巡检快照回放 |
| C · 告警、合规与质量 | 告警输出 · 可解释告警（证据链） · 等保 2.0 映射 · 测试与文档 |

## 开始之前必读

**[docs/contract.md](docs/contract.md)** —— 接口契约。三条铁律、四个数据模型、Reader 与 Checker 协议都在里面。
第 2 周起不接受"接口对不上"作为延期理由。

三条铁律速览：

1. **Checker 内禁止直接读文件**，一律走 `ctx.reader`（快照回放的前提）
2. **每条 Finding 必须带非空 evidence**（可解释性的前提）
3. **对被巡检系统只读**，除状态库与报告外不写任何东西

## 目录结构

```
intranet-inspection/
├── docs/
│   └── contract.md              # 接口契约（入口文档）
├── config/
│   └── example.yaml             # 配置示例
├── src/intranet_inspection/
│   ├── models.py                # A · Event / Evidence / Finding / Snapshot
│   ├── context.py               # A · Reader 协议与 Context
│   ├── registry.py              # A · Checker 注册表
│   ├── cli.py                   # A · Typer 入口
│   ├── config/                  # A · 配置解析、schema 校验、热加载
│   ├── engine/                  # A · 线程池调度、超时隔离、状态缓存
│   ├── reader/                  # B · FileReader / SnapshotReader
│   ├── preprocess/              # B · 清洗、归一化、字段抽取
│   ├── checks/                  # B 主 · 各检查项
│   ├── alert/                   # C · 多通道输出、分级、去重
│   ├── compliance/              # C · 等保条款映射
│   └── report/                  # C · Jinja2 模板、报告生成
└── tests/                       # 全员 · conftest 提供 FakeReader
```

包名用 `intranet_inspection` 而非 `inspect`：后者与 Python 标准库同名，会遮蔽 stdlib 导致三方库崩溃。CLI 命令仍是 `inspect`。

## 本地运行

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

inspect --help
inspect checkers
pytest
```

离线环境请先在有网机器上 `pip download` 后拷贝 wheel，参考《部署文档》（第 8 周产出）。

## 分支与协作

- `main` 可发布 · `dev` 集成主线 · `feature-<模块>-<简述>` 个人分支
- PR 至少一人 review，**契约层改动由 A 终审**
- 每日站会 15 分钟，每周一次进度复盘
