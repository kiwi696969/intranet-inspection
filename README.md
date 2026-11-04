# 内网安全巡检与日志告警系统

运行于内网的轻量级安全巡检工具，零外网依赖。对主机日志、文件完整性、配置合规做周期性巡检，
输出**可解释告警（证据链）**与**等保 2.0 合规证据**，支持**快照回放**与**增量巡检**。

> 当前状态：第 1 周 · 契约已冻结，需求分析与靶场手册就绪，代码仅目录骨架。

## 文档索引

| 文档 | 内容 | 什么时候看 |
|---|---|---|
| [docs/contract.md](docs/contract.md) | 三条铁律、四个数据模型、Reader / Checker 协议 | **动手写代码前必读** |
| [docs/requirements.md](docs/requirements.md) | 需求分析：FR-1~10、NFR-1~6、验收标准、需求追踪矩阵 | 确认自己负责哪几条需求 |
| [docs/lab.md](docs/lab.md) | 靶场三节点搭建、24 项缺陷植入清单、检出率验证方法 | 需要真机验证时 |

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
│   ├── contract.md              # 接口契约（入口文档，第 1 周冻结）
│   ├── requirements.md          # 需求分析说明书 v1.0
│   └── lab.md                   # 靶场搭建与验证手册（24 项缺陷）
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
