# 巡安 · 本地只读看板

在仓库根目录运行。已有 CLI 的用法不变，Web 依赖可选。

```powershell
python -m pip install -e ".[web]"
inspect web -c config/example.yaml --port 8000
```

打开 http://127.0.0.1:8000/ 。看板只读取指定配置中的状态库。若尚无快照，可在新检出的仓库里使用项目演示数据。

```powershell
python scripts/demo_site.py --tamper
inspect run -c var/demo/config.yaml --dry-run --no-fail-on-high
inspect web -c var/demo/config.yaml
```

演示脚本会重建 var/demo 下的样例，请勿覆盖自有数据。运行看板时无需 Node 或外网。服务仅监听 IPv4 回环地址，没有多用户认证。快照和导出的 JSON 含原始证据，仅限可信单用户设备使用，请勿转发到公网。

## 统计口径

- 概览展示选中轮次。告警记录为本轮告警和已抑制告警之和。未判定项按报告单列，部分数据源异常本身也计入告警。
- 趋势取最新 10 轮，可用历史列表取最新 100 轮。无法回放的轮次在趋势中断开。刷新返回最新轮次。
- 复用 CLI 回放逻辑，不触发新巡检、不重判告警层冷静期、不投递告警。合规映射、主机标签和基线路径按当前配置解释。
- 运行时从 SQLite 以 mode=ro 加载。SQLite 在 WAL 模式下可能使用或创建共享内存辅助文件。

## 前端构建

已附带静态资源。修改界面后，在 frontend 目录使用 Node 22.12+ 或 24 运行 npm ci 和 npm run build，产物写入 src/intranet_inspection/web/static。发布时一并提交源码、锁文件与产物。
后端测试在仓库根目录安装 .[dev] 后运行 python -m pytest tests/test_web.py -q。
# 黑色终端界面

在概览中，扫描图按快照记录顺序投影前 48 条，位置只为分散标记，不表示网络位置或时间。圆点颜色代表等级，点击或键盘聚焦后按回车查看证据。按 / 打开告警检索。完整记录以告警中心为准。

界面回归使用已有的两轮演示快照（运行快速验收可生成）和默认本地端口。开发环境另装 playwright 及 Edge 后在仓库根目录执行 node frontend/smoke.cjs，测试无需外部站点。
