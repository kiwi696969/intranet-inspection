# 巡安 · 本地巡检看板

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
- 趋势优先读保存快照时预计算的计数摘要（`run_summary`，口径版本与 `engine.snapshot.SUMMARY_VERSION` 一致且快照长度未变时）；旧库、摘要缺失/版本不一致或快照疑似被改坏时，自动回退逐轮完整回放，坏快照仍显示为断点。
- 复用 CLI 回放逻辑，不触发新巡检、不重判告警层冷静期、不投递告警。合规映射、主机标签和基线路径按当前配置解释。
- 运行时从 SQLite 以 mode=ro 加载。SQLite 在 WAL 模式下可能使用或创建共享内存辅助文件。

## 前端构建

已附带静态资源。修改界面后，在 frontend 目录使用 Node 22.12+ 或 24 运行 npm ci 和 npm run build，产物写入 src/intranet_inspection/web/static。发布时一并提交源码、锁文件与产物。
后端测试在仓库根目录安装 .[dev] 后运行 python -m pytest tests/test_web.py -q。
# 黑色终端界面

在概览中，扫描图按快照记录顺序投影前 48 条，位置只为分散标记，不表示网络位置或时间。圆点颜色代表等级，点击或键盘聚焦后按回车查看证据。按 / 打开告警检索。完整记录以告警中心为准。

界面回归使用已有的两轮演示快照（运行快速验收可生成）和默认本地端口。开发环境另装 playwright 及 Edge 后在仓库根目录执行 node frontend/smoke.cjs，测试无需外部站点。

## M10 处置、评分和样本验证

默认启动仅可查看。可信的本机单用户需要记录处置时运行 inspect web -c var/demo/config.yaml --review。处置台账位于状态库文件旁，文件名追加 .review.db。台账含告警名称、备注与时间，请按原始证据保护，不要填写凭据或转发本地端口。台账跨轮次显示最新处置状态，不重写原快照。不要将正式数据放在 var/demo，快速验收会清理演示目录。

在最新快照中填写备注，依次选择开始处理、提交复核。完成实际整改后，用同一配置执行新的全量巡检，再刷新并核对关闭。示例命令为 inspect run -c var/demo/config.yaml --mode full --dry-run --no-fail-on-high。没有可比证据时保留待复核。关闭只表示在可比快照中未再次命中，不能代替人工核实。误报可以重新打开，关闭后再次命中会显示重开提示。

评分使用当前权重，100 分起算，最低为 0。高、中、低、信息和未判定的默认扣分分别为 5、3、1、0、2。可通过 --weights 指定本地 JSON，如 {"high":6,"medium":3,"low":1,"info":0,"gap":2}。权重为 0 至 100 的整数，高、中、未判定不得低于 1。按指纹取最高扣分，未判定项另计，未完整检查时显示暂评。人工标记不会掩盖原始风险，分数不代表合规等级。

运行 inspect evaluate 或打开样本验证，按两组合成样本执行本机规则。服务延迟使用通用日志匹配器，1 分钟内至少 3 条 DELAY 判为命中，期望值取自模拟工单。文件检查仅操作自动清理的临时目录，以内容变化为准。所有指标基于样本级二分类，分母为零时返回 null。样本的标签与测试输入见 src/intranet_inspection/evaluation.py。结果不能推广到真实环境或全部规则。

输出还附带 95% Wilson 区间（`ci95`）、显著误判清单（`errors`）与规则覆盖口径（`coverage`）：当前内置组只直接执行通用日志匹配器与 `file_integrity`，12 条内置规则中其余 11 条尚未纳入盲测。

### 处置台账的安全与审计

- **访问令牌**：`inspect web -c var/demo/config.yaml --review --review-token <令牌>`（或环境变量 `INSPECT_REVIEW_TOKEN`）开启后，写处置必须带 `X-Inspect-Review-Token` 请求头；浏览器用 `http://127.0.0.1:8000/?token=<令牌>` 打开一次，服务端换发 HttpOnly、SameSite=Strict 的同站 Cookie，页面内写入自动携带。未配置令牌时沿用同源校验，仅适合可信单用户。
- **操作者**：每条记录写 `operator`，取请求体 `operator` 字段，缺省用启动看板的系统登录用户，都没有则记「未署名」。`POST /api/reviews` 请求体可附带 `"operator": "姓名"`（≤64 字符）。
- **审计哈希链**：每条记录带 `prev_hash` / `entry_hash`（SHA-256 链，覆盖指纹、状态、备注、时间、run_id、规则、摘要/算法版本与操作者）。`GET /api/reviews` 返回 `chain: {ok, entries, broken_at, reason}`；`verify_chain()` 能定位被改动的第一条版本号。升级前的旧台账在首次写入时自动补列，旧条目不参与链校验。哈希链用于发现篡改，不阻止有写权限者整链重算。
- **并发**：写事务 `BEGIN IMMEDIATE` + `busy_timeout=5000`/连接超时 10s，避免并发写入互相覆盖；锁冲突返回 503。
- **脱敏导出**：`GET /api/report?run_id=<id>&output=json&redact=1` 返回脱敏 JSON：`raw_lines` 原文替换为「已脱敏」占位（保留条数），IPv4/邮箱/`C:\Users\…` 与 `/home/…` 用户名替换为 `<ip>`/`<email>`/`<user>`，并在 `extra.redacted=true` 标记。默认导出与页面显示不变；脱敏不保证覆盖所有自定义敏感格式，转交前仍需人工检查。命令行同口径：`inspect report --redact`（md / html / json 三份同步脱敏）。

### 外部标注样本（盲测集）

获得授权的真实标注样本可通过 `inspect evaluate --dataset blind.json` 载入，无需改代码；格式为 JSON：

```json
{"name": "授权盲测集-2026Q4", "groups": [
  {"name": "服务延迟", "kind": "log_pattern", "cases": [
    {"id": "L1", "label": "持续延迟", "seconds": [0, 10, 20], "expected": true}
  ]},
  {"name": "文件变更", "kind": "file_integrity", "cases": [
    {"label": "内容修改", "before": "a", "after": "b", "expected": true}
  ]}
]}
```

`expected` 是独立标注（是否应告警），不取自规则输出；`seconds` 为延迟记录出现的秒数（空数组表示只有正常心跳），`before`/`after` 为 UTF-8 文本，`null` 表示该侧文件不存在。只支持上述两种 `kind`，格式错误或文件不存在时退出码为 1。请把调参用样本与最终盲测集分开保存；该命令同样不读取宿主机的受检文件。
