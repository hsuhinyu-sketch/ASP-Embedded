# ARCH-4.2 受保护传输尝试对账

2026-12-27 · Linux 本机回环 · 实施 Codex · 独立复核待指定。已完成首批接入和验证，未签署生产发布。参考 [ARCH-4.1 契约](../../../docs/protocol/execution-record-contract.md)、[预算](budget.md)及[复现步骤](README.md)。

## 部署范围

新增 Runtime 的 execution_journal.rs，通过 app.rs 启动、lib.rs 注册。mcp/upstream/mod.rs 在完成单目标与扇出绑定后分别记录各分支，代理适配器返回的响应按 RPC ID 匹配。proxy/route_dispatch.rs 在受保护模型路由记录意图后复核时效，保留响应头与正文结束的区别。沿用原来的授权、重试、过滤和审计逻辑。可选试验模式仅在启动进程显式设置 ASP_EXECUTION_JOURNAL 时开启，未改变既有安全配置默认值。

## Release 观测

原始证据见 [业务窗口](results/20261227-local/probe/cases.jsonl)、[完整单目标记录](results/20261227-local/probe/single.jsonl)、[双目标记录](results/20261227-local/probe/multi.jsonl)及 [Mock 计数](results/20261227-local/probe/summary.json)。使用严格 JWT、Enforce 和本机合成上游。每个场景一次，仅作功能验收。

| 场景 | Mock 接收 | 成对记录 | 实际观察 |
|---|---:|---:|---|
| MCP 单目标 | 1 | 1 | 正常工具返回 |
| MCP 输出拦截 | 1 | 1 | 上游有工具返回，下游 HTTP 200 携带 RPC 错误，合成标记未出现 |
| 工具执行后响应连接断开 | 1 | 1 | Mock 效果计数 1，网关 HTTP 500，账本 transportError，外部执行状态不能仅靠网关判定 |
| LLM 正常 | 1 | 1 | 200 且上游正文完整 |
| LLM 路由重试 | 2 | 2 | 同一操作 attempt 0、1，分别为 503、200 |
| MCP 扇出 | 2 | 2 | 两个目标摘要、独立子操作、同一父引用 |
| MCP 扇出部分失败 | 2 | 2 | 一个 rpcResult、一个 rpcError，聚合 HTTP 200 |
| 合计 | 10 | 10 | 缺失 0，重复 0 |

含初始化和预取另有 4 次尝试，两份正常流程文件共 14 对。28 次追加的最近秩 P99 为 57 µs（本组最大值），低于本地试验预算 20 ms。该指标包含 sync_data，不包括锁等待、文件头和恢复写入，不能换算成端到端 QPS 或稳定尾延迟。

另用独立文件执行[中断恢复](results/20261227-local/probe/recovery.json)。Mock 收到请求并阻塞返回时，先读到一条落盘意图，再强制终止本轮测试进程。连续两次启动的端口就绪耗时约 51.0、51.1 ms，含 50 ms 轮询粒度。两次就绪后各观察 300 ms，Mock 累计接收仍为 1，第一次补记 recoveredUnknown，第二次未重复补记。仅覆盖单笔未闭合场景，未证明满容量恢复时限。

## 工程验证与复核

- 默认并行 cargo test --locked 连续 5 轮，每轮 368 通过、0 失败、17 忽略。security-audit 14 通过。security-pii Runtime 259 通过。套件有重叠，不合并计数。
- [初次编译](results/20261227-local/first-compile.log)发现流映射函数名称拼写错误，修正后 Release 构建通过。保留既有 security_flow::prepare 未使用警告。首次沙箱 Runtime 测试 22 项失败，端口权限受限，获回环权限后同命令全通过。原始日志见 [首次](results/20261227-local/runtime.log)及[复跑](results/20261227-local/runtime-loopback.log)。
- 格式、协议边界、公开文档检查和 ARCH-3、ARCH-4.1 归档摘要通过。开工前源码清单中 app.rs、lib.rs、mcp/upstream/mod.rs、proxy/route_dispatch.rs 四项按本轮范围变化，另新增 execution_journal.rs。历史源码指纹保持原样。
- 本轮按步骤执行，未将 run.sh 整体退出码列为通过项。Release 编译启动后追加了仅测试编译的单元测试，生产逻辑未再修改。完整脚本供干净目录复跑。复核命令如下。

```bash
d=benchmarks/arch_round4/dispatch
r=$d/results/20261227-local
sha256sum --quiet -c "$d/SHA256SUMS" "$r/source.sha256" "$r/binary.sha256"
python3 -B "$d/reconcile.py" "$r/probe"
```

## 未签署项

当前记录限于传输意图与观测。工具结果过滤由客户端断言，尚未将逐字节交付、审批与预算的完整绑定、任务最终结果和迟到回执统一写入账本。MCP 适配器进入不保证网络已发，LLM 正文读完不能证明下游已收到。独立文件每次同步写入，存在锁竞争和写放大，容量耗尽需人工处理。未执行 G05–G09 全量门禁，未评估新增模式高并发、满盘恢复、持续运行或跨进程业务幂等。下一步先复核绑定字段与交付语义，再扩展其他协议路径。
