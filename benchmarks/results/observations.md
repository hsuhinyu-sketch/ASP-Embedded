## 本轮异常与解释限制

- 默认并行时 security-integration-runtime 的 cancelled_required_audit_waiter_cannot_resume_execution_after_commit 和 local_durable_audit_yields_executor_and_required_allow_waits_for_commit 失败。单线程重跑全部非忽略用例通过。execution_tests.rs 中另有测试临时占用全部 32 个共享许可，共享资源竞争是待验证假设。19 个忽略项包括两项指定 ext4 的 SQLite 实验和 17 项文档示例。
- 受保护 MCP 首次试跑在 137 次成功后遇到一次 403，原断言中断采样。保留 protected-incomplete.jsonl 和对应日志。完整重跑记录所有状态，初次试跑未混入正式统计。无法从首次记录确定 403 原因。
- 本轮构建、测试和部分探测分阶段调度。存储实验与网关编译同机，首次故障与策略实验、长稳期间另有微基准编译，长稳期间还有独立低频 MCP 会话实验。未绑核，未固定频率。复现脚本按顺序运行以减少干扰。
- 默认并行复测仍有 cancelled_required_audit_waiter_cannot_resume_execution_after_commit 失败。本轮按阶段调用脚本，未从头再次执行整个 run_all.sh。压力测试和默认并行复测末段有短暂时间重叠，正式直连对照在编译及其他负载结束后独立运行。
- Enforce 的 50 个拒绝决策都以 routing:candidate:attempt:0 落盘。见 crates/gateway/runtime/src/proxy/routing_security.rs 的 record_check，记录路由阶段与策略摘要。仅凭此字段无法直接归因到输入的 fixture-deny-* 原规则。内容正则在三态下均拒绝保留标记，不能把整条网关路径概括成 Audit 和 Shadow 永远放行。
- 503 组和健康驱逐组均未出现客户端永久等待、进程退出或 panic 日志。两组均使用本机 Mock 的两个逻辑模型。未单独注入 TCP 断开、超时或云策略异常，未测真实端云链路。凭证攻击及越权攻防未执行，报告中的 TPR、FPR 只适用于低负载合成策略样本。
