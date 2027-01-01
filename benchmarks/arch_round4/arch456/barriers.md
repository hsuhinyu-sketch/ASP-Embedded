# ARCH-4.5.6 持久化屏障盘点

2026-12-31，按工作区源文件行号。依据 [执行记录契约](../../../docs/protocol/execution-record-contract.md)，一次尝试和一次下游响应的基数可能不同。下面的四阶段统计针对本轮单次尝试的正常请求。

## 哪些动作依赖确认

|阶段与证据|阻塞的调用点|约束与失败语义|
|---|---|---|
|Begin / intent|[begin](../../../crates/gateway/runtime/src/execution_journal.rs#L530) 等待写入并取得 Ticket，之后才允许进入交接流程。|[Ledger::begin](../../../crates/gateway/runtime/src/execution_journal.rs#L274) 校验标识、序列化长度与预留空间。满队或落盘失败会拒止。意图记录保存尝试身份和授权上下文，不证明已发出请求。|
|Start / sendStarted|[Ticket::start](../../../crates/gateway/runtime/src/execution_journal/lifecycle.rs#L150) 确认后还可复查授权有效期。参见 [LLM/SSE](../../../crates/gateway/runtime/src/proxy/route_dispatch.rs#L189)、[MCP](../../../crates/gateway/runtime/src/mcp/upstream/mod.rs#L356)、[RAG](../../../crates/gateway/runtime/src/rag.rs#L429)。|确认失败不能交给适配器。标记表示进入本地交接，复查仍可能阻止发送。删去或延后确认会丢失崩溃前是否进入交接的区分，不能由结果倒推。|
|Finish / end|[Ticket::drop](../../../crates/gateway/runtime/src/execution_journal.rs#L565) 等待尝试结果落盘。LLM 可持有 Ticket 到上游正文结束，[MCP](../../../crates/gateway/runtime/src/mcp/upstream/mod.rs#L407) 在消息映射中处理匹配的响应。|[Ledger::finish](../../../crates/gateway/runtime/src/execution_journal.rs#L383) 检查活动尝试和已发送状态再移除索引。失败记录 unconfirmed，不能撤回已发生的上游动作。taskAccepted 仍需独立回执。|
|Deliver / delivery|[ResponseTrace::drop](../../../crates/gateway/runtime/src/execution_journal/correlation.rs#L332) 在已跟踪且已登记尝试的请求上同步提交。下游正文通过 Counted 在本地观察。|[Ledger::delivery](../../../crates/gateway/runtime/src/execution_journal.rs#L357) 检查待交付请求并记录字节、交付状态、终止原因。失败记录 unconfirmed，不能证明客户端收齐。多次重试、扇出时不会每次尝试都生成交付记录。|

[Progress::finish](../../../crates/gateway/runtime/src/execution_journal/lifecycle.rs#L87) 对缺少 Start 的新尝试只允许 NotSent 或 RecoveredUnknown 等契约内的闭合。异步 MCP 的 Resolve 仅追加已验证的迟到结果，不能重复闭合。该路径在兼容回归中检查，正常 echo 性能测试没有这类事件。

## 实际等待与崩溃边界

- [submit](../../../crates/gateway/runtime/src/execution_journal.rs#L500) 对 Begin 使用 try_send，对其余事件阻塞入队，随后同步等待。多线程 Tokio 通过 [block_in_place](../../../crates/security/integration-runtime/src/remote_worker.rs#L30) 允许调度其他任务，调用线程本身仍被阻塞。配置 4 worker 并不限制整个进程只有 4 个活动线程。
- [writer](../../../crates/gateway/runtime/src/execution_journal.rs#L422) 取首条及最多 63 条立即可用命令，暂存记录并修改临时索引。[append_group](../../../crates/security/audit/src/state_journal.rs#L266) 进行检查、编码，再由 [append_encoded](../../../crates/security/audit/src/state_journal.rs#L309) 写入和同步。新文件的父目录同步发生在首次建档。成功 ACK 在整批同步后逐个发送。批次失败会退出 writer 并断开等待方，临时索引不构成落盘证据。
- [恢复](../../../crates/gateway/runtime/src/execution_journal.rs#L173) 以可校验的物理记录为准。未闭合尝试记 recoveredUnknown，缺失交付记 unknown，损坏或不合法的序列拒绝打开。禁止按未确认状态重放。容量判定包含在途尾部预留，临时拒绝在收尾后可能解除。
- 原 writer 的 wait_us 是该批最大投递年龄，write_us 从批次收集结束开始，包含编码、检查、写入和同步。它们无法给出每阶段等待和 ACK 唤醒分布。本轮另做隔离测量。任何合并意图与发送标记、将收尾改成后台确认或提前返回的方案都需重新证明崩溃语义和排空边界。
