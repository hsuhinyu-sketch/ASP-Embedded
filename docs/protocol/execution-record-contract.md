# ARCH-4.1 执行记录与对账契约

<!-- doc-role: reference -->

[治理规约](security-governance-plan.md) · 2026-12-27 · 设计待复核。实施为 Codex，独立复核人待指定。当前仅有测试模型和合成样例，生产网关仍按 ARCH-3 行为工作。

## 调用与证据地图

下表相对路径以 `crates/gateway/runtime/src/` 为根。箭头表示阶段关联，协议、配置及本地短路决定实际经过的分支。每个外部目标独立关联，候选筛选、本地缓存命中和本地拒止不能增加真实发送数。

| 路径 | 授权与调度 | 响应证据 | 取消及恢复边界 |
|---|---|---|---|
| LLM、SSE 和 HTTP 重试 | `llm/pii.rs` 送检前授权与最终授权分开。代理 `proxy/httpproxy.rs::attempt_upstream`、`proxy/route_dispatch.rs` 的 authorize → ready → execute 绑定目标 | Observation 只记录响应头或传输错误。后续正文结束、策略过滤及下游交付另计 | Observation::drop 只证明本地取消。finalize_attempt_for_retry 不证明前次未执行，重启后无统一对账 |
| MCP 单目标和扇出 | `mcp/single.rs` 的 admit_single、dispatch 及 `mcp/fanout.rs::prepare_fanout` 经 StreamDispatch::bind，HTTP 侧检查 `mcp/dispatch.rs` 的 authorize_send、before_send | `mcp/handler.rs::messages_to_response` 负责交付。每个目标保留单独结果，聚合成功不能证明所有分支成功 | 消息流丢弃或会话失效不证明远端回滚。未收到可信终态的分支独立保留未知 |
| MCP 通知、GET、DELETE、反向与 Sampling | `mcp/handler.rs` 的 send_notification、send_fanout_get、send_fanout_deletion，`mcp/request.rs` 的 send_reverse_response，`mcp/task_sampling.rs::execute` 逐路径绑定父操作 | 通知可能无业务回执，GET 建流与采样结果各有独立语义 | send_reverse_cancel 是取消请求。无确认按未知处理，不用连接关闭推断任务结束 |
| MCP 异步工具 | `mcp/tasks.rs` 的 route、Ticket::check、verify_dispatch、before_send | response、update 区分任务受理与任务终态 | check_live 只判定当前可操作性。恢复需重新核对所有者、预算及任务回执 |
| A2A 对象、任务与推送 | `a2a/objects.rs::authorize_request`，`objects/cleanup.rs::before_send`，local_push_response 可本地短路 | apply_response、process_rpc、finish_task 和 `objects/streaming.rs::apply_stream` 处理协议状态 | 取消须等任务终态。`objects/recovery.rs::recovery_response` 的本地恢复结果不能代替外部回执 |
| RAG 导入、查询和外部检索 | `rag.rs::verify_rag_jwt`、`rag/service.rs::dispatch`，`crates/gateway/rag/src/lib.rs` 的 ingest、query 及 qdrant.rs 的 retrieve | `rag.rs` 的摄取、检索和上下文审计分别说明各检查点。检索成功不证明上下文已交付 | service.rs 的 poll_frame 按租约约束交付。中断后外部写入结果待核，不能根据本地文档可见性自动重发 |

## 已有记录和兼容读取

- `security_events.rs::SecurityTimelineEvent` 含 sequence、kind、requestId、timestamp、userId、agentId、tenantId、delegationId、action、resourceType、resourceId、decision、policyId、policyVersion、details。`proxy/routing_security.rs::record_check` 另有 stage、attempt、targetDigest、contextDigest、policySha256、configGeneration、generationCurrent。保留原策略与规则引用，禁止把合成路由 ID 当成内容规则 ID。
- `proxy/route_dispatch.rs::Observation::drop` 的 routing_transport 属于运行日志。`crates/security/integration-runtime/src/execution_budget.rs` 的 ExecutionState 管预算，InvocationReceipt 的 Returned 只证明有效响应。保留原类型和读取逻辑。
- 旧轮转日志封套为 version、sequence、millis、event。新记录拟用独立流和独立版本空间，按来源选择解码器，禁止仅按 version=1 混读。旧数据缺操作标识、回执或交付证据时保留缺失，不补推结果。新流未知版本、冲突或缺序时隔离该尝试，停止自动恢复，告警并保留原记录。回退保留新流和未决操作保护，旧版无法保护时暂停对应执行。
- 现有 record 为普通观察，record_checked 和 record_content_required 按配置承担必要确认。未来强账本要求在发送前确认可恢复意图，另行确认结果。只有原确认已包含同一绑定的完整可恢复意图时才可共用刷盘点。保留 `security_events/group_commit.rs` 和 RotatingAuditJournal 的高水位保护，物理耗尽时单列遗漏和溢出。

## 测试模型与状态转移

见 `crates/security/audit/tests/execution_contract.rs` 和 `benchmarks/arch_round4/fixtures/unknown.jsonl`。模型仅验证单次尝试的事实顺序。事件标识为网关 requestId、operationId、parentOperationId、attempt 与局部 sequence 的组合。attempt 从 0 起，重试递增，扇出目标各有子 ID。局部序号从 0 连续递增，内容相同的同号事件幂等，冲突或跳号拒绝，失败不改状态。最多 8 条事实，不逐帧追加。跨尝试编号、父子图与索引保留期在接入时另验。

| 事实 | 可接受的前态与证据 | 不可推断事项 |
|---|---|---|
| authorized | 起点，绑定最终执行许可 | 观察模式下的策略建议不代表实际阻断 |
| intentCommitted | 已授权，持久化确认与授权绑定一致 | 尚不能证明发送 |
| sendStarted | 已确认意图，进入传输 | 不证明上游接收 |
| headers、accepted | 发送后可记录最终响应头，协议受理可跟随发送或响应头 | HTTP 2xx 和异步受理均不能确认业务结果 |
| notSent | 有正面证据证明进入传输前拒止、取消或准备失败 | 恢复时缺发送标记不足以证明未发送 |
| outcomeUnknown | 发送后超时、断连、本地取消、无回执，或恢复时仅见已确认意图 | 禁止默认重放和推断远端失败 |
| confirmed | 发送后有可信协议终态或业务回执，明确成功、失败或确认取消 | 只在证据覆盖的作用域确认，不能外推外部事务 |
| delivery | 初始终态后写一次交付汇总。未交付和完全拦截为零字节，部分交付须大于零。完整交付允许空正文 | 统计下游业务正文，不含拒止页。已交付前缀后拦截必须记部分，写入本地连接不证明客户端读取 |
| reconciled | 仅可补记一次，引用同一尝试的未知终态序号及可信回执，可在交付汇总之前或之后 | 保留初始终态，不得覆盖、再次发起执行或恢复失效授权 |

初始终态仅可为 notSent、outcomeUnknown、confirmed 之一。测试中的 binding 和 receipt 是合成非零引用。生产接入须验证引用来源、归属和持久性。绑定记录应包含主体与租户引用、动作、资源、配置摘要、策略及规则、模式、观察决策和实际处置、目标和最终参数摘要、审批引用和期限、凭证引用及预算归属。另记事件时间、流结束和交付原因，不落令牌、原文及参数明文。重试须有可验证业务幂等保证、重试策略许可并重新授权。

## ARCH-4.2 启动前待复核

1. 由 Runtime 与审计维护者复核调用表和证据作用域，指定独立复核人。
2. 按实测单条上界、目标吞吐、保留时长和在途上限计算磁盘、内存与收尾预留。以恢复扫描速度确定恢复时限。未确认前禁止将模型的 8 条上限当作容量保证。
3. 明确确认点、崩溃窗口、回执可信来源和未知操作隔离策略。原路径遵循 G09 的吞吐下降 ≤3%、ΔP99 增加 ≤5%，新增强持久模式另登记写放大和时延预算。接入后按 G04–G10 做真实回环、恢复及性能验证。

## ARCH-4.3 实施记录

[V3 适配器证据与运行说明](../../benchmarks/arch_round4/protocols/README.md)和[真实回环对账](../../benchmarks/arch_round4/protocols/report.md)供独立复核。V2 与 V3 文件隔离。会话决策、动作决策、传输完成和交付分别核对。跨重启与存储故障矩阵继续按 ARCH-4.4 执行。

## ARCH-4.4 故障闭环

[故障回归与接入边界](../../benchmarks/arch_round4/faults/README.md)及[实测报告](../../benchmarks/arch_round4/faults/report.md)记录停机、取消、配置失效、满载与重启对账。V3 的任务受理标签结合原操作判断，状态查询按 RPC 回执记录。监听器在最短宽限期后停止接收，等待在途任务释放或硬期限。强制结束后仍需复核未决记录，禁止仅据进程退出码推断业务成功。

## ARCH-4.5.1 / 4.5.2 本地交付观察

V2、V3 仍各自读写原版本。新读取器允许旧 delivery 缺少下列扩展字段，保留历史值，不推算旧记录的业务字节。旧二进制严格拒绝未知字段，回退前须归档扩展文件并切换到独立路径，不得用旧读取器原地追加。

| 字段 | 证据边界 |
|---|---|
| businessBodyBytes | HTTP Body 向下游返回的业务数据帧字节。排除错误响应及护栏生成的拒止帧，保留已释放的 SSE 前缀。新记录 bodyBytes 与此值一致 |
| responseBodyBytes | 同一观测点的全部数据帧字节，包含拒止页。未结束时只记已观察前缀。不含响应头、分块编码开销、TLS 开销，无法证明套接字写成功 |
| deliveryState | 旧 state 对完整输出的错误页保留 complete，此时 deliveryState 为 notObserved，terminationReason 为 errorResponse。新字段 complete 表示本地正常 EOS，partial 表示业务前缀后中止，filtered 表示完全阻断，notObserved 表示未观察到业务释放 |
| terminationReason | normal、blocked、timeout、cancelled、transportError 或 errorResponse。未见 EOS 即销毁且无更具体证据时记本地 cancelled，不推断取消方。HTTP 4xx/5xx 本身不证明本地超时 |
| clientReceipt | 缺少独立客户端回执时省略。正常 EOS 和 HTTP 状态均不构成回执 |

按监听器发布强制终止原因，先标记再唤醒连接。按请求在正文结束或错误时锁定本地结果。已结束的请求不受后续停机影响。恢复时未观察到交付的请求仍写紧凑的 unknown，不补填字节或原因。每条新 delivery 预留 384 字节，end 保持 256 字节。该变化会影响给定容量下的准入上限。

## ARCH-4.5.3 适配器交接与迟到结果

启用执行账本时，新尝试写入 intent，随后在进入协议适配器的交接阶段写入 sendStarted，两次均需 writer 确认。发送记录预留 96 字节。确认后复查现有授权时效，复查失败可记 notSent。标记不能证明网络发送、对端接收或副作用发生。崩溃时无法闭合的意图仍记 recoveredUnknown，禁止自动重放。

inputKind 把协议输入分成四类。body 在 LLM、Sampling 和 A2A 标识编码后的正文，在 MCP 标识适配器接收的结构化消息。A2A 超出既有缓冲上限时拒绝发送，禁止截取前缀求摘要。retrievalQuery 标识 RAG 逻辑查询，不包含完整向量请求。noBody 仅用于 MCP GET 和 DELETE。模型路径缺少编码摘要时为 unavailable，不能算作已覆盖。旧记录缺字段时保留原值。

V3 中经同一会话绑定的异步 MCP 工具，taskAccepted 仅确认受理，业务结果仍未知。tasks/result 通过既有任务标识、权限、状态及回执一致性检查后才允许追加 reconciled。initialEndId 引用文件内唯一的原尝试 end.id，receiptDigest 使用已校验的规范化任务结果摘要。首次确认成功或失败只追加一次，不覆盖受理事件。仅可使用未预留空间，写入失败不确认对账。无可信业务结果的断连、通用传输失败、进程恢复及其他协议不据此补记。详见[复核方法](../../benchmarks/arch_round4/arch453/README.md)。

## ARCH-4.5.8 授权引用、重试和失败信号

动作授权按本次可信请求的主体、动作和资源关联。预算检查和认领继续写入时间线，不得替代动作的策略 ID。V3 单独保留同一主体的会话决定。初始化、初始化通知、GET 和 DELETE 可以只有会话引用，不据此推断工具授权。单次请求最多保留 32 个不同的动作引用，同键更新不增加计数。超过上限后，该请求后续需要记录的尝试在发送前拒绝。账本关闭时不启用这项限制。V2 历史文件中的空引用不追补。

V2 用 mcp 记录任务受理，不凭此追加业务结果。新格式仅允许已开始的 MCP 尝试记录 taskAccepted。只有已受理的 mcpTask 可以关联同一初始 end 的回执。校验发生在写入与重启读取两处。A2A 经过后端分类后，只有 Agent Card 和 tasks/get 允许按已有 HTTP 策略重试。收到错误页、断连或没有可信确认时，不据此推断任务未执行。

开启执行账本时，指标 agentgateway_execution_journal_failures_total 按 reason 分列。admission_exhausted、queue_full、correlation_exhausted 和 reconciliation_exhausted 分别表示账本准入、写入队列、授权引用和追加对账的容量不足。writer_quarantined 统计写线程隔离事件，unavailable 统计提交或确认通道不可用次数。两个计数可能对应同一次故障，不能相加作为请求数。相同原因的 EXECUTION_JOURNAL_FAILURE 告警每分钟最多一次，计数逐次更新，原有单笔错误日志继续保留。指标随进程重启重置。

见[功能回归与边界](../../benchmarks/arch_round4/arch458/report.md)。V3 继续默认关闭。
