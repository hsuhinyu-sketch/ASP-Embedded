# ASP 安全能力盘点

基线为本地标签 `bench-round4`，提交 `a78bcef0c98c950e57c5da1419352abbb714bc20`。以下位置相对仓库根目录。仅列静态契约，不把已编译、可配置或历史实测写成本轮入口验证。状态码是对应错误进入其 HTTP 映射时的值。

## L1 身份与动作

| 模块 | 源码及函数 | 已实现的契约和范围 |
| --- | --- | --- |
| JWT | `crates/gateway/runtime/src/http/jwt.rs` 的 `JWTValidationOptions`、校验器构建（407–420）、`apply`（528）、`validate_claims`（592） | Strict 要求凭证。静态配置选择签发方、密钥和允许算法，最终调用签名校验。默认要求 exp，配置受众时校验 aud。验证后移除凭证并写入 claims 扩展。SEC-01 修复后启用 validate_nbf，容差 60 秒，默认不要求该字段。 |
| 错误映射 | `crates/gateway/runtime/src/proxy/mod.rs` 288–338 | JWT 与 MCP JWT 认证错误为 401，AuthorizationFailed 为 403。MCP 安全错误中 CapabilityUnavailable 为 503，其他为 403。协议层错误另计，不能将所有非 200 都当策略命中。 |
| 身份映射 | `crates/gateway/runtime/src/security.rs` 的 `identity_from_claims`（40），`crates/security/types/src/attributes.rs` 的 `AttributeSelector::matches`（16） | 映射 user、agent、tenant、delegation、session、client，按已配置的属性约束匹配。未发现此选择器直接解释任意 JWT role 或 OAuth scope 的契约。 |
| 规则选择 | `crates/security/policy/src/lib.rs` 的 `Policy::matches`、`select`、`classify`，`crates/security/pipeline/src/pipeline.rs` 的 `PolicyAuthorizer::decide` | 显式 Deny 优先，同一效果内比较优先级，未命中为 DefaultDeny。DecisionEffect 为 Allow 或 Deny，原规则标识为 policy_id。 |
| 策略模式 | `crates/security/integration-runtime/src/lib.rs` 的 `evaluate_with_audit_inner`（663） | 支持本地和远程决策。此函数中的授权错误在 Audit、Shadow 继续，在 Enforce 传播。认证、内容检查、强制审计有各自的契约，不能一概推断为随三态放行。 |
| 工具控制 | `crates/security/pipeline/src/pipeline.rs` 的 `RequiredToolArguments::check`（1332）、`RequiredToolApproval`、`authorize_tool`（1664） | 针对指定工具检查对象参数和非空必需字段，可要求审批。必需字段检查不等于完整 JSON Schema 校验。 |
| 进程内一次性授权 | `crates/security/pipeline/src/lib.rs` 的 `Outstanding::sweep`、`CapabilityBroker::{issue,consume}`、`arguments_hash` | 过期索引、容量拒绝、请求绑定与参数摘要、互斥消费，访问时回收。进程内容量计数不代表外部 Broker 的配额。 |
| 外部授权服务 | `crates/security/capability-broker/src/lib.rs` 的 `CapabilityBroker::{issue,consume,router}`、`issue_handler`、`consume_handler` 与错误映射（380–387） | 独立服务路由要求受信任主体。协议输入错误 400，主体错误 403，授权不可用冲突 409，存储不可用 503。不能套用到网关 MCP 的 HTTP 状态。 |

## L2 协议检查点

| 协议 | 源码及函数 | 判断口径 |
| --- | --- | --- |
| LLM | `crates/gateway/runtime/src/proxy/llm_request.rs` 的 `prepare` 和 `apply_request_policies`，`proxy/routing_security.rs` 的 `provider`、`check_async`、`record_check` | 模型请求、候选与派发阶段分开判定。静态策略核验同时检查动作、决策和原 policyId。路由阶段和尝试号保存在 details.routing。内容规则另计。 |
| SSE | `crates/gateway/runtime/src/llm/mod.rs` 的 `process_streaming`（1317、1507），`crates/gateway/llm/src/guard.rs` 的 `GuardedSseBody::poll_frame`、`evaluate_window`、`tail_chars` | 配置了评估器时存在窗口与重叠缓存，默认评估阈值 1024 字节、重叠 256 字节。流已开始后可以发送 guardrail_blocked 事件，不能只看 HTTP 200。分片实测见本轮 L2 报告。 |
| MCP | `crates/gateway/runtime/src/mcp/security.rs` 的 `authorize_request`（135）、`authorize_tool`（70），`crates/security/integration-runtime/src/lib.rs` 的 `authorize_tool_with_capability_with_audit_async`、`issue_capability` | 解析协议动作与参数、审批和授权，按配置向工具端传递授权上下文。工具端消费与网关代理成功是两个观测点，不能互相替代。 |
| A2A | `crates/gateway/runtime/src/a2a/mod.rs` 的 `classify_request`、`inspect_method`，`a2a/objects.rs` 的 `authorize_request` | 分类请求并对适用对象操作鉴权。普通 message/send 不代表任务对象、推送或恢复流程。 |
| RAG | `crates/gateway/runtime/src/rag.rs` 的 `verify_rag_jwt`、`identity_from_claims` 和审计实现，`crates/gateway/rag/src/http.rs` 的 `query_corpus`，`crates/security/rag/src/lifecycle.rs` 的 `check_access` | 验证身份，查询、检索和上下文分阶段处理，文档检查按配置生效。认证错误可为 401，访问或上下文拒绝可为 403。空结果查询不能证明候选文档 ACL 命中。 |

## L3 审计与取证

- `crates/security/integration-runtime/src/required_audit.rs::acknowledge` 对配置的动作等待确认。强制确认事件使用 `audit:required:…`，失败产生 `security:required-audit-unavailable` 的拒绝决策。原决策、路由事件和确认事件应按 requestId 分类核对。
- `crates/gateway/runtime/src/security_events.rs` 的 `SecurityTimelineEvent`、`record_checked`、`record_inner` 与 `crates/gateway/runtime/src/security_events/group_commit.rs` 的 `submit`、`commit`、`drain` 负责结构化事件、有界入队、确认及正常退出。字段包括 sequence、requestId、timestamp、userId、tenantId、agentId、delegationId、action、resourceType、resourceId、decision、policyId、policyVersion、details。部分字段可空。
- `crates/security/audit/src/rotating.rs::append_prefix` 和 `state_journal.rs::append_encoded` 按分段提交并执行 sync_data。存储不可写时，拒绝请求与将拒绝证据写入同一故障介质是不同契约，不能仅据 403 认定落盘完整。

## 实现边界

| 状态 | 严格限定的子项 |
| --- | --- |
| Unimplemented | 上述内置 AttributeSelector 中直接映射并匹配通用角色与 scope 的字段。该结论不涵盖独立外部 PDP 或其他授权插件。 |
| Unimplemented | 将独立 Broker 的签发、消费路由作为同一裸代理网关默认对外接口。独立 Broker 有自己的实现。 |
| Unimplemented | 在上述进程内 Broker 的访问间隙由专用定时任务清扫。现有回收由访问触发。 |
| SEC-01 已修复 | 仅在声明存在时检查生效时间，默认容差 60 秒。显式要求时必须提供 nbf。 |
| 范围 | L1 入口演练由用户另测。L2–L4 见本轮报告。上述行号以锁存版为准。 |
