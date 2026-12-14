# 协议路由与跨协议安全审计

<!-- doc-role: reference -->
2026-12-12 · 源码基线 `a2b949e` · 审查范围为防御设计、配置语义、部分实现及现有回归证据。未核验线上配置、生产流量或外部服务。本报告不提供漏洞发现或渗透测试结论。

## 结论与优先顺序

最容易误判的是把构建能力、策略决策、实际执行和内容检测合成一个“已保护”状态。建议按以下顺序核验。优先级表示验收顺序，不表示漏洞严重程度。

| 顺序 | 容易产生的误解 | 项目实际约定与验收依据 |
| --- | --- | --- |
| 1 | full 包自动启用全部防御 | [App 特性](../../crates/gateway/app/Cargo.toml#L46)中 PII 和 RAG SQLite 独立选择。逐个发布产物记录摘要、特性、监听器、主策略模式和 PII 模式。[主策略](../reference/configuration-guide.md#L730)的 Audit、Shadow 均可记录 Deny 后继续处理。 |
| 2 | 获选路由或 Allow 证明上游已执行 | [路由检查](../../crates/gateway/runtime/src/proxy/routing_security.rs#L559)区分动作、最终目标、配置时效和跨组件策略。验收分别记录候选、授权、实际调度、后端结果。按内部请求、子操作和尝试次数关联，保留结果未知状态。 |
| 3 | 有效 Context 证明整段文本可信且已经脱敏 | [上下文与分级](../../crates/gateway/runtime/src/security_flow.rs#L85)对适用等级的出口约束取交集。Context 关联身份、策略和文档状态。对自由文本另行声明内容保护范围。[强制 Restricted](../reference/configuration-guide.md#L597)默认关闭，适用拓扑受限，不能直接推广到 A2A 或任意多路由组合。 |
| 4 | MCP 各层的工具标识可以直接互换 | [C04](execution-contract.md#L58)保留 ToolInvoke / Capability 的工具名兼容语义，[受限拓扑](../reference/configuration-guide.md#L621)的 toolDestinations 使用 server/tool。验收表应分别列出服务、业务资源、最终参数审批、凭据消费者与实际目标。 |
| 5 | 内容回归通过就证明检测率达标 | [现有评测](README.md)使用固定样本与确定性模型。分别报告内容召回、正常内容误删、实际执行结果和业务成功率。真实模型表现仍需独立评估。 |

## 各类防御的证据与待核验项

| 控制 | 本次证据 | 发布时应保留的证据 |
| --- | --- | --- |
| 可信身份、委托与授权 | [C01–C04](execution-contract.md#L29)规定可信身份来源和请求关联。已跑配置绑定测试 | 每个入口的身份来源、主体与租户绑定、委托有效期、授权决策。配置指纹测试无法证明实际身份服务行为 |
| 推理路由、重试与扇出 | 已跑候选过滤、最终目的地复核与必要审计失败回归 | 各后端的尝试记录、幂等约定和业务结果。按 [C07](execution-contract.md#L79)区分可用性失败与策略拒绝 |
| RAG → LLM → MCP / A2A | 已跑分级配置及 RAG 撤销后缓冲输出检查 | 分别保存文档 ACL、来源、Context 归属与版本、模型授权、工具或 Agent 独立授权及副作用记录。外部依赖出口单列 |
| 工具审批、凭据与任务 | [C06、C09](execution-contract.md#L72)规定审批截止时间和恢复检查 | 核对审批与最终参数一致性、业务幂等、任务归属及恢复结果。MCP 会话、异步任务、A2A 事件恢复分别验收 |
| PII 和内容过滤 | 两项 PII 配置回归。[V0.1 范围](../reference/configuration-guide.md#L1210)限受控模型请求文本 | 分开标注模型请求、响应和 SSE、直接检索结果、工具及 Agent 载荷的控制责任。配置测试不衡量实体识别效果 |
| 流式响应与取消 | 已跑缓冲、待授权、空闲流、配置失效和释放检查 | 区分本地停止发送、上游取消与外部结果。已发送内容无法撤回。按 [C08](execution-contract.md#L87)记录终态 |
| 执行预算与资源回收 | 已跑 6 项预算回归，含租约、容量、持久化与恢复 | 记录部署配额、峰值占用、取消后释放时间及存储容量。单元结果不能推导生产吞吐 |
| 审计与故障处置 | 已跑 5 项审计存储测试以及必要审计失败的路由测试 | [C10](execution-contract.md#L104)区分必要准入持久化与完整结果账本。逐类说明 Deny、错误、结果未知的保留及关联方式 |

## 验证记录

已有测试可执行文件共选跑 42 项，全部通过。路由组首次在沙箱内有两项因无法绑定本地回环端口而中止，获准后整组重跑通过。以下为文件名、选取范围和 SHA-256，文件均位于 `target/debug/deps/`。

| 文件 | 选取范围 | 通过 | SHA-256 |
| --- | --- | ---: | --- |
| ai_security_platform_runtime-762289ab5aa86e03 | routing_security::tests 及 security::tests::binding_digest | 14 | 8e38d65a568cf3b525a50c8303229de269ffcf6acc1727f4bbe37aad8f94f9e6 |
| security_integration_runtime-fd69ea41e947c527 | config_identity、config_input、cross_component、execution_budget、pii | 23 | 22e0426fc28fe8692aa99d2cccf63afdcb2b337cd91c4c908477f7a39d896cc8 |
| security_audit-75d64934aeef1ae2 | 全部 | 5 | 2f52f548e787bf66d2e905a3fb4e484f75513b4a69388985e7ed29647d5ab11f |

本机缺少仓库指定的 Rust 1.96，使用已安装的 1.99.0 运行 check_boundaries.py 时，离线依赖缓存缺少 http-serde 的指定 Git 修订，检查未完成。未重新编译，无法确认已有测试文件对应当前提交。未运行完整 TCP 跨协议、远程策略服务、真机及生产配置验收。发布结论需绑定同一提交、实际发布特性、有效配置和对应测试报告。
