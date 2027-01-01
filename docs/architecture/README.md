# 架构与扩展边界

<!-- doc-role: reference -->

项目目标、组件职责和依赖方向统一维护在开发总纲。本文记录具体实现约束与扩展入口。[开发总纲](../DEV.md#架构与扩展)

## 安全执行

跨协议执行约束涵盖身份、授权、预算、审计和最终发送。[统一执行约束](../protocol/execution-contract.md)

安全配置的静态校验、声明身份、PII 引擎、策略数据、参数/委托校验器和本地 Agent 注册表在配置所有者中复用；字段修改自动使静态结果失效，热更新候选准备成功后才能发布。每次执行仍绑定当前审计目标、远程 Provider、请求与 Capability，并检查身份有效期、审批、撤销、预算及配置 Lease。静态准备不新增授权结果缓存；动态 PDP 继续遵循显式配置的缓存和 Fail-Closed 规则，零 TTL 禁用缓存。

Host 模型／推理路由的最终授权和模型响应续权通过可等待的远程评估入口复用原安全管线；本地策略继续同步执行。远程等待与 Tokio 内的同步兼容桥共用 32 个接纳名额，在入队前取得、实际工作结束后释放；名额不代表进程总线程上限。续权未完成时停止读取及输出响应帧，完成后再次检查配置和 Context。取消等待不会抢占已经运行的阻塞 HTTP，调用方仍须执行最终 Lease、预算及取消检查；Core 同步兼容 API 保留。

MCP 工具请求、Session 接纳／绑定及响应保护也等待同一安全管线；高风险工具审批通过后才向 Broker 申请 Capability。公共与兼容声明均通过且请求仍有效时才将凭证写入请求，等待期间的配置失效、凭据过期或预算取消会丢弃结果。HTTP 发送前和 stdio 队列出队时重检本地状态，已过期的内部凭证不得转发。Task、反向交互及列表对象过滤等其余同步调用按原安全约束保留。

RAG 的检索、入库、来源导入预授权、Context 组装、文档生命周期操作和 Context 撤销通过可等待入口执行授权。Host 的 `SecurityConfigAuthorizer` 复用上述远程评估；`Authorizer` 的默认异步方法兼容原同步实现，本身不自动消除自定义实现的阻塞。同步与异步入口共用身份检查 → 决策 → 动作检查 → 审计顺序，保留租户／ACL、ContextGuard、文档版本和大小／Token 限额。RAG HTTP 请求及响应 Body 继续监听配置失效，并检查已验证 JWT 的有效期；等待期间失效即丢弃后续结果。RAG 接口未因此接入工作流执行账本或新增取消 API。

Rust 嵌入方可反序列化为 `SecurityConfig`，或用 `SecurityConfigData { ... }.into()` 构造；原 `SecurityConfig { ... }` 字面量需迁移。字段读取和直接修改语法保留，消费声明用 `into_data()`。`PreparedPii::get` 返回就绪引擎的 `Arc`，准备句柄克隆共享未变的引擎但独立跟踪后续配置。YAML/JSON 结构和外部 HTTP API 不因此改变。

MCP 的 `securityPipeline` 兼容声明在 Host 装配时归一成固定 Enforce 的共享配置所有者，序列化仍保留原形状。它与公共安全声明分别判断并取交集，通过统一的 MCP 执行入口调用原 Security Core；审批 Provider、观察模式和策略列表不在声明之间混用。Rust 嵌入方构造 `BackendTrafficPolicy::SecurityPipeline` 或 `BackendPolicies.security_pipeline` 时，用 `SecurityPipelineConfig::into()` 转为 `LegacySecurityPipeline`。

Host 的 [LLM 请求准备阶段](../../crates/gateway/runtime/src/proxy/llm_request.rs)集中处理 Provider 请求转换、连接路径设置、Token 限流和响应控制准备。PII 与内容控制共用协议组件的路由支持判断；不支持的控制保持原拒绝和审计语义。准备结果只描述请求适配，最终授权、预算、配置失效检查和模型请求发送继续由共享 Host 执行链负责。

### 运行时职责与执行顺序

- 配置声明位于 `security/integration-runtime/src/declaration.rs`，组合和依赖端点检查位于 `validation.rs`，运行时存储与执行准备位于 `prepared.rs`。公开的 `SecurityConfigData` 仍保留跳过序列化的兼容句柄，配置身份及失效逻辑沿用原实现。
- LLM 与 MCP 在 `gateway/runtime/src/content_inspection.rs` 绑定已就绪引擎。每次投影独立累计发现数，LLM 按请求、MCP 按参数对象或单个返回文本项及结构化内容分别计算。协议层负责超时、写回和审计。MCP 参数不启用指令信号，工具结果仅在强制模式启用该信号。RAG 继续按检索来源调用同步检测器。
- LLM 安装内容检查时将网关请求 ID 绑定到检查配置，模型检查前授权与检查事件复用该 ID。最终发送仍独立授权。请求 ID 只做关联，不能代替身份、预算、配置版本或一次性凭证。
- MCP 单目标路径在 `gateway/runtime/src/mcp/single.rs` 完成参数处理、任务接纳、授权、目标过滤、车辆控制和预算绑定。私有的 `Admitted` 持有原目标、请求和上下文，按值消费后执行订阅准备、发送及响应保护。任务接纳句柄由响应流持有。反向调用、HTTP 和 stdio 的最终检查继续由各自原路径执行。

### MCP 发送、信息流与任务有效期

1. 单目标及扇出 JSON-RPC 请求均经 Relay 创建 `StreamDispatch`。绑定核对目标名和网关请求 ID，按值传给上游。扇出仅接纳协议组件声明的扇出方法，逐目标授权的候选上下文相互隔离。共享请求钩子完成后，所有分支先完成绑定，再并行发送。每个响应使用对应分支的上下文。上游传输失败策略仍按原配置执行。
2. `mcp/security.rs::destination` 为已有信息流策略生成目标。调用工具取服务名和工具名组成的路径，其余操作取服务名。模型、检索、工具与代理的访问权限仍由各自策略判定。这里沿用已有 RAG 上下文分类，没有新增自由文本来源推断。
3. 异步工具任务在远程授权前后及最终 HTTP 发送前复核有效期、取消状态和当前会话登记。登记按原记录引用核对，锁只覆盖查表，不跨异步等待。取消后禁止读取结果，清理取消继续受原有一次发送约束。最终检查结束后与远端执行之间没有跨进程事务保证。

该发送接口覆盖单目标和扇出请求。通知、反向响应、GET/DELETE 和 A2A 使用原有执行路径。

## 安全领域依赖边界

| 组件 | 职责 | 按需装配 |
| --- | --- | --- |
| `security-types` | 身份、动作、资源和共享值 | 无检测器依赖 |
| `security-pii-patterns` | 同步格式识别、校验和电话元数据准备 | LLM 内置正则守卫或 Native 引擎 |
| `security-pii` | 检测器选择、限制、结果归一化和脱敏策略 | `security-pii`，Presidio 另选 |
| `security-content` | 接收调用方指定的来源，返回稳定的指令信号 ID | RAG 或 `security-pii` |
| `security-pipeline::capability` | 进程内签发、绑定、消费及容量回收 | 通过原有 crate 根路径导出 |
| `security-capability-broker` | 独立服务的线协议、主体和存储接口 | 与进程内状态机不共享令牌表 |

同步识别器不执行网络请求。Legacy 守卫和 Native 共享格式与校验，保留原有电话候选、地区及自定义表达式语义。协议适配器负责选择送检文本和处理拒止。运行时保留授权、审计、最终目标及派发检查。新增内容来源应显式选择 `security_content::Source`，不得直接信任报文内的来源声明。

运行 `python3 tests/protocol/check_boundaries.py` 检查工作区依赖方向和各场景的实际 Cargo 依赖。新算法不应进入基础值类型或引入协议实现间的反向依赖。

## Schema 维护

Rust 类型及其序列化声明是配置和 Admin Schema 的来源。修改字段、校验范围或序列化契约后运行 `cargo xtask schema`，再运行只读的 `cargo xtask schema --check`；后者在文件缺失或过期时失败并列出文件，不改写产物。生成器使用完整默认能力组合，配置采用反序列化契约，Admin dump 采用序列化契约；单场景构建仍由 Host 验证实际编译能力。

更新配置类型后应重新生成 Schema，并运行 Rust CI 的生成一致性检查。Schema 校验不能替代 Host 的配置准备、能力检查或安全授权。

## Runtime 类型归属

`types::local` 定义 YAML 输入和归一化入口。旧版日志与追踪字段的迁移由 `types/local/migration.rs` 维护，CLI 迁移和配置加载共用同一转换。路由、匹配规则和索引在 `types/routing.rs`，监听 TLS 的版本、输入和预备配置在 `types/listener_tls.rs`，IP 地址族在 `types/discovery.rs`。现有 `types::agent`、`types::frontend` 和 `types::local` 的公开路径通过重导出提供这些定义。

## 扩展方式

新增协议在对应协议组件实现处理规则，通过 Host 装配和 Cargo 能力声明接入。跨协议执行使用受控契约，例如 MCP Sampling 通过模型执行契约调用模型，不绑定 LLM Runtime 内部实现。

新增安全能力优先复用既有 `SecurityControl`、`RuntimeSecurityControls`、`Authorizer`、`DynamicPdp`、`ApprovalProvider` 和 `AuditSink` 等扩展点；仅在有实际调用需要时增加接口，不建立第二套身份或策略引擎。

变更需验证正常链路、授权拒绝、跨租户访问、配置失效、取消/重试及相关持久化故障。源代码、Cargo features 和本次执行的测试结果决定实现状态，文档不替代安全回归。构建选择见[发布指南](../release/README.md)，业务使用见[配置参考](../reference/configuration-guide.md)。
