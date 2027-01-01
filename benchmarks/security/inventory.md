# ASP 安全能力矩阵

基线为 a0555801bd302681f59c60ec7bf3ac830aa7b36c。路径相对 crates/。评测仅开启仓库已有特性与内置规则，不添加数据集派生正则。下表区分编译支持与本次实际配置。

|检查点|源码位置|契约与限制|
|---|---|---|
|模型请求出口|security/pii/src/config.rs policy、native.rs NativeDetector::detect，gateway/runtime/src/llm/pii.rs inspect / record|可选 security-pii 的 native 默认实体为 EMAIL_ADDRESS、PHONE_NUMBER、IP_ADDRESS。可配自定义正则或 Presidio，本次未启用。PiiInspection 记录实体计数、modified 和 failure，policy_id 为空。|
|LLM 消息和普通响应|gateway/runtime/src/llm/policy/mod.rs apply_prompt_guard_regex、Builtin，llm/policy/pii/mod.rs 和 phone_recognizer.rs|内置五类 SSN、银行卡、电话、邮箱、加拿大 SIN，按声明顺序处理。银行卡由模式识别，无 Luhn 判定。无本轮专用姓名、身份证校验位、车牌、VIN 或密钥分类。输出未经过模型请求 native 检测器。|
|流式响应|gateway/llm/src/guard.rs GuardedSseBody::poll_frame，gateway/runtime/src/llm/policy/mod.rs evaluate_streaming_response_window|默认阈值 1024 字节、重叠 256 字节。无法原位改写的 mask 请求以流内阻断处理。HTTP 200 不足以判定放行。|
|直接提示词|gateway/runtime/src/llm/policy/mod.rs、azure_content_safety.rs send_detect_jailbreak_for_request|支持配置正则、外部服务等。本机未加载语义分类器，无默认通用提示词分类。|
|间接指令|security/rag/src/context.rs inspect、indirect_instruction_rule，gateway/runtime/src/rag.rs TracingContextAudit|默认 legacy 六个字面信号，另有 contextual 与自定义列表。Enforce 移除命中块。按 details.findings[].ruleId 与 chunkId 交叉核对。标签脱敏与实体脱敏分离。|
|认证与策略|gateway/runtime/src/http/jwt.rs Provider::from_jwks、Jwt::validate_claims，security/policy/src/lib.rs select，security/pipeline/src/pipeline.rs RequiredToolArguments::check、authorize_tool|严格 JWT，存在时检查 nbf，默认 60 秒容差。显式 deny 优先，无命中默认拒绝。支持主体、资源、动作属性、工具必填字段与审批。没有内置通用角色或 OAuth scope 选择器。|
|Capability|security/pipeline/src/lib.rs CapabilityBroker::issue、consume，security/capability-broker/src/lib.rs，gateway/runtime/src/mcp/security.rs authorize_tool|内置代理有容量、过期、绑定与消费机制。独立 Broker 和受保护工具消费端不等于普通网关路由。本次正常链路的远程审批与 Broker 使用本地 TLS 夹具。|
|协议|gateway/runtime/src/mcp/security.rs authorize_request、a2a/objects.rs authorize_request、gateway/rag/src/http.rs query_corpus|MCP 工具授权与普通参数脱敏不同。A2A 以对象可见性判断。RAG 以已验证身份过滤 ACL，授权检索原文与后续受控模型出口分别检查。|
|强审计|security/integration-runtime/src/required_audit.rs acknowledge，gateway/runtime/src/security_events/group_commit.rs priority、commit，security/audit/src/rotating.rs append_group / append_inner|强确认失败时关闭准入。默认 15% 预留，优先事件可继续写入，sync_data 后确认。仅对已配置动作生效。|

本轮没有接入真实模型、商用云内容审核或实际下游业务系统。未运行凭证篡改、越权利用、重放竞态、编码规避及协议漏洞探测。未运行项无统计分母。源码证据不能代替这些实测。
