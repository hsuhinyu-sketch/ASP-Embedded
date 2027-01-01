# ARCH-4.5.8 授权证据、未知结果和故障回归

2027-01-01，本机 Linux 回环，HEAD `a0555801bd302681f59c60ec7bf3ac830aa7b36c` 加工作区变更。Rust 1.96.1，Python 3.15.2，网关启用 security-pii。测试使用真实网关进程和本机协议夹具。仅评估功能，未做介质适配、性能调优或发布切换。V3 仍默认关闭。

## 复现

在仓库根目录执行，需本地回环权限、Cargo 锁定依赖、Python 3 和归档夹具。首次编译 Release 需要等待链接。默认脚本构建 Debug 和 Release，已有对应二进制时可指定 `--built`。每次在 results 下新建目录。校验清单对应归档当时的输入与结果，不要求新运行的时间、请求 ID 或构建指纹恒定。

```bash
./benchmarks/arch_round4/arch458/check.sh
sha256sum -c benchmarks/arch_round4/arch458/input.sha256
sha256sum -c benchmarks/arch_round4/arch458/SHA256SUMS
```

## 一、已复现的问题和改动

### 执行结果未知时的 A2A 重试

[修复前记录](results/red-retry.jsonl)来自同一调试网关、两次额外重试、仅限本机的有状态上游。上游先创建任务或更新取消状态，再返回 HTTP 500。原逻辑在后端分类前读取方法，无法阻止自动重试。[httpproxy.rs](../../../crates/gateway/runtime/src/proxy/httpproxy.rs) 现于每次尝试后调用 [RequestType::permits_retry](../../../crates/gateway/runtime/src/a2a/mod.rs)。只对 Agent Card 和 tasks/get 保留已有 HTTP 重试策略，未知、非法、订阅、推送配置和写操作停止重发。关闭账本时同样生效。

| 场景 | 修复前单次请求到达次数 | 修复后到达次数 | 核对依据 |
|---|---:|---:|---|
| message/send 上游返回 500 | 3 | 1 | 仅新增一个任务 |
| tasks/cancel 上游返回 500 | 3 | 1 | 按方法计上游接收次数 |
| message/stream 上游报错 | 1 | 1 | 网关保持 403，保留未确认结果 |
| tasks/get 上游返回 500 | 3 | 3 | 尝试编号 0、1、2 |
| message/send 建任务后断连 | 未采集旧版 | 1 | 网关 503，V3 记 transportError |

[修复后同构建类型对照](results/dev-UGirtRgH/retry-lost.jsonl)及[正式回归](results/check-iYCx0Iwx/retry.jsonl)均分账本关闭和 V3 开启两组。表中次数按每组单次调用计算，不含初始化。读到完整错误正文只算传输层 bodyComplete。未知远端副作用不推断为失败或已回滚。网关未自动重试不能保证调用方主动重发时的全局幂等。

### 动作授权与任务回执

[旧记录复核失败](results/old-rule.log)中，tools/call 的动作规则被预算认领的 execution-invocation 事件覆盖。[execution_budget.rs](../../../crates/gateway/runtime/src/execution_budget.rs) 的 audit_budget、audit_policy 保留时间线和审计写入，停止将操作事件送入动作授权观察器。[correlation.rs](../../../crates/gateway/runtime/src/execution_journal/correlation.rs) 将会话引用与动作引用分开保存，校验主体一致。同一请求允许 32 个不同动作键，同键可更新。超过容量后不再为该请求放行需要记账的新尝试。该上限及跨主体隔离有单测。

[首版改动的反例](results/dev-UGirtRgH/mcp.log)显示，若只允许 mcpTask 记录 taskAccepted，V2 的普通 mcp 受理会失去终态。[Progress::finish 和 resolve](../../../crates/gateway/runtime/src/execution_journal/lifecycle.rs) 现保留 V2 受理，只有绑定任务的已发送 mcpTask 受理后可以追加回执。非 MCP 新尝试不能占用受理状态。相同初始终态不能写第二次。独立的 [MCP 回归](results/check-iYCx0Iwx/mcp.jsonl)核对任务受理与丢失工具响应，每组 echo 和 commit 的上游副作用分别仅一次。

### 调试网关 Sampling 异常退出

[早期失败](results/dev-UGirtRgH/sampling.log)表现为服务返回 200，但任务没有模型回答。补充客户端同时断言生成内容、模型请求数、最终 sampled 结果和进程退出码，时限沿用 reverse.timeoutSeconds=3。每组独立启动进程。

| 组合 | 账本关闭 | V3 开启 |
|---|---|---|
| [修复前 Debug](results/sampling-debug.jsonl) | 无模型请求，进程 -6 | 无模型请求，进程 -6 |
| [同一 Debug 临时设置 4 MiB 线程栈](results/debug-stack-control.jsonl) | 一次生成和回答，退出 0 | 一次生成和回答，退出 0 |
| [修复后 Debug，无环境覆盖](results/debug-fixed-zd9tYPPy/sampling.jsonl) | 一次生成和回答，退出 0 | 一次生成和回答，退出 0 |
| [Release，无环境覆盖](results/check-iYCx0Iwx/sampling-release.jsonl) | 一次生成和回答，退出 0 | 一次生成和回答，退出 0 |

[补采日志](results/debug-diagnostic.jsonl)在 V3 进程明确记录 agentgateway-0 栈溢出。另一次账本关闭进程退出 -11，没有同等错误文本，不能单凭退出码判定该次的崩溃位置。MCP 响应流内的 Sampling 会再次进入本机 HTTP 代理。[new_data_plane_pool](../../../crates/gateway/runtime/src/app.rs) 只在 debug_assertions、gateway-mcp、gateway-llm 同时启用时，为数据面 Tokio 运行时设置 4 MiB 线程栈下限，保留更大的 RUST_MIN_STACK。该调整增加此构建的线程栈地址空间预留。未改变嵌套调用的取消关系、超时、认证或策略。未证明任意嵌套深度下均有足够栈空间。

## 二、功能对账

[初次 Release 全流程](results/check-zKM4tUxi/summary.json)通过后，又补入调试栈修复、两种构建的进程退出断言和 Sampling 专项。最终结果使用 [check-iYCx0Iwx](results/check-iYCx0Iwx/) 的单次完整运行。以下各表为不同用例组，分母不可相加。

| [六份物理流](results/check-iYCx0Iwx/summary.json) | 意图 / 发送标记 / 初始终态 | 授权和结果边界 |
|---|---:|---|
| V2 single | 8 / 8 / 8 | 单目标、输出被拒、丢失响应、LLM 直达及重试 |
| V2 multi | 6 / 6 / 6 | 扇出两目标，含单分支 RPC 错误 |
| V3 Agent | 3 / 3 / 3 | 发送、查询、取消均关联 agentInvoke |
| V3 Retrieval | 2 / 2 / 2 | 嵌入和查询均关联 knowledgeRetrieve，输入为逻辑查询摘要 |
| V3 Lifecycle | 4 / 4 / 4 | 初始化、通知、GET、DELETE 仅会话授权，后两种无正文 |
| V3 Sampling | 7 / 7 / 7 | 尝试 4 受理、5 取结果、6 模型调用、7 反向回答，回执引用 4 |

- [V3 逐次授权](results/check-iYCx0Iwx/authorizations.json)按请求 ID 关联[网关审计日志提取结果和上游计数](results/check-iYCx0Iwx/v3/summary.json)。16 次中 10 次有动作规则、10 次有会话规则，两者重叠 4 次。6 次仅会话，0 次两者都缺失。tools/call 校验动作 echo、会话 sessions、独立预算摘要和审计认领记录。V2 为兼容模式，保留 3 条无动作引用的初始化尝试。未把 V3 覆盖率套用到 V2。
- [任务原始记录](results/check-iYCx0Iwx/v3/Sampling.jsonl)保留原 taskAccepted 和一次 completed 补记。sendStarted 代表本地适配器交接，不能据此认定对端收到。未证明任意第三方事务提交，也没有跨进程恢复任务会话。
- [新增异常组](results/check-iYCx0Iwx/rejections.jsonl)包含重复 end、非 MCP 受理、错误初始引用、未受理补记和无效摘要，共 5 次。另有[旧顺序检查](results/check-iYCx0Iwx/order.json)的 3 次异常和[交付一致性检查](results/check-iYCx0Iwx/reopen.jsonl)的 10 次异常。18 次均拒绝且原文件未变。36 次合法回读均保持原字节，含重用的历史文件，按执行次数计数。
- [账本失败观测](results/check-iYCx0Iwx/failures.jsonl)在临时副本执行。容量不足 5/5 返回 403，上游 0，admission_exhausted 增加 5。独立实例先成功调用一次，再将本机临时账本改名。故障后 5/5 返回 403，上游 0，writer_quarantined 增加 1，unavailable 增加 5。两组故障前后文件摘要一致。三类原因各产生一次结构化告警。未用写线程隔离次数替代失败请求数。
- [指标实现](../../../crates/gateway/runtime/src/execution_journal/failures.rs)与[注册位置](../../../crates/gateway/runtime/src/telemetry/metrics.rs)采用固定原因标签。每个原因每 60 秒最多一条汇总告警，计数仍逐次更新。注册取决于是否开启账本和现有指标过滤配置。未用真实进程分别压满命令队列、授权引用表或追加对账空间，不将其计入上述 10 次拒绝。

### 交付与硬期限

[逐次原始记录](results/check-iYCx0Iwx/deadline.jsonl)和[交付汇总](results/check-iYCx0Iwx/delivery.json)显示，40 次试验上游每次只收到一个请求。正常释放 8/8 成功，32 次持续等待中 27 次有明确 timeout，5 次恢复后只能记 unknown，0 次误记为正常完成，0 次 panic。[上一次独立运行](results/check-zKM4tUxi/delivery.json)的对应计数为 8、25、7。未知结果保留在分母中，不归入已确认超时。

完整阻断的业务正文为 0 B，HTTP 响应体 98 B。完整错误页的业务正文为 0 B，响应体 216 B。主动断连保留 partial / cancelled，优雅排空为 complete / normal。以上为本地观察，未合成客户端回执。

## 三、验收与保留项

**ARCH-4.5.8 功能回归通过。** [最终脚本](check.sh)从头运行退出 0。[独立复算](review.py)读取同一次运行的日志和 JSONL，见[结果](results/check-iYCx0Iwx/review.json)及[二进制指纹](results/check-iYCx0Iwx/binary.sha256)。[源码、夹具及历史校验结果](results/validation.log)包含 63 项输入和 ARCH-4.5.3 至 4.5.7 的 1,142 条归档校验记录。

| 验证 | 实际结果 |
|---|---|
| [默认并行 cargo test --locked](results/check-iYCx0Iwx/cargo.log) | 397 通过，0 失败，17 忽略 |
| [Runtime 库](results/check-iYCx0Iwx/runtime.log) | 285 通过，0 失败，0 忽略，单独运行，与上行有重叠 |
| Sampling 原始测试 | [Debug](results/debug-fixed-zd9tYPPy/sampling-profile.log) 和 [Release](results/check-iYCx0Iwx/sampling-profile.log) 各 14/14，通过取消、配置撤销、丢失响应、超时和审计故障等路径 |
| 按功能编译 | [llm-edge](results/llm-edge-final.log) 和 [mcp-edge](results/mcp-edge-final.log) 各自使用 --no-default-features，另启 security-pii,tls-aws-lc，cargo check 通过，有警告 |
| [模块边界](results/check-iYCx0Iwx/boundaries.log) | 通过，未调整原有验收阈值 |

本轮未改 JWT、Policy 匹配、令牌、协议解析或冻结语料。测试未覆盖外部事务的恰好一次提交、客户端真实收包、多实例共享状态、断电、Android 和极端长时运行。性能结论继续沿用 [ARCH-4.5.6 的 HOLD](../arch456/report.md)。本机复算不代替独立维护者签署。下一项为 [SEC-3.1](../../../docs/protocol/security-governance-plan.md) 的流式检查单元与跨帧投影，未启用新交付模式。
