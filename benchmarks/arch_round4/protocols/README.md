# ARCH-4.3 跨协议执行记录

在仓库根运行 `./benchmarks/arch_round4/protocols/run.sh`。需要 Linux、Rust 锁定依赖与缓存、Python 3、本地回环和历史对照二进制。脚本先核对 ARCH-4.2B 归档及其二进制清单，缺少对照物时停止。历史构建来自未提交工作区，单凭 HEAD 不能还原。新运行使用独立目录。原始摘要相对仓库根校验。

## 运行与回退

- 默认关闭。V2 继续使用 `ASP_EXECUTION_JOURNAL`。V3 设置 `ASP_EXECUTION_JOURNAL_V3` 为服务账户私有目录下全新的绝对文件路径，目录权限 0700。两变量互斥。旧二进制不认识新变量，切换前核对版本并停流。不同版本不共用文件，启动时校验版本头。
- 本地单写，64 MiB，仍采用 1024 个未收尾尝试、1024 个未交付请求和每项 256 B 尾部预留。准入同步等待持久化，终态写失败须检查服务告警与未决记录。单条超过上限时拒绝准入。不得长期无人值守开启。
- 需要停机归档时，停止流量与自动重启，等待排空并停进程。保全原文件、配置版本、对应审计与摘要，按文件摘要及尝试编号核账。旧版 rotate.py 不支持 V3。未结项人工确认前不可自动删除、重放或跨版本覆盖。回退使用独立旧文件，禁止把 V3 表头改写为 V2。

## 证据解释

| 入口 | V3 记录 | 允许作出的判断 |
|---|---|---|
| MCP 初始化、发现 | mcp / rpcResult | 观察到 RPC 结果。初始化可只有会话级授权 |
| MCP 通知、反向回答、DELETE | mcpNotification、mcpReverse、mcpDelete / adapterReturned | 适配器正常返回。无独立业务回执，不能推断对端已处理或清理 |
| MCP GET | mcpGet / streamOpened | 适配器返回流。客户端断开对应独立交付状态 |
| MCP 任务 | mcpTask / taskAccepted、rpcResult | 分别记录任务受理和后续结果查询。受理不证明异步工作成功 |
| 托管 Sampling | sampling / bodyComplete | 嵌套模型响应体读完。反向回答另记一笔，父引用对应发起采样的 MCP 逻辑请求 |
| A2A 消息与任务 | a2a / bodyComplete | HTTP 传输完成。任务成功、取消或失败仍需协议状态。仅覆盖受保护的 RPC，卡片、本地恢复等不作为这类发送 |
| RAG 外部检索 | ragEmbedding、ragQuery / retrieved | 分别获得非空向量、解析并校验检索结果。不能推断上下文已交付。导入和删除不计入查询 |

每次发送前先写 intent。发送前退出记 notSent，进入适配器后取消或无法确认时保留 unknown 或传输错误。未闭合尝试按 recoveredUnknown 恢复，未闭合交付补 unknown。任何传输错误均不能推断业务回滚。没有自动重放。一次适配器调用可能包含内部连接管理，记录粒度不下探到 TCP 包。

`binding.decision` 按受信请求 ID 及主体、动作、资源匹配，`sessionDecision` 另存该请求同主体的会话决策。它们仅作追踪，不参与授权。输入与目标摘要不可用于还原请求或证明远端执行。父引用可指向逻辑分组，没有独立发送时不会凭空产生父尝试。delivery 由网关响应体观察点产生，不能证明客户端实际读取。摘要仍可能关联低熵输入，按敏感数据管理。

## 复核

对每次完整运行执行 `python3 -B benchmarks/arch_round4/protocols/reconcile.py <本次结果目录>`，核对意图、终态、交付、Mock 接收数及各级决策与审计日志的动作、Allow、策略 ID。日志由同一网关产生，独立上游计数用于核实调用数。不同动作、会话决策不能互相替代。性能门禁依据预登记预算独立报告，脚本正常退出仅代表流程运行成功。

端口异常诊断可执行 `benchmarks/arch_round4/protocols/listener.sh <workspace-5.log>`，需要日志指向的原测试二进制。它仅复测指定用例，不能代替默认并行复跑。忽略项详见 ignored.txt。
