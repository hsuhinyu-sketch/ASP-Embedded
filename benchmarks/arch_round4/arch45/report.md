# ARCH-4.5.1 / 4.5.2 交付计量与硬期限回归

2026-12-29，Linux 回环。HEAD a0555801bd302681f59c60ec7bf3ac830aa7b36c 加工作区变更。仅本轮 P0 的本地 Body 契约回归通过，ARCH-4 整体继续 HOLD。未改鉴权、策略、令牌、协议解析、默认开关、历史语料或探针。未复测 R03、R04。

[复现说明](README.md) · [最终判定明细](results/replay-EBFAMOtc/summary.json) · [逐次观测](results/replay-EBFAMOtc/deadline.jsonl) · [候选指纹](results/replay-EBFAMOtc/binary.sha256)

## 实现与证据

- execution_journal/correlation.rs 在返回 HTTP 数据帧时计量，正文 EOS 或错误锁定终态，未完成即释放只记录已观察前缀。guard.rs 在合成拒止帧之前通知响应观察者，LLM 缓冲替换及已有输出控制信号分别标记。未检查或匹配拒止文案。
- platform/core/src/drain.rs 在强制唤醒之前发布原因。proxy/gateway.rs 按监听器向连接传递，proxy/httpproxy.rs 记录请求预算及代理错误。正常排空不发布超时。未改变调度期限。
- execution_journal.rs 保留严格反序列化及旧记录缺省值，新增 delivery 单条上限含换行 384 B，end 256 B。64 MiB 文件可接纳数会随记录变长下降，未重测极限容量。V3 仍需显式开启。旧程序不能直接追加扩展格式。
- 仅测量 Body 向 HTTP 栈交出的数据字节。无 TCP 写入完成或客户端收讫证据，不写 clientReceipt。本地 EOS 后发生的客户端断开不可由该层推断。

| 用例 | 结果 | 证据范围 |
|---|---|---|
| 正常非流式 | 业务与响应字节一致 | V2 模型与重试原断言 |
| 正常 SSE | 两段均交付，业务字节等于回应总量 | 实际 GuardedSseBody 单测 |
| 全阻断 | HTTP 200，业务 0 B，响应 98 B，filtered / blocked | V2 原 filtered，另测 SSE 首窗 |
| 前缀后阻断 | 仅计量安全前缀，拒止帧只计入响应，partial / blocked | 实际 GuardedSseBody 单测 |
| 错误响应 | HTTP 500 业务 0 B，响应 216 B，notObserved / errorResponse | V2 lost 及 503 单测 |
| 客户端断开 | 184 B，partial / cancelled | 恢复探针，cancelled 仅指本地丢弃 |
| 500 ms 硬期限 | 原恢复用例约 505 ms，notObserved / timeout | 恢复探针及独立客户端 |
| 优雅排空 | 176 B，complete / normal | 恢复探针 |

最终脚本退出 0。独立客户端 8/8 正常，32 次持续等待均无业务成功或误报完成。23 次明确 timeout，另 9 次重启时只有 unknown，无法确认这 9 次的本地终止原因。第 19 条（i=18）实际出现 HTTP 503、91 B 错误正文，账本为业务 0 B、响应 91 B、notObserved / timeout。该观测与上次 RemoteDisconnected 的客户端表现不同。不能以有限样本保证所有时序均已覆盖。

兼容性保留完整 HTTP 错误页的旧 state=complete，业务交付须读 deliveryState。旧复核器按 HTTP 状态和旧 state 过滤时仍会标记 V2 lost，不能据此声明原整体验收通过。超时、取消和传输错误不走该兼容分支。

## 验证过程

- [最终默认并行](results/cargo-final.log) 384 通过、0 失败、17 忽略。[账本单测](results/replay-EBFAMOtc/unit.log) 19 项通过，含新增 12 项。[LLM 组件](results/llm.log) 43 项通过。两种 edge 配置 cargo check 通过，有警告。格式、架构边界及文档检查通过。
- 沙箱禁用套接字时首次默认测试 22 项失败，保留 cargo.log。允许回环后首版 383 项通过，最终版见上。replay-aPd7F6Mc 是停止的重复构建，无复测结论。
- 首版 replay-pihkB44N 未通过旧 V2 lost 断言，另跑的独立客户端 8 正常、24 超时、8 未知。保留原数据。修订兼容字段后完整重跑，所有最终指标仅来自 replay-EBFAMOtc 及上述专项日志。
