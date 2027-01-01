# ARCH-4.5.3 执行证据链复核

2026-12-30，Linux 本机回环，HEAD a0555801bd302681f59c60ec7bf3ac830aa7b36c 加工作区变更。带 security-pii 的 Release 一键流程退出 0。R03 在下列可验证范围通过，ARCH-4 整体仍为 HOLD。默认未启用 V3。

[复现说明](README.md) · [候选指纹](results/replay-axl8QQqP/binary.sha256) · [物理流统计](results/replay-axl8QQqP/summary.json) · [旧字段对照](results/replay-axl8QQqP/delivery.json) · [回读与异常顺序](results/replay-axl8QQqP/reopen.json)

## 真实 Release

| 物理账本 | 意图 / 发送标记 / 初始终态 | 旧版有摘要 | 本轮有摘要 | 追加对账 |
|---|---:|---:|---:|---:|
| V2 single | 8 / 8 / 8 | 8 | 8 | 0 |
| V2 multi | 6 / 6 / 6 | 6 | 6 | 0 |
| V3 A2A | 3 / 3 / 3 | 0 | 3 | 0 |
| V3 Lifecycle | 4 / 4 / 4 | 1 | 2 | 0 |
| V3 Retrieval | 2 / 2 / 2 | 2 | 2 | 0 |
| V3 Sampling | 7 / 7 / 7 | 5 | 7 | 1 |

V2 包含会话初始化等 4 笔辅助尝试，7 个具名场景有 10 次独立 Mock 计数。V3 有 16 次独立对照。30 笔账本均各有一次 sendStarted 和一次 end。V3 原 8/16 有摘要，现 14/16。新增 3 条 A2A 正文、2 条通知、1 条反向响应。GET 和 DELETE 各 1 笔明确无正文。RAG 两条均为逻辑查询摘要。未将 14/14 适用输入描述为所有协议最终线上字节覆盖率。

[Sampling 原始流](results/replay-axl8QQqP/v3/Sampling.jsonl)中尝试 4 受理，尝试 5 读取结果，6 调用模型，7 回答反向请求。原始 taskAccepted 保留，追加一条 initialEndId=4 的 completed 回执。此处只确认已校验的 MCP 任务结果。无法据此断言外部事务提交、迟到回执普遍可用或进程重启后能恢复会话。其余没有可信绑定的未知结果仍不补判、不重发。

[硬期限客户端](results/replay-axl8QQqP/deadline.jsonl)独立 40 次，8/8 正常，32 次持续等待中 25 次明确 timeout、7 次恢复 unknown、0 次误报完成。原阻断正文 98 B、业务 0 B。完整 HTTP 错误页继续保留旧 state，业务判断按 deliveryState。旧断言读取兼容投影，新增物理流与旧断言分别检查。12 份新旧闭合账本在私有副本中回读均未变化。重复发送、缺少发送却记录成功、重复对账三份合成异常账本全部被拒绝且原字节保留。

## 实现与限制

- execution_journal.rs 和 execution_journal/lifecycle.rs 增加 writer 确认、保留空间、回放顺序及任务回执索引。初始终态由文件内唯一 end.id 标识。每笔增加一次同步等待，可能参与组提交。发送标记在适配器交接前持久化，确认后仍会复查时效，不能证明网络实际发包。对账只占用未预留空间。
- proxy/route_dispatch.rs、proxy/httpproxy.rs、rag.rs、mcp/upstream/mod.rs 和 mcp/tasks.rs 接入。未改认证、规则、令牌及冻结样本。tests/protocol/check_boundaries.py 跟踪 ready_for，补充摘要先于 ready 及交接前后时效检查。老应用严格拒绝新事件，回退时要归档并换文件。
- [样本文件体积](results/size.json)按六个原始 JSONL 含文件头直接求和。V2 从 16,346 B 增至 17,354 B，V3 从 20,592 B 增至 22,188 B。有限样本未测吞吐尾延迟、64 MiB 物理耗尽及长期未决索引成本，留给 ARCH-4.5.4。

## 工程验证及失败记录

[最终默认并行](results/cargo-final.log) 388 通过、0 失败、17 忽略。[账本专项](results/unit-final.log) 23/23 通过。两套 edge 配置 cargo check 通过，有警告，包括未启用 A2A 时 ready_for 的可变参数警告。格式、文档与架构检查通过。初次类型检查及 7 KiB future 体积断言失败保留原日志，调整到已有装箱阶段后验证通过，未更改阈值。

调试预检 replay-KNiYNxmB 在 Sampling 未收到回答。补充诊断首次因目录权限被拒，换私有目录后[调试版](results/debug-private.log)在该次约 6.32 s 内没有模型请求和回答。[上轮 Release](results/prior-sampling.log)和[本轮 Release](results/current-sampling.log)在相同时限下各完成一次模型调用和一次回答。单次诊断无法确认调试版原因，未将调试失败纳入 Release 成功样本。没有更改超时阈值。
