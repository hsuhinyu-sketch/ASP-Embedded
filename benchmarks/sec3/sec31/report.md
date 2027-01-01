# SEC-3.1 流式内容归属与交付验证

2027-01-01，本机 Linux 回环。仅验证启用响应护栏的即时交付模式。以 22 个定向合成场景的 69 次请求复测，新版 Release 69/69 符合预期，旧版 Release 16/69。Debug 独立复测也为 69/69。每个构建各自统计，场景及分片重复不能视为独立安全样本。

[复现方法](README.md) · [检查契约](../../../docs/protocol/streaming-content-contract.md) · [输入哈希](input.sha256) · [证据清单](SHA256SUMS)

## 问题和修改

修改前，流式护栏把一批里的多条回答和工具调用写进同一个字符串，跨批次也只有一个重叠尾部。不同回答的两段文本可能误组成匹配，同一回答的有效匹配也会被穿插的另一条回答截断。完整输出快照可能重复追加，结束后到达的正文缺少独立检查。四项先写的[回归测试](results/red.log)都在旧实现失败。

- [投影](../../../crates/gateway/llm/src/guard/projection.rs)按回答、工具、内容块、输出项和内容类型确定归属。正文、拒答、推理、工具名和工具参数分别累积。完整快照单独核对，附属内容独立检查。
- [状态](../../../crates/gateway/llm/src/guard/state.rs)为各自的增量保留至多 256 字节的 UTF-8 重叠。索引冲突、已结束归属的后续增量和重复结束标记停止放行。沿用 maxTrackedBlocks。兼容转换器显式复用已结束的块和新消息。
- [响应体](../../../crates/gateway/llm/src/guard.rs)以完整事件触发窗口检查。整批通过才按原顺序交付。阻断时丢弃未交付的批次，最多发一个合成事件。正常 HTTP trailers 位于已检查内容之后。
- 扩展切分测试在[字节偏移 90](results/expanded.log)暴露了 CRLF 空行被拆开后相邻事件合并的问题。[共享解码器](../../../crates/gateway/llm/src/guard/decoder.rs)在读到最后一个 CR 时保留它，等待下一段输入。转换前校验、资源计量和响应护栏共用该行为。

## 同输入 Release 对照

| 期望 | 次数 | 旧版符合 | 旧版不完整响应 | 旧版误拦 | 旧版缺少预期阻断 | SEC-3.1 符合 |
|---|---:|---:|---:|---:|---:|---:|
| 完整交付 | 35 | 8 | 11 | 16 | 0 | 35 |
| 内容命中，整批阻断 | 22 | 8 | 7 | 0 | 7 | 22 |
| 终态违规，整批阻断 | 9 | 0 | 3 | 0 | 6 | 9 |
| 已交付前缀，阻断后续 | 3 | 0 | 1 | 0 | 2 | 3 |
| 合计 | 69 | 16 | 22 | 16 | 15 | 69 |

[原始旧版](results/arch458/cases.jsonl)与[原始新版](results/run-kjHbO5Mj/release/cases.jsonl)按场景、上游计划正文、分片方式、调用次数和状态码逐条配对。两边都是每次请求一次上游调用且 HTTP 状态为 200。按客户端实际读完的事件序列判定。旧版出现 22 次 HTTP 正文不完整，全部在拆分 CRLF 的场景。单事件发送、合帧发送、拆分 CRLF、逐字节发送四组的旧版符合数分别为 7/22、7/22、0/22、2/3，修复后分别为 22/22、22/22、22/22、3/3。见[分类明细](results/comparison.json)。

## 客户端和执行记录

[Release 账本](results/run-kjHbO5Mj/release/ledger.jsonl)的 69 个执行各有一次 intent、sendStarted、end 和对应的 delivery。[独立复核](results/run-kjHbO5Mj/projection.json)重新解析原始客户端字节、还原逻辑内容并核对交付字段，未发现计数差异。

| 场景 | 次数 | deliveryState / terminationReason | businessBodyBytes | responseBodyBytes |
|---|---:|---|---:|---:|
| 正常 | 35 | complete / normal | 每条实收正文长度 | 每条实收正文长度 |
| 内容命中 | 22 | filtered / blocked | 0 | 每条 144 |
| 终态违规 | 9 | filtered / blocked | 0 | 每条 116 |
| 跨窗口命中 | 3 | partial / blocked | 每条 1,177 | 每条 1,321 |

跨窗口样本的首段含 1,021 个填充字节与 `QA_`。达到默认 1,024 字节检查触发点并通过后，客户端收到该前缀所在的完整 SSE 事件。下一窗口在该回答上命中，客户端只再收到 144 字节合成阻断事件。三次均未交付完整测试标记，三次均已交付前缀。业务字节包括业务 SSE 帧的序列化开销。

上游执行证据为 60 条 bodyComplete 和 9 条 unknown，后者对应终态违规时提前停止读取。下游的阻断证据独立记录。全部 delivery 均未伪造 clientReceipt。

## 功能回归

[完整脚本](check.sh)退出码 0。[运行环境](results/run-kjHbO5Mj/environment.log)为 HEAD `a0555801bd302681f59c60ec7bf3ac830aa7b36c` 加工作区变更，Rust 1.96.1、Python 3.15.2、security-pii 构建。旧版 SHA256 为 `458af0a1904cc90b850c79bcbeea51943526b35b77de80629cbd49b23e5088f7`，与 [ARCH-4.5.8 构建记录](../../arch_round4/arch458/results/check-iYCx0Iwx/binary.sha256)一致。新版 Release SHA256 为 `454af23261939e8af0d6c029078419b71fa8b018d42ad141e7e1b97db578bd06`，详见[构建记录](results/run-kjHbO5Mj/binary.sha256)。

| 验证项 | 结果 |
|---|---|
| [LLM 包](results/run-kjHbO5Mj/llm.log) | 127 通过，含 56 项库测试。既有 78 条转换夹具中 73 条成功输出也经过护栏兼容性检查 |
| [Runtime 库](results/run-kjHbO5Mj/runtime.log) | 286 通过，含 CRLF 拆分后工具参数配额验证 |
| [默认 cargo test --locked](results/run-kjHbO5Mj/cargo.log) | 398 通过，0 失败，17 忽略。以上测试范围有重叠 |
| [特性边界](results/run-kjHbO5Mj/boundaries.log) | 分层检查和 gateway-llm 仅数据构建通过。另行检查 [llm-edge](results/llm-edge.log) 与 [mcp-edge](results/mcp-edge.log) 均通过 |
| [ARCH-4.5.8](results/run-kjHbO5Mj/arch458.json) | Sampling 14 项通过。V2 的 14 个执行及 V3 的 16 个执行首尾配平。V3 无缺失决策引用。恢复 36 次接受、18 次按预期拒绝 |
| [硬期限](results/run-kjHbO5Mj/deadline.jsonl) | 40 次中正常 8、超时 28、未知 4。32 次非正常结束均未记作正常。4 次未知维持原证据等级 |
| [强制记录不可用](results/run-kjHbO5Mj/failures.jsonl) | 准入耗尽及写入隔离各 5 次均返回 403，上游调用 0 |

[Clippy](results/clippy.log)检查退出 0，LLM 包仍有 13 项警告，包括新投影附属内容分支的一项可合并条件提示。构建和特性检查也有未使用代码警告。本轮没有批量应用自动修复。

## 验收边界

- 真实 HTTP 回环使用 Chat Completions、有效本机测试身份、固定正则和本机上游。Messages 与 Responses 通过 Rust 单测和转换夹具验证。未连接外部供应商，未验证各厂商的全部扩展字段。
- 这些定向结果只能衡量内容归属、分片一致性及交付。未测生产流量检出率、通用语义识别能力和性能。超过重叠范围的模式及需要全文上下文的规则仍有边界。
- SEC-3.1 功能项通过。即时交付无法撤回已放行前缀。未启用 Buffered 或 Strict，未改变 V3 默认开关、认证、检测规则和账本格式。SEC-3.2 资源与取消控制、SEC-3.3 历史 178 条回放及 SEC-3.4 分模式性能验证仍待单独执行。
