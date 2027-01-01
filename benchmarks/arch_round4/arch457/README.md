# ARCH-4.5.7 · 交付事件写入与恢复一致性

本轮按功能优先的[治理顺序](../../../docs/protocol/security-governance-plan.md)处理 ARCH-4.5.1 / 4.5.2 的交付证据。没有变更运行模式、调度、持久化确认、配额或协议授权。验证对象为本机 debug 网关，不含性能或发布结论。

## 重现

仓库根目录执行，需 Rust 锁定依赖、Python 3、历史协议样本和本机回环权限。

~~~bash
d=benchmarks/arch_round4/arch457
sha256sum --quiet -c "$d/SHA256SUMS" "$d/input.sha256"
"$d/check.sh"
~~~

脚本运行 Runtime 库测试、构建带 security-pii 的本地网关，在独立目录验证新旧 V2、V3 账本，再执行 V2、恢复、硬期限和交付对账夹具。每次新建 results/check-*，不覆盖归档。--built 跳过单测和构建。历史输入保持只读。若重新生成二进制，哈希记录在新目录。

## 缺陷与修复

旧 Ledger::open_version 只按 requestId 消除待交付标记。正文计数、兼容投影和终止原因互相矛盾时仍可被接受。旧 Ledger::delivery 同样能写入完全拒止却带业务字节的记录。[两项修复前失败](results/red.log)均来自临时文件单测。

[Ledger](../../../crates/gateway/runtime/src/execution_journal.rs) 的写入与扫描现共用 Delivery::validate。新格式要求四个扩展字段成组出现，bodyBytes 与业务计数一致，业务字节不超过响应字节。正常结束要求完整交付且字节相等。已放行业务前缀再被阻断记 partial，完全阻断记 filtered。完整错误页保留旧 state=complete，同时要求 deliveryState=notObserved，业务字节为零。强制终止与阻断同时出现时保留相应状态。

写入先校验，再追加并消除待交付标记。扫描遇到冲突返回 InvalidData，在恢复补记之前停止。[新增测试](../../../crates/gateway/runtime/src/execution_journal/delivery_tests.rs)涵盖两种版本、每版 15 组冲突和 11 组合法边界，另验证无效提交不消耗合法收尾的机会。

**兼容边界**：四项扩展字段都缺失或都为 null 时仍按旧记录或紧凑恢复记录读取。旧记录的 bodyBytes 不推算为业务字节，历史内容不改写。该检查验证字段间语义一致性，不能证明文件来源真实性，不能证明套接字写出或客户端收齐。实际冲突文件会阻止网关打开账本，需保留原件单独复核，不应手工更改历史字段或删掉文件绕过检查。

## 2026-12-31 功能结果

[完整运行](results/check-36JnNESO/)退出 0。[Runtime 单测](results/check-36JnNESO/runtime.log) 280/280（账本 27 项）。[启动对照](results/check-36JnNESO/reopen.jsonl)四批 24 份原始历史样本可读，10 份单字段矛盾样本均被拒止，所有副本原字节保持不变。[交付回归](results/check-36JnNESO/delivery.json)核对七个 V2 场景及恢复路径，完全过滤业务 0 B、响应 98 B，错误页业务 0 B、响应 216 B。断连记录 partial / cancelled，排空记录 complete / normal。40 次期限对照中，8 次正常释放，32 次异常未误记完成，其中 8 次明确 timeout、24 次恢复 unknown。unknown 不能解释为超时证据。

[首次沙箱测试](results/runtime.log)出现 21 个权限错误及一次等待超时。允许本机回环后原样重跑 [280 项通过](results/runtime-loopback.log)，完整运行再通过。[独立分步回归](results/check-oB6oBNQv/delivery.json)出现 7 次明确 timeout、25 次 unknown，同样未误记完成。[架构边界检查](results/boundaries.log)通过。未执行全 Workspace 测试、Release 验收、性能或存储环境对照。
