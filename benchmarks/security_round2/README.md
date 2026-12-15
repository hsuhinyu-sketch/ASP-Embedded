# Security Round 2 · 配额与分级准入

在仓库根目录执行 `./benchmarks/security_round2/run_security_bench.sh`。环境与 Security Round 1 一致，需要 Linux、Rust 工具链、Python 3.10+、OpenSSL、GNU 工具及本机回环端口。脚本核验原基线，构建 Release，运行 5 轮默认并行工作区测试、两组容量回归及 L4 对照，再生成报告和 SHA256 清单。重跑时已有结果移入本目录忽略的 archive.*。diagnostics 内为开发阶段预检，正式采样仅使用 results。

## 配置与语义

- 网关托管审计启动时读取 ASP_AUDIT_RESERVE_PERCENT，未指定时为 15，允许整数 1–40。预留量为总分段限额乘百分比后向上取整。配额配置不改变磁盘格式。重启后按当前配置和已有段重新判断剩余量。常规准入被挡后，运行中的写入器会保持关闭，直至回收已过保留期的关闭段。没有过期段时不会覆盖证据。
- 强确认仍通过原 requiredAudit 机制约束所配置的 actionTypes。常规允许事件不能消耗安全区。拒止、已派发路由、后续路由与输出检查可以继续写入。优先级只决定预留空间的使用权，队列仍保持原有顺序，不抢占队列或绕过 sync_data。预留字节不能保证任意并发、任意事件尺寸下的所有在途请求都能完成收尾。
- capacity.admissionBlocks 按被挡的普通记录计数，不能解释为 HTTP 拒绝数。capacity.priorityOverflows 统计容量不足的优先记录，requiredDenialOverflows 统计其中强审计不可用的主拒绝。计数器进程内累积，优先溢出首次告警、随后间隔至少 5 秒。优雅排空日志保留最终值。I/O 故障隔离和队列拒绝沿用既有路径。
- 标准组不改变 SEC1 主体长度。极限组仅调整临近分段边界的合成身份长度以减少不可用尾隙。全部请求使用有效的临时身份。requests.jsonl 记录实际后缀长度、响应、耗时和 Mock 执行增量。layout.jsonl 记录分段大小，*.audit.gz 是顺序拼接的原始 JSONL，*.control.jsonl 为控制日志。以实际字节数报告占用率。
- L4 复用 SEC1 的 perf.process(kind, True) 和 Rust 负载程序，两侧都开启严格 JWT、用户及租户要求、50 条未命中资源规则、强审计和相应的输出检查或 MCP 参数检查。两个区组反转进程启动顺序和首轮测量顺序。每组每协议每版本新建独立进程和审计库。perf.jsonl.gz 每行一阶段，rows 为状态、总耗时 ns、首内容 ns、成功标记。按全响应时间计算 Δ。远端审批、外部 Broker 不计入本地吞吐。未指定正式非劣效界值，报告展示实测差异和描述性波动区间。
- 基线优先读取已锁存的 SEC1 裸二进制并验证其 SHA256。缺失时从本地标签独立重建并记录 rebuild-sec1.log，重建不保证字节相同。bin 及测试临时目录不纳入版本管理。源码工作区差异见 results/storage.patch。

从仓库根目录运行 `python3 -B benchmarks/security_round2/report.py` 重算结果。使用 `sha256sum -c benchmarks/security_round2/SHA256SUMS` 校验归档。使用 `sha256sum -c benchmarks/security_round2/results/{source,binaries}.sha256` 校验本地引用的源码和可执行文件。
