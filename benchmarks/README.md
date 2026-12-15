# ASP 性能回归

当前入口为 [Round 4](round4/README.md)，见[本轮报告](round4/report.md)。[Round 3](round3/README.md) 保留在本地标签 `bench-round3`。下方配置与复现说明保留为 Round 2 历史记录，可从本地标签 `bench-round2` 复现。

| 轮次 | 报告 | 证据 |
| --- | --- | --- |
| Round 1 原始基线 | [归档报告](round1/report.md) | [原始数据](round1/results/) |
| Round 2 专项治理 | [对照报告](round2/report.md) | [原始数据](round2/results/) |

`benchmarks/report.md` 和 `benchmarks/results/` 保留初始基线。当前脚本写入 `benchmarks/round2/`。归档是按原相对路径逐字节复制的快照，原脚本在归档内只用于查阅。需要复跑旧脚本时，请在独立的 Round 1 源码副本中恢复原来的目录层级。两轮构建都基于带有本地修改的工作树，请先核对相应 source.log。

## 一键执行

从仓库根目录运行 `./benchmarks/run_all.sh`。需要 Linux、/proc、回环 TCP、仓库 Rust 工具链、GNU binutils、libcrypto、Python 3.11+ 和 Cargo 依赖。首次交付保留本机历史二进制 `benchmarks/round2/bin/asp-round1`，并通过 Round 1 SHA256 验证后才用于补测。该文件被 Git 忽略，缺失时仍使用归档实测值并省略补测行。Full LTO 主二进制位于 `target/round2-fat/release/ai-security-platform`，ThinLTO 比较二进制另存为 `benchmarks/round2/bin/asp-thin`。

脚本会保留已有结果，重新调用 Cargo 构建与测试，允许 Cargo 复用缓存。测试不设置线程数、不过滤失败用例。复算与校验可分别执行以下命令。

```bash
(cd benchmarks/round1 && sha256sum -c ../round1.sha256)
sha256sum -c benchmarks/round2/results/SHA256SUMS
python3 benchmarks/report.py
```

`round2/diagnostics/` 包含独立诊断、预检和首次未完成运行的日志。正式五轮与性能汇总仅读取本次 results，原 MCP 复现次数另引 diagnostics/mcp-before.jsonl。恢复旧输出时，应在仓库根目录下还原 results 路径再核验校验清单。

## 持久审计运行参数

这些参数只在创建托管分段审计存储时读取，修改后需重启。未配置托管存储时不会启动分组写线程。

| 环境变量 | 默认 | 可选值 |
| --- | --- | --- |
| ASP_AUDIT_QUEUE | 256 | 1–4096，等待写入的事件数 |
| ASP_AUDIT_BATCH | 64 | 1–128，每批最多记录数 |
| ASP_AUDIT_INTERVAL_MS | 2 | 1–5，从取出首条事件算起的聚合时间上限 |
| ASP_AUDIT_BACKPRESSURE | failClosed | failClosed 对必须确认的事件在队满时立即拒绝，wait 等待入队最多 100 ms |

聚合上限不包含排队、锁等待、轮转、持久化及调度延迟。普通回调入队后返回，队满时等待槽位。强制回调等待真实落盘确认，不能在 I/O 尚未结束时推断成功。退出流程先排空连接，再关闭写队列并等待写线程结束。强制杀进程、磁盘故障、容量耗尽时不能承诺零丢失。

## 接口变化

- `security_pipeline::CapabilityBroker::issue` 返回 Result。可用 `with_capacity` 设置条目上限，`stats` 返回活跃、拒绝和回收计数。回收在访问时触发，闲置期间不运行后台任务。
- 候选阶段由静态规则拒绝时，`policyId` 记录原始规则，阶段与尝试号分别从 `details.routing.stage` 和 `details.routing.attempt` 读取。依赖旧复合字符串的消费端需迁移。
- 默认 Release 移除符号。有符号诊断版本可使用单独的目标目录和 `CARGO_PROFILE_RELEASE_STRIP=false` 构建。

## 可选的顺序敏感性复测

当原始网关二进制仍在本机时，主脚本会在长稳结束后自动执行，也可单独运行 `python3 benchmarks/recheck.py`。它比较同一个 R1 文件去符号前后和两种 R2 链接方式，4 轮交替执行，专门复核 LLM 和 SSE。结果见 [独立复测](round2/diagnostics/order/report.md)，不并入主样本。主脚本会将本次快照另存于 results/order/。

## 本次封板的补充诊断

以下观察对应 2026-12-14 08:38:52 至 08:52:48 UTC 完成的那次运行。再次执行时以新报告为准。

- [长稳逐秒记录](round2/results/soak.jsonl)中，第 134 到 135 秒 RSS 从 70.09 增至 72.86 MiB，第 222 到 223 秒从 75.20 增至 88.72 MiB。两次前后 FD 分别保持在 114 和 113。第 299 秒 RSS 为 89.49 MiB。按预定 30 至 300 秒窗口计算，斜率从 R1 的 +0.125 升至 +5.690 MiB/min。此次没有分配栈证据，不能据此确认泄漏或归因于 Broker。该路径未启用持久审计。建议先用更长的同配置对照记录分配栈和线程数。
- [先前并行测试的失败日志](round2/diagnostics/port-failure.log)还记录了 single_listener_removal_releases_port 的 AddrInUse。crates/gateway/runtime/src/proxy/gateway_tests.rs 的 lifecycle_address 在 Linux 上为三项生命周期测试分配独立回环地址，保留端口零分配和关闭后立即独占重绑检查。仅能确认隔离后五轮通过，日志无法指认具体端口占用者。
- 常规协议主测有吞吐下降组。交替顺序复测仅覆盖 16 并发 Enforce 的 LLM 和 SSE，不能外推到单并发或其他协议。
