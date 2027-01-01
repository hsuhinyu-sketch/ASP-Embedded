# ARCH-4.2B 执行账本试验

从仓库根目录运行。需要 Linux、本地回环、Python 3、libcrypto、Rust、GNU 工具、ARCH-4.2 的 target/arch4/gateway 以及原有 ARCH-1 负载客户端和 ARCH-3 参照二进制。保留 ARCH-4.2 原文件，使用独立的 target/arch4b/gateway。编译沿用已有 release 缓存。网关显式配置四个 worker。每次运行单独创建目录，脚本以返回码检查采集和基础断言，数值门禁还需检查统计结果。

```bash
d=benchmarks/arch_round4/closure
./"$d"/run.sh
python3 -B "$d"/ops/test_rotate.py
python3 -B "$d"/ops/queue.py "$(mktemp -d)/diagnostic"
```

预诊断使用 `measure.py <新目录> old-off old-on` 后接 `stats.py <该目录>`。预诊断在开发前执行，未采集每轮文件计数。正式复测的 measure.py 增加了对启用路径的停机文件对账。各模式设独立 Mock，AB/BA 交替，采样边界与配对公式见 [预算](budget.md)。原始压测样本在 pairs.jsonl.gz，摘要字段依次是成功 QPS、ΔP50 µs、ΔP99 µs、采样峰值 RSS MiB。change 是按对计算的前三项变化率中位数。SSE 取完整响应耗时。ops/queue.py 单独启用调试日志，记录每批取出命令时的最大排队时长及批写入耗时，分位数以批为单位，不能等同于逐请求开销。无故障写入时每批只做一次 sync_data，首次创建另同步目录。

## 运行时语义

- 仅设置 ASP_EXECUTION_JOURNAL 时启用。原授权链和原审计必需确认点继续运行。V2 首次创建独立文件，父目录 0700。旧 V1 不混写、不自动补造字段。V1 先用对应版本核清未结操作。
- 受保护的模型路由和 MCP 请求在意图刷盘后继续复核。按主体、动作和资源摘要关联当前内部请求最近一次匹配的原始授权决策，排除路由观察。支持 ModelInvoke、ToolInvoke、ToolList。多套策略同时存在时该引用不能替代完整审计时间线。每请求最多 32 个匹配键，缺失时保留空引用。配置绑定取当前路由或 MCP 首套配置，不能推断所有继承配置。审批、预算和凭证只在已有来源时保留引用。摘要用于关联，不构成验签或匿名化保证。
- 模型输入摘要取提供方编码后的正文，MCP 摘要取进入适配器时的请求对象，均不含额外的传输层包装。缺少编码路径时留空。外部结果区分协议返回、工具错误、任务受理、取消后未知、HTTP 正文结束和传输异常。不能将 HTTP 200 或工具返回解释为外部事务提交。
- 交付是最终 HTTP Body 在网关交给本机 HTTP 栈的观测，按 requestId 聚合。bodyBytes 包含错误信封和 SSE 帧，不含 HTTP 头。complete 表示 HTTP 正文结束，即使返回的是错误页。filtered 表示 OutputControl 拒绝，字节可能包含替代错误消息或已发前缀，不能据此声称敏感前缀零泄露。partial 表示有字节后中止，notObserved 表示未观测到字节且未正常完成。恢复时不能确认的交付记 unknown。脱离该 HTTP 请求的操作不强推交付结果。未实现跨进程业务幂等、所有策略类型的过滤归因及用户端接收确认。
- 写入线程按现成队列最多合并 64 项，不附加等待。准入队列已满时拒绝，收尾等待排队。每个调用者都等待确认。写入失败时退出写入线程、取消未确认应答并拒绝后续准入。硬盘永久卡住仍可能阻塞。队列为 3072 项，请求关联表上限 4096，启用时 HTTP 入口超限会拒绝。不同协议的异步活动与任务不自动重放。

## 停机轮转

先停止新流量，排空，停止服务及其自动重启。执行 `python3 -B benchmarks/arch_round4/closure/ops/rotate.py /绝对路径/账本` 只检查。确认对应原始审计和未决业务均已核对且有可用磁盘后，加 `--apply` 才会在同一私有目录内移动至 sealed-文件摘要/journal.jsonl。工具限制为本地独占文件，拒绝未闭合、已知不确定结果、未结束任务和重复归档。它检查记录配对和部分字段，不是通用完整性认证或业务对账器。文件头和初始编号从新文件重新开始，跨文件需同时保留文件摘要、requestId、operationId。保留历史分段，容量由运维独立管理，无自动删除。回退时停用受影响的操作，旧版只打开旧版文件，保留全部未决记录等待对账。

## 归档复核与独立补测

```bash
d=benchmarks/arch_round4/closure
r="$d/results/20261228T092515-KyWbUe"
sha256sum --quiet -c "$d/SHA256SUMS" "$r/SHA256SUMS" "$r/source.sha256" "$r/binaries.sha256"
python3 -B "$d/ops/reconcile.py" "$r" --functional-only
python3 -B "$d/ops/reconcile.py" "$r"
```

最后一条命令检查首轮数值门禁。当前归档预期退出 2，保留 SSE 首轮超限。复跑和额外准入验证使用单独目录，避免覆盖原始记录。

```bash
set -euo pipefail
d=benchmarks/arch_round4/closure
fresh=$(mktemp -d)
unset ASP_EXECUTION_JOURNAL MALLOC_CONF _RJEM_MALLOC_CONF ASP_BENCH_LOG THREADING_MODE PYTHONOPTIMIZE
python3 -B "$d/measure.py" "$fresh/recheck" old-off new-off
python3 -B "$d/stats.py" "$fresh/recheck"
python3 -B "$d/ops/admission.py" >"$fresh/admission.jsonl"
```
