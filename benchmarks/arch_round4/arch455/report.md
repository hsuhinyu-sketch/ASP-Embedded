# ARCH-4.5.5 · NVMe 合批与容量复核

**HOLD，拒绝推广本轮合批候选，保持 V3 默认关闭。** 4.5.3 与候选同开 V3 时，SSE C64 两次吞吐均超出 −3% 预算。保留 [候选补丁](candidate.patch) 和容量回归单测。生产 writer 与本轮开始时一致，未修改同步、确认、准入或恢复语义。

[预登记](budget.md) · [复现](README.md) · [逐步状态](results/run-xl3gxngq/status) · [复算摘要](results/summary.json) · [设备](results/run-xl3gxngq/device) · [二进制](results/run-xl3gxngq/binary.sha256)

## 组提交

候选仅针对 V3，上一批写入过程耗时至少 500 µs 且取首条后队列剩余 1–62 条时，使用一个 150 µs 收集截止点。队列已有足够命令、无积压或前一批很快时直接取可用条目。最多 64 条，仍在 append_group 成功同步后确认。收集预算不保证操作系统按时唤醒。

[独立 LLM 实测](results/run-xl3gxngq/group/groups.jsonl)，每臂四次，每次 3,328 请求、13,312 事件，去除文件头同步。分位与组数取四次中位数。

|并发|版本|同步组数|条/组|sync_data P50 / P99 µs|组最大出队等待 P99 µs|
|---|---|---:|---:|---:|---:|
|16|4.5.3|1507|8.83|1048 / 1582|1539|
|16|候选|1254.5|10.61|1082 / 1707|1639|
|64|4.5.3|331|40.22|984 / 1842|1886|
|64|候选|318|41.86|978 / 1575|1497|

同步组数降低 16.76% / 3.93%。合批仅能跨请求共享同步，单请求仍有多个依次确认的阶段。测量没有分离每阶段的等待与 CPU 调度时间。不能从 LLM 组数直接推算流式吞吐，也未测设备物理写放大。

## 协议门禁

本机回环、4 worker、NVMe/Btrfs。各格 8 对 AB/BA、每臂 Direct 和 ASP 各预热 256、正式 3,072。请求均返回预期 200。下列 ΔP50、ΔP99 为扣除对应 Direct 的附加延迟，单位 ms。两臂分别取中位数，变化率对逐对比值取中位数。

- adjacent 为 4.5.3 → 候选，两侧 V3 开启，直接评估本次合批。
- send 为 4.5.2 → 候选，各版都开 V3，包含发送前确认等全部版本差异。
- enabled 为候选关闭 → 开启，预算 −25% / +40%。其他组为 −3% / +5%。
- base 为 ARCH-3 → 候选，两侧关闭。本轮通过，历史超限记录不变。

|组次|路径|QPS|ΔP50|ΔP99|QPS 变化|ΔP99 变化|结果|
|---|---|---:|---:|---:|---:|---:|---|
|[adjacent-1](results/run-xl3gxngq/adjacent-1.json)|mcp16|1896→1921|7.907→7.964|24.853→11.285|-0.88%|-41.18%|PASS|
|[adjacent-1](results/run-xl3gxngq/adjacent-1.json)|mcp64|6756→6628|8.977→8.589|11.777→12.959|-1.09%|+14.91%|HOLD|
|[adjacent-1](results/run-xl3gxngq/adjacent-1.json)|sse64|8282→7586|7.226→7.835|9.579→11.402|-7.13%|+14.81%|HOLD|
|[adjacent-2](results/run-xl3gxngq/adjacent-2.json)|mcp16|1917→1927|7.940→7.869|35.435→12.669|+0.26%|-62.67%|PASS|
|[adjacent-2](results/run-xl3gxngq/adjacent-2.json)|mcp64|6741→6915|8.839→8.527|11.320→10.733|+2.76%|-8.93%|PASS|
|[adjacent-2](results/run-xl3gxngq/adjacent-2.json)|sse64|7783→7556|7.217→7.998|23.120→10.073|-4.67%|-26.74%|HOLD|
|[base-1](results/run-xl3gxngq/base-1.json)|mcp16|13131→12939|1.119→1.137|1.648→1.656|-1.16%|+0.03%|PASS|
|[base-1](results/run-xl3gxngq/base-1.json)|mcp64|12389→12417|4.672→4.659|7.468→7.285|+0.69%|-2.64%|PASS|
|[base-1](results/run-xl3gxngq/base-1.json)|sse64|26791→26662|1.991→1.985|3.343→3.219|+0.25%|-5.14%|PASS|
|[enabled-1](results/run-xl3gxngq/enabled-1.json)|mcp16|13033→1910|1.127→7.992|1.628→13.291|-85.44%|+703.64%|HOLD|
|[enabled-1](results/run-xl3gxngq/enabled-1.json)|mcp64|12608→6881|4.592→8.551|7.266→24.139|-45.13%|+230.53%|HOLD|
|[enabled-1](results/run-xl3gxngq/enabled-1.json)|sse64|26218→7664|2.017→7.920|3.281→12.017|-70.98%|+265.64%|HOLD|
|[enabled-2](results/run-xl3gxngq/enabled-2.json)|mcp16|13114→1893|1.124→7.997|1.660→34.046|-85.40%|+1979.66%|HOLD|
|[enabled-2](results/run-xl3gxngq/enabled-2.json)|mcp64|12087→6804|4.781→8.609|7.605→13.295|-44.39%|+72.14%|HOLD|
|[enabled-2](results/run-xl3gxngq/enabled-2.json)|sse64|26163→7767|2.042→7.788|3.300→23.839|-70.78%|+683.47%|HOLD|
|[send-1](results/run-xl3gxngq/send-1.json)|mcp16|2270→1866|6.567→8.093|13.044→12.909|-17.86%|-0.66%|HOLD|
|[send-1](results/run-xl3gxngq/send-1.json)|mcp64|7179→6912|7.852→8.474|36.377→11.393|-3.56%|-68.55%|HOLD|
|[send-1](results/run-xl3gxngq/send-1.json)|sse64|9710→7399|6.042→7.860|9.198→23.325|-23.28%|+155.32%|HOLD|
|[send-2](results/run-xl3gxngq/send-2.json)|mcp16|2306→1881|6.588→7.970|10.637→36.330|-18.37%|+228.09%|HOLD|
|[send-2](results/run-xl3gxngq/send-2.json)|mcp64|7449→6860|7.876→8.527|25.788→11.217|-7.69%|-47.02%|HOLD|
|[send-2](results/run-xl3gxngq/send-2.json)|sse64|9530→7599|6.187→7.942|8.016→11.842|-20.28%|+46.38%|HOLD|

## 容量与恢复

独立 64 MiB 账本，C64 LLM。first 沿用首次出现拒绝且文件大于 63 MiB 时结束填充，stable 补充排空后再跑到整批拒绝，分开统计。全部保留重启 20 次 403、上游零调用、长度不变的原断言。

|版本与逐请求记录|重启前成功数|重启前余量 B|重启 200 / 403|上游次数|重启后长度 B|
|---|---:|---:|---:|---:|---:|
|[4.5.2 first](results/run-xl3gxngq/arch45-first/restart.jsonl)|54391|12542|9 / 11|9|67107428|
|[4.5.2 stable](results/run-xl3gxngq/arch45-stable/restart.jsonl)|54400|1436|0 / 20|0|67107428|
|[候选 first](results/run-xl3gxngq/arch455-first/restart.jsonl)|51253|712|0 / 20|0|67108152|
|[候选 stable](results/run-xl3gxngq/arch455-stable/restart.jsonl)|51253|712|0 / 20|0|67108152|

4.5.2 first 原门禁失败。最后一批先拒绝 9 次，停机后重启的前 9 次成功追加 11,106 B，最终长度与 stable 一致，未超过硬上限。crates/gateway/runtime/src/execution_journal.rs 的 Ledger::begin 把活跃记录、待交付与暂存字节一起计入预留。新增单测 reserved_tails_can_temporarily_exhaust_admission 在不重启的情况下先复现拒绝、收尾后重新准入，再验证稳定耗尽后重启拒绝。证据支持在途预留释放，未证明重启绕过配额。样本只覆盖同尺寸请求，未引入首次拒绝后永久锁死的语义。

[强审计](results/run-xl3gxngq/audit/results.json) C16/64/256 含预热 5616 次均确认，16848 事件，0 拒绝。队列深度 1 拒绝 53/256。标准水位放行 167，拒绝 20，拒绝和路由事件各 20。极限拒绝 160，拒绝和路由事件 45、44，231 条溢出，未额外透传。

## 工程记录

- [候选单测](results/unit2.log) 25/25。首次新增夹具容量 16 KiB 低于 1 MiB 下限，[失败记录](results/unit.log) 已保留，修正夹具后通过。架构检查见 [日志](results/boundaries.log)。
- [协议](results/contract-BmpUnmQz/summary.json)、[交付](results/contract-BmpUnmQz/delivery.json)、[恢复](results/contract-BmpUnmQz/reopen.json) 回归通过。12 份有效快照可读、3 份异常快照拒绝，均未改写。[40 次期限测试](results/contract-BmpUnmQz/deadline.log) 中 8 次正常完成，32 次异常无正常完成误记。
- 采集驱动在 arch45-first 处未识别动态加载脚本缺失的断言文本，退出 1。给原断言添加错误标识后以 [独立续跑](results/resume.sh) 补齐另外三组，退出 2。没有覆盖原失败。离线 review.py 重算返回 2。未取得单次完整驱动通过证据。未重跑整个 Rust 工作区、长稳或断电验证。
- 下一步应在保持每个持久化屏障的条件下，分阶段记录 enqueue、出队、同步、ACK 及唤醒时间，定量确认每个协议的关键等待。当前数据不足以批准减少确认次数、移动发送边界或切换默认值。
- 撤下合批候选后，[保留版本账本单测](results/retained.log) 24/24 通过。
