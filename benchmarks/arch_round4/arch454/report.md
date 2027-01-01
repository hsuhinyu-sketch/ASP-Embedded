# ARCH-4.5.4 性能、存储与内存复核 · HOLD

2026-12-30。本次不批准 V3 默认开启。关闭账本的两次长稳达标，相邻版本关闭对照达标。跨轮关闭对照首轮两项超限。NVMe 上开启账本以及两版同时开启时，三条路径的首次与复测均超预算。另有前版磁盘容量重启断言失败。

[预登记](budget.md) · [磁盘补充](disk-budget.md) · [复现](README.md) · [驱动异常与分步记录](results/main/driver-note.md) · [主测复算](results/main/summary.json) · [磁盘复算](results/main/disk/summary.json)

本机 Fedora，Ryzen 7 8845HS，16 逻辑 CPU，回环 Mock。工作区含既有未提交修改，版本以 [Release SHA256](binaries.sha256) 为准。[环境](results/main/environment.txt) 和 [磁盘挂载](results/main/disk/filesystem.txt) 随附。主测的 V3 文件在 tmpfs，补测位于 NVMe 上的 Btrfs。强审计文件独立配置。未做断电、其他设备或 Android 验证。

## G08 与启动恢复

4 worker、LLM C32，V3 关闭，独立进程，去掉前 30 秒后按秒回归，门限 +0.125 MiB/min。

|时长|成功|错误|RSS 峰值 MiB|斜率 MiB/min|
|---|---:|---:|---:|---:|
|300 s|8,263,034|0|59.129|+0.06287|
|600 s|16,888,059|0|59.320|+0.05031|

[合成 MCP 历史](results/main/index/)共 30 个独立进程，空文件匿名页 4.777 MiB。每组 3 次启动取中位数。

|任务数|立即对账 MiB|未决 MiB|集中补对账 MiB|未决就绪 ms|
|---|---:|---:|---:|---:|
|5,000|4.695|4.801|4.801|27.88|
|15,000|4.691|4.996|4.848|71.80|
|25,000|4.691|5.227|4.914|110.21|

25,000 未决相对立即对账增加约 0.535 MiB。每进程仅 8 次 250 ms 间隔采样，反映恢复后匿名页。未单独量出集合实际堆字节，也未证明持续新增未决任务时内存稳定。

## G09 协议对照

4 worker，每格 8 对 AB/BA，每臂各跑 Direct 和 ASP，预热 256、正式 3,072，请求均成功且 HTTP 200。Δ 为 ASP 减 Direct 的分位差，单位 ms。箭头两侧为各臂中位数，百分比取逐对变化的中位数。首轮超限保留 HOLD，复测独立展示。

- base 为 ARCH-3 → 4.5.3，adjacent 为 4.5.2 → 4.5.3，均关闭 V3。
- enabled 为 4.5.3 关闭 → 开启，QPS 变化 ≥ −25%，ΔP99 变化 ≤ +40%。
- send 为 4.5.2 → 4.5.3，均开启 V3。除 enabled 外均要求 ≥ −3% 和 ≤ +5%。此对照包含版本间全部差异。

|账本|组次|协议|QPS|ΔP50|ΔP99|QPS 变化|ΔP99 变化|结论|
|---|---|---|---:|---:|---:|---:|---:|---|
|关闭|[base-1](results/main/base-1.json)|mcp16|13264→12648|1.112→1.165|1.626→1.755|-3.37%|+7.37%|HOLD|
|关闭|[base-1](results/main/base-1.json)|mcp64|12330→12260|4.663→4.695|7.568→7.515|-0.77%|-0.99%|PASS|
|关闭|[base-1](results/main/base-1.json)|sse64|26495→26065|1.998→2.029|3.311→3.474|-1.62%|+6.22%|HOLD|
|关闭|[base-2](results/main/base-2.json)|mcp16|13411→13151|1.099→1.116|1.619→1.630|-1.01%|-0.95%|PASS|
|关闭|[base-2](results/main/base-2.json)|mcp64|12535→12312|4.612→4.712|7.365→7.641|-1.41%|+4.00%|PASS|
|关闭|[base-2](results/main/base-2.json)|sse64|26990→26953|1.954→1.966|3.280→3.233|-0.72%|-1.65%|PASS|
|关闭|[adjacent-1](results/main/adjacent-1.json)|mcp16|12976→13095|1.133→1.118|1.697→1.617|+1.55%|-4.09%|PASS|
|关闭|[adjacent-1](results/main/adjacent-1.json)|mcp64|12250→12349|4.735→4.713|7.503→7.467|+1.25%|+0.66%|PASS|
|关闭|[adjacent-1](results/main/adjacent-1.json)|sse64|26595→26444|2.005→2.022|3.528→3.339|+0.37%|-4.68%|PASS|
|tmpfs|[enabled-1](results/main/enabled-1.json)|mcp16|12966→12129|1.133→1.205|1.674→1.764|-6.75%|+5.45%|PASS|
|tmpfs|[enabled-1](results/main/enabled-1.json)|mcp64|12198→11144|4.718→5.246|7.651→8.586|-8.86%|+12.60%|PASS|
|tmpfs|[enabled-1](results/main/enabled-1.json)|sse64|25995→21659|2.057→2.500|3.350→4.315|-15.75%|+25.69%|PASS|
|tmpfs|[send-1](results/main/send-1.json)|mcp16|11586→11989|1.262→1.217|1.881→1.712|+2.26%|-5.36%|PASS|
|tmpfs|[send-1](results/main/send-1.json)|mcp64|11260→11192|5.159→5.170|8.695→8.548|-0.07%|-0.98%|PASS|
|tmpfs|[send-1](results/main/send-1.json)|sse64|21904→21907|2.478→2.496|4.264→4.161|+0.92%|-3.46%|PASS|
|NVMe|[enabled-1](results/main/disk/enabled-1.json)|mcp16|13192→1923|1.114→7.840|1.614→33.967|-85.44%|+1926.21%|HOLD|
|NVMe|[enabled-1](results/main/disk/enabled-1.json)|mcp64|11933→6809|4.834→8.873|7.754→11.250|-43.13%|+46.21%|HOLD|
|NVMe|[enabled-1](results/main/disk/enabled-1.json)|sse64|26598→8122|1.980→7.244|3.346→9.907|-69.81%|+199.27%|HOLD|
|NVMe|[enabled-2](results/main/disk/enabled-2.json)|mcp16|13031→1961|1.118→7.756|1.672→11.793|-84.99%|+874.78%|HOLD|
|NVMe|[enabled-2](results/main/disk/enabled-2.json)|mcp64|12178→6663|4.752→8.978|7.603→11.493|-45.32%|+55.74%|HOLD|
|NVMe|[enabled-2](results/main/disk/enabled-2.json)|sse64|25856→8183|2.054→7.266|3.512→9.526|-68.54%|+175.86%|HOLD|
|NVMe|[send-1](results/main/disk/send-1.json)|mcp16|2292→1966|6.585→7.603|11.553→12.728|-14.02%|+15.49%|HOLD|
|NVMe|[send-1](results/main/disk/send-1.json)|mcp64|7220→6576|8.040→8.943|23.911→25.045|-9.91%|+59.53%|HOLD|
|NVMe|[send-1](results/main/disk/send-1.json)|sse64|9395→8024|6.267→7.265|7.744→10.996|-15.34%|+54.75%|HOLD|
|NVMe|[send-2](results/main/disk/send-2.json)|mcp16|2278→1954|6.604→7.699|22.618→13.586|-13.14%|+8.15%|HOLD|
|NVMe|[send-2](results/main/disk/send-2.json)|mcp64|7523→6434|7.865→8.889|10.393→37.505|-14.56%|+252.02%|HOLD|
|NVMe|[send-2](results/main/disk/send-2.json)|sse64|9438→8129|6.245→7.288|8.214→10.062|-13.54%|+16.20%|HOLD|

## 组提交与写入量

另用非流式 LLM，每臂 3,328 个请求，4 次中位数。每组一次 sync_data，剔除文件头同步。组数出现小数源于中位数。下表为 [NVMe 日志](results/main/disk/group/groups.jsonl)，耗时单位 µs。

|版本|并发|同步组数|条/组|同步 P50 / P99|整组写 P50 / P99|组内最大等待 P50 / P99|
|---|---:|---:|---:|---:|---:|---:|
|4.5.2|16|1252|7.97|1043 / 1537|1091 / 1609|996 / 1516|
|4.5.3|16|1516.5|8.78|1044 / 1661|1093 / 1717|1073 / 1640|
|4.5.2|64|279.5|35.72|985 / 1346|1092 / 1629|1153 / 1605|
|4.5.3|64|332.5|40.04|979 / 1427|1072 / 1636|1110 / 1599|

每请求新增 sendStarted 后事件数 3→4，文件 4,097,922→4,346,415 B，增长 6.06%。C16/C64 同步组数增加 21.1% / 19.0%。[tmpfs](results/main/group/groups.jsonl) 候选版同步 P50 仅约 0.38 µs，无法代表磁盘。这里量到应用写入量和同步次数，未测设备物理写放大。

源码中 crates/gateway/runtime/src/execution_journal/lifecycle.rs 的 Ticket::start 引入发送前确认，execution_journal.rs:422 的 writer 取首条后即时合并最多 63 条，crates/security/audit/src/state_journal.rs:309 的 append_encoded 每批同步。磁盘同步耗时接近整组写耗时，且组数增加，支持优先优化组提交。此诊断用 LLM，不能单独解释 MCP/SSE 每个长尾。

## G05 / G06 强审计与账本容量

[主测](results/main/storage/results.json) 与 [磁盘](results/main/disk/storage/results.json) 各 5,616 次含预热，均零拒绝、5,616 次确认和 16,848 事件。正式每格 3 × 512，三列分别为 QPS、ΔP50、ΔP99，延迟单位 ms。

|并发|V3 tmpfs|V3 NVMe|
|---|---:|---:|
|16|5967 / 2.007 / 3.994|1130 / 13.824 / 17.591|
|64|12900 / 3.821 / 5.847|4019 / 12.794 / 28.188|
|256|12432 / 15.489 / 19.923|7392 / 30.031 / 44.851|

队列深度 1 时分别拒绝 13/256、49/256，上游调用等于放行数。标准水位均放行 167，拒绝 20，拒绝及路由事件各 20。极限水位均拒绝 160，无额外透传，拒绝及路由事件分别保留 45、44，缺少的 231 条与溢出计数一致。

64 MiB C64 LLM 填充，tmpfs 4.5.2→4.5.3 接受 54,400→51,253（−5.78%），平均 1233.59→1309.35 B/请求。两者重启均 20/20 返回 403、上游 0。NVMe 候选同样接受 51,253，余 712 B，971 次拒绝与耗尽日志相符，重启 20/20 拒绝且零透传。

**前版 NVMe 重启未通过。** [填充数据](results/main/disk/prior/fill.jsonl.gz) 54,391 成功、9 拒绝，[重启后账本](results/main/disk/prior/ledger.v3.gz) 有 54,400 组完整事件，总长 67,107,428 B。新增 9 组。[联合断言](results/main/disk/prior.log) 失败前未保存逐次响应或上游计数，不能反推具体状态码。execution_journal.rs 的准入计算含在途尾部预留，排空后可能释放空间。现象与临时拒绝相符，不能据此判定越过硬上限。下轮应同时保存重启前快照、每次响应及上游计数，区分首次拒绝与排空后稳定耗尽，保留原断言。

## 决策

保持默认开关，暂缓 ARCH-4.6。优先在独立候选上测量有界合批等待对吞吐及尾延迟的作用，保留发送前确认、真实同步、错误拒止与停机排空。以相同物理盘复核所有超限项，再决定是否推进。本轮只新增测量与复核产物，未重跑 Rust 全套测试。
