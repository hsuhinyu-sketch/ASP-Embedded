# ARCH-4.5.6 执行账本分阶段诊断

[静态盘点](barriers.md) · [预登记](budget.md) · [分析结论](report.md)

## 重现

在仓库根运行。需要相同工作区源码、锁定依赖、Rust 工具链、Python 3.11+、Linux /proc、findmnt、GNU 工具和本机回环。原版 target/arch453/gateway 和 target/arch1/load/release/asp-load 必须保留。arch454/binaries.sha256 还核对历史 arch3、arch45 二进制。脚本检查工作区挂载为 NVMe/Btrfs，性能阶段通过私有 TMPDIR 将 V3 文件放到该设备。构建副本在 target 下，使用已有 round2-fat 编译缓存，不同时执行其他构建或压测。归档完整性检查按原文件执行，新增 replay 不会覆盖旧文件。

~~~bash
d=benchmarks/arch_round4/arch456
sha256sum --quiet -c "$d/SHA256SUMS" "$d/input.sha256"
python3 -B "$d/test_review.py"
"$d/run.sh"
~~~

run.sh 将从隔离副本构建 Release、校验生成的源文件指纹、执行账本单测、协议及恢复测试和全部 AB/BA，再独立解码重算。已构建并验证二进制时可用 --built 跳过构建和单测。退出 0 说明诊断流程及一致性检查成功。运行时间变化通过 summary.json 的 alerts 保留，不代表 ARCH-4 性能放行。复算时将下方 r 指向一个独立运行目录。

~~~bash
r=$(ls -td "$d"/results/replay-* | head -1)
python3 -B "$d/review.py" "$r" | cmp - "$r/summary.json"
~~~

## 记录格式

以 llm-16-0-trace 为例。三个部分分别为场景与并发、重复编号、测量臂。stock 为原版，trace 为隔离构建。每臂一次独立冷启动、启动检查、初始化、Direct 和 ASP。HTTP 两侧均独立预热。order.jsonl 是已完成的臂，shutdown.jsonl 记录优雅退出。steps.log 含启动时间，thermal.jsonl 是主机级采样。协议夹具 contract 单独运行，不参与性能统计。

- *.http.gz 为两行 JSON，依次为 Direct 和 ASP。每行包含 warm 与正式 rows，四列为状态、整响应耗时 ns、首个 hello 延迟 ns（仅 SSE）、业务标记校验。未保存请求凭证或请求体。
- *.attempts.gz 为停机后的完整 V3 JSONL，含文件头。每个成功请求只有一次尝试。MCP 额外含会话初始化和通知各一次。按 intent 的 id 切分初始化、预热、正式段，delivery 通过 requestId 对齐。正式计数每条路径每轮均剔除前 256 个预热请求。物理合批统计覆盖初始化和预热，避免切断混合批次。
- *.stamps.gz 为诊断版每次 submit 一个 16 列数组，槽序不保证为出队序。使用前 3 列关联物理非头记录行号、批号、事件类别（从 1 起，Begin、Start、Finish、Deliver，5 为 Resolve）。仅本轮每次提交均成功的四记录路径可按此对齐，部分失败、重试、扇出和迟到回执未用此分析器计时。
- 后续列为进程单调时钟相对值，单位 ns。2 MiB 原子数组容纳 16,384 条提交，超量时导出失败。只在优雅排空之后写独立文件，计时路径无逐条日志写盘。诊断存储不参与 V3 同步，不改变已有的 ACK 条件。空文件头的首次父目录同步不在常规提交序列。

|列（0 起）|取点|到下个主时间点的字段|
|---|---|---|
|3|进入 with_blocking_io 前|enter，包括阻塞上下文与 ACK 通道构造|
|4|调用入队前|queue，到 6，包含投递与等待|
|5|入队函数返回|只计算 5−4 的 sendCall，可能与消费并发|
|6|writer 取到命令|stage，索引变更与预估编码等|
|7|单条处理完|collectRest，等待同批剩余命令处理|
|8|调用 append_group 前|encodeCheck，编码与检查|
|9|write_all 前|write，写入调用|
|10|sync_data 前|sync，同步调用|
|11|sync_data 返回|postCheck，同步后检查等|
|12|append_group 成功返回|ackDispatch，包括清理及更早 ACK 的分发|
|13|调用本条 ack.send 前|ackToRecv，含通道和调度，未单独测内核唤醒|
|14|rx.recv 成功返回|leave，退出阻塞上下文|
|15|with_blocking_io 返回|total 为 15−3|

## 解读

分位使用最近秩，所有阶段结果以 µs 报告。summary 的 cells → 场景 → runs 包含每次数据，median 为对每个标量分别取轮次中位数。share 先将各子区间对正式提交求和，再除以同轮全部提交等待总和。queueOverSync 将每条 [4,6) 与先前各批 [10,11) 求交，再除以所有投递至出队时间，描述同时发生的时间，不能单独证明因果。每条命令的等待均包含其共享的同步，实际文件同步次数按批号去重。

summedWait 是同一请求四段调用的时长之和，beginThroughLast 是从 Begin 进入到最后一个本地调用返回的跨度，包含中间协议工作。两者均不等于客户端端到端延迟。C1 同一时刻只有一个客户端请求，可按请求顺序对齐计时。serial 记录从 Begin 到阶段返回的跨度大于客户端整响应或首 hello 时长的次数。客户端发起早于 Begin，故超出表示本地返回发生得更晚。没有超出不能证明确认在收包前发生。不同进程未进行绝对时间戳对齐，高并发不进行客户端逐条关联。

观察者对照采用逐对变化中位数。added 为 ASP 分位减 Direct 同分位。每格单独报告，不做总吞吐外推。collector 不采样容器内部或改变计时结果来消除噪声。

## 补充分析

以下两项在看过首批数据后追加，单独复算，不改变预算或主要评测结论。请在设置好前述 d 和 r 的 shell 中运行。

~~~bash
python3 -B "$d/impact.py" "$r" > /tmp/arch456-impact.json
python3 -B "$d/slow.py" "$r" > /tmp/arch456-slow.json
cmp /tmp/arch456-impact.json "$r/impact.json"
cmp /tmp/arch456-slow.json "$r/slow.json"
~~~

impact.py 用每轮平均 Begin 至 Start 跨度乘实测网关 QPS，再除以并发数，估算这些提交占用的客户端并发时间预算。另按每轮提交总时长的 P99 切分本地慢提交群组，与 HTTP P99 无逐条对应。slow.py 将耗时至少 10 ms 的同步列为观察样本。每请求只统计一次，先计本批慢同步命中，再计仅在排队时与其他慢批次重叠的请求。同步批次含预热，请求数只含正式样本。

本次执行先完成 build.sh，单独运行 check.sh，然后 run.sh --built 退出 0。归档保留了两次插桩锚点歧义、复核器导入错误和初次缺失测试夹具日志；均发生在性能采集前，分别以唯一锚点、区分模块导入和复制原夹具修复。脚本已包含这些修正。未直接运行不带参数的全流程命令。
