# ARCH-4.5.4 复现与复核

[初始预算](budget.md) · [补充介质预算](disk-budget.md) · [Release 指纹](binaries.sha256) · [主机挂载](results/main/host-filesystem.txt)

在仓库根目录运行，需 Linux、可访问的 /proc、Python 3.11+、findmnt、GNU 工具、回环套接字及清单内同一批 Release 二进制。保留 4.5.3 的源码、协议夹具和采样文件。结果依赖本机文件系统、存储缓存与 CPU。脚本检查 /tmp 使用 tmpfs，工作区使用 Btrfs。复现前核对设备，Btrfs 本身不保证底层为 NVMe。

```bash
sha256sum --quiet -c benchmarks/arch_round4/arch454/SHA256SUMS
./benchmarks/arch_round4/arch454/run.sh --review
./benchmarks/arch_round4/arch454/run.sh
```

第二条离线复算归档，第三条重新采集到新的 replay 目录。结果为 HOLD 时返回 2，shell 启用 set -e 时需分别执行。0 表示全部预算通过，其他非零值需要查看异常。复算只读取采样数据，若存在 summary.json 会核对复算内容。运行期间不要修改驱动或并行执行重负载。历史目标程序不从当前源码重建。

## 口径

- steady.sh 复用 round3/sample.py 的固定 C32 LLM 连续流量与原最小二乘回归口径，steady.py 仅替换候选二进制。热身 30 秒，基于秒级 RSS 点。此处为关闭账本的常规路径。
- compare.sh 依次运行跨轮、相邻、V3 开关与相邻开启对照。磁盘分支只复测涉及持久化的组。每次超限再完整运行一组。perf.py 以 8 对 AB/BA 的逐对变化率中位数做判断，三元组依次为 QPS、ΔP50 ms、ΔP99 ms。各臂的绝对指标为各自的中位数，直接用两列中位数相除可能与配对结果不同。Δ 为网关分位减对应 Direct 分位。review.py 另用 acceptance/perf.py 交叉核对变化率。
- storage.py 在内存中扩展 faults/storage.py 的读取器，保留强审计和关闭对账断言，新记录另外要求唯一且有序的发送事件。容量由相同 C64 LLM 批次填充，包含预热，最终 403 数依赖尾批剩余空间。重启后使用独立计数 Mock。V3 的存储位置受 TMPDIR 控制，强审计位置取决于各原始夹具的审计目录，不能将所有日志都归为同一介质。
- group.py 单独启用 writer 日志，以 C16/C64 非流式 LLM 测量每臂每并发 4 次，每次 256+3072。组耗时包含序列化、状态检查、写入与同步。syncUs 取同步调用的跟踪日志，去除新文件头一次；maxWaitUs 为每组最大排队等待。每次取分位后再取重复中位数。此项不参与吞吐判定。
- index.py 从 4.5.3 Sampling 事件生成三组可重复的离线历史，修改尝试、请求、操作标识与合成回执摘要，保持同一元数据形状。启动进程只读私有副本，逐字节校验不变。每个场景 3 次，轮换启动顺序，每次取后四个 250 ms 采样点中位数，再取三轮中位数。readyMs 包含启动和监听就绪探测，Anonymous 是整个进程的匿名页，不等于 Rust 容器 live bytes。合成历史仅测试恢复与索引驻留，无真实工具调用、权限或回执含义。
