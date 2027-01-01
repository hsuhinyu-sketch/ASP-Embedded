# ARCH-4.5.5 复现

[预算](budget.md) · [结论](report.md) · [候选补丁](candidate.patch)

从仓库根执行。Linux，Python 3.11+、GNU 工具、Rust 锁定依赖、本地回环、工作区 NVMe/Btrfs，需保留 arch454/binaries.sha256 列出的基线和负载二进制。默认网关不含未通过门禁的合批候选。脚本使用独立副本，禁止在当前源码树直接运行 build.sh 以免将原版误当候选。

## 核验本次归档

```bash
d=benchmarks/arch_round4/arch455
sha256sum --quiet -c "$d/SHA256SUMS" "$d/retained.sha256"
python3 -B "$d/review.py" "$d/results/run-xl3gxngq"
```

## 复建候选与采集

```bash
set -e
d=benchmarks/arch_round4/arch455
src=$(bash "$d/prepare.sh")
(cd "$src" && cargo test --locked -p ai-security-platform-runtime --lib execution_journal && bash "$d/build.sh")
install -D "$src/target/arch455/gateway" target/arch455/gateway
bash "$d/contract.sh"
bash "$d/run.sh"
```

采集按顺序运行，避免并行重负载。run.sh 和 review.py 均以 2 表示 HOLD，0 表示全部门禁达标，其他异常需查日志。新采集路径为 run.sh 打印的 run-*，复算时替换路径。首次采集在原源码位置构建候选，后移至独立补丁。隔离目录已验证补丁应用、源码摘要和 cargo metadata，路径差异可能影响二进制哈希。复建后以新二进制指纹为准。

## 数据口径

- contract.sh 沿用 arch453 的 V2/V3、恢复、硬期限和新旧快照核验。未指定 TMPDIR 时为系统临时目录，这组不计入磁盘性能。
- adapt.py 内存加载 arch454 脚本，增加二进制映射和发送标记对账。每个协议、并发和二进制独立计量 Direct。每臂预热 256、正式 3072，8 对 AB/BA。MCP 每臂账本另含两条初始化事件，协议 QPS 不计初始化。每组结果 JSON 的 a、b 依次为 QPS、ΔP50、ΔP99，延迟单位 ms，change 为逐对相对变化的中位数。group 的每组等待为该组最大出队等待，未包含出队后继续收集的全部时间。统计每次的分位数，再取四次中位数。
- first 为历史停止条件。stable 另起新进程填充，要求出现排空后整批没有任何成功的请求。两者保留原 20 次重启拒绝断言，独立统计。before.v3.gz 是停机后、重启前的文件，ledger.v3.gz 是重启后停机副本。restart.jsonl 中 calls 为累计上游次数，size 为逐请求返回时的文件长度。容量单测使用独立 1 MiB 文件与合成记录。
- review.py 从原始 HTTP 样本复算配对统计，逐行核对账本和容量。即使复测通过也不移除首次失败。组提交耗时由原始跟踪日志在采集时解析；独立诊断不计入协议门禁。
