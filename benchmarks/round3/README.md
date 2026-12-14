# ASP Round 3

正式 R3 使用 [gateway.sh](gateway.sh) 启动，进程级 MALLOC_CONF 为 `narenas:4,tcache_max:8192,dirty_decay_ms:250,muzzy_decay_ms:0`，仅用于网关。可在部署时对同一个 Linux jemalloc 构建设置相同环境变量。裸二进制使用原默认值。独立复核用 `bash benchmarks/round3/tune.sh`，另存 reprobe 目录。首次只缩短回收时间的配置快照在 diagnostics/tune/gateway.sh，其中相对路径基于原脚本所在的 round3 目录。diagnostics/check 和 default 采用 224 等待位，plot-error 和 rss-miss 采用 256 等待位，均为调整分配器前的诊断。

在仓库根目录执行 `./benchmarks/run_all.sh`。需要 Linux、Rust 仓库工具链、Python 3.11+、libcrypto、回环网络、GNU Coreutils、可读 /proc 与 Cargo 依赖。首次构建及两次长稳需要较长时间。只读使用 R1/R2 报告与数据，已有本轮 results 和报告移至独立 archive 目录。每次运行用默认并行度跑五次全工作区测试。冷却和采样可能受同机任务影响。

- [封板报告](report.md)与 [JSON 汇总](results/summary.json)由 report.py 生成。使用根目录下的 `python3 benchmarks/round3/report.py` 重算。SHA256 校验从仓库根目录运行。报告所列绝对样本仅适用于对应数据快照。
- 调用 [baseline.sh](baseline.sh) 优先校验 R2 原始二进制。若文件不存在或校验不符，会从本地标签 bench-round2 重新构建，并注明来源。ABBA 的四个目录对应执行顺序，原始分阶段数据含 warm 和正式 rows，列为 HTTP 状态、总纳秒、首内容纳秒、校验布尔值。两版本均使用各自默认设置。常规协议关闭持久化。强审计通过 modelInvoke 配置启用。
- [diagnostics](diagnostics/) 是修改前的探针快照，作为只读输入。重做取证时先构建客户端 `cargo build --manifest-path benchmarks/Cargo.toml --release --locked`，再执行 `bash benchmarks/round3/probe.sh && bash benchmarks/round3/diagnose.sh`。脚本在隔离的标签副本上应用 instrument.py，结果另写至 reprobe.*。分析只读取 diagnostics 原始证据。首次原配置采集只有线程总数，对照组和最终复测另有线程名。诊断日志中的 R3 只是探针前缀。探针增加一条采样线程，不能直接用它的绝对吞吐代替主样本。
- 新默认值为 ASP_AUDIT_QUEUE=512、ASP_AUDIT_BATCH=64、ASP_AUDIT_INTERVAL_MS=1、ASP_AUDIT_BACKPRESSURE=failClosed。wait 选项沿用 R2 的 100 ms 入队等待。入队后强制请求仍等待真实同步确认。日志目标 asp_audit_timing 的 debug 级会增加请求开销，仅用于独立 timing 目录。程序默认不打开这组高频日志。
- 原始堆样本使用 jemalloc 统计，并非逐对象计数。高水位、线程、文件映射和缓存均可能影响 RSS。通过有限窗口不保证任意流量下长期无泄漏。时钟、频率和温度读数仅用于评估噪声，不修改系统温控。
- 性能脚本返回值反映自动检查。报告另列与历史吞吐对照和无法量化的安全边界。真实凭证、越权与重放攻击未纳入脚本。容量契约与正常业务结果不代表攻击拦截率。
