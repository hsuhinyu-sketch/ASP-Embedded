# ASP Round 4

从仓库根目录运行 `./benchmarks/run_all.sh`。需要 Linux、仓库 Rust 工具链和依赖、Python 3.11+、libcrypto、GNU coreutils、可用回环网络和可读 /proc。保留本地标签 bench-round2、bench-round3。历史可执行文件缺失时从相应标签的源码重新构建，实际来源记录在 results/baseline.log。bin、Cargo 缓存和过往运行的 archive 目录不纳入版本控制。

主流程检查既有归档，用 cargo build --release --locked 构建、校验 jemalloc 运行参数并以默认线程数执行五轮工作区测试。正式 R4 直接启动 bin/r4，默认组清除 MALLOC_CONF 和分配器选择变量。ASP_JEMALLOC_DIAGNOSTICS=1 只在进程启动时输出一次参数。可独立运行 `env -u MALLOC_CONF ASP_JEMALLOC_DIAGNOSTICS=1 benchmarks/round4/bin/r4 -V`。覆盖示例为 `MALLOC_CONF=tcache_max:16384 ASP_JEMALLOC_DIAGNOSTICS=1 benchmarks/round4/bin/r4 -V`。只在参数对照中更改环境。

- [报告](report.md) 和 [汇总](results/summary.json) 可通过 `PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/round4/report.py` 重算。运行前检查 `sha256sum -c benchmarks/round4/SHA256SUMS` 与 `sha256sum -c benchmarks/round4/results/SHA256SUMS`。源码完整性使用 results/source.log。二进制哈希见 results/binaries.log。
- [诊断](diagnostics/) 保存特性树、启动参数与长稳进程证据。标准及扩展组核对 /proc 的真实可执行文件、环境和进程内控制接口。relaxed 只放宽单个可缓存对象大小上限。参数预检同时覆盖四个参数。预热后的 RSS 斜率按单调时钟拟合。每个长稳进程的请求计数文件逐客户端、逐秒记录失败和成功。
- ABBA 目录 0-r2、1-r4、2-r4、3-r2 包含强审计及常规协议原始样本。six.jsonl.gz 用于同 6 worker、五配置轮换。rows 每条依次为 HTTP 状态、总纳秒、首内容纳秒、响应校验布尔值。每格单独预热，计时组与吞吐组分开。未将 worker 数视为 CPU 配额。冷却仅减少噪声。
- normal.jsonl 包含正常 LLM 响应正文与受保护 MCP 的已解析响应。未保存身份凭证。静态策略、内容过滤、存储容量检查与正常业务对照分别计数。没有真实攻击演练，脚本通过不代表已具备攻击拦截率或并发重放唯一性证据。
- 复用 R3 的只读 analysis.py、sample.py 与 limits.rs。重跑仅移动已有 R4 的结果、诊断与报告，不改前几轮归档。R4 数值门禁检查标准五分钟长稳、审计零失败、排空、原规则归因、容量、并行测试及协议响应。额外十分钟与参数对照单列结果。吞吐变化按实测汇报，没有擅自定义等效区间。
