# ARCH Round 1

从仓库根目录运行 `./benchmarks/arch_round1/run_all.sh`。需要 Linux、Rust 工具链、本机已缓存的 Cargo 依赖、Python 3、OpenSSL、回环监听权限以及原 SEC-R2 本地缓存与二进制。该脚本会将本目录既有结果移至 target 下的独立目录。历史安全评测目录只读。

- `profiles.sh` 读取五种候选发布配置，额外检查 MCP Native 和设备助手组合。
- `build.sh` 将 Release 网关和负载客户端放入 `target/arch1/`，不替换 SEC-R2 的可执行文件。
- `verify.sh` 读取 SEC-R2 夹具和已签名测试数据的本地生成器，检查语料摘要，运行行为回归、强审计容量回归、同机吞吐对照、标准长稳，生成报告及校验清单。测试密钥由本机临时生成。
- `report.py` 只重算统计，比较输出以 JSON 行为单位。精确比较的字段见 `projection`。同机变化取 8 个比率的中位数，非统计显著性结论。

原始记录在 `results/`。在仓库根执行 `sha256sum -c benchmarks/arch_round1/SHA256SUMS`，另可核验 `results/source.sha256` 与 `results/binaries.sha256`。旧 SEC-R2 的 source.sha256 和 deps.sha256 描述当时的源码和依赖，不能作为本轮修改后源码的校验清单。

首轮观察到 PII 档 ΔP99 及标准负载 RSS 斜率超出建议阈值。独立运行 `./benchmarks/arch_round1/recheck.sh` 复测两档性能，并顺序运行 SEC-R2、ARCH1 各 300 秒标准负载，追加在 results/recheck。该步骤需先完成首轮，不覆盖已有复核记录。各脚本退出码用于检查执行错误与一致性，性能观察阈值由报告列示。
