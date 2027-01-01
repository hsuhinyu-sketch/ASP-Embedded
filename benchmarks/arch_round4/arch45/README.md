# ARCH-4.5.1 与 4.5.2 复测

从仓库根目录运行 `./benchmarks/arch_round4/arch45/run.sh`。需要本机回环、Rust 锁定依赖、Python 3 及原 ARCH-4 探针环境。脚本运行账本单测并编译带 security-pii 的 Release，再将候选安装到 target/arch45/gateway。传入已有网关二进制路径可仅执行探针。每次运行在 results 下创建新的 replay 目录，不覆盖历史结果。

- 复用 closure/probe.py 检查 V2、protocols/probe.py 检查 V3、faults/recovery.py 检查断连及重启、acceptance/deadline.py 独立检查客户端与账本。
- verify.py 补充断言。业务前缀、HTTP 错误页、正常排空及硬期限分别核对，已知超时与恢复后未知分列。未更改历史探针。
- 复核单次完整输出用 `python3 -B benchmarks/arch_round4/arch45/verify.py <结果目录>`。在仓库根目录执行 `sha256sum -c benchmarks/arch_round4/arch45/SHA256SUMS` 检查归档，二进制指纹对照各轮 binary.sha256。该文件记录采集时路径，重建会替换 target 下候选。
- 全量回归另运行 `cargo test --locked`、`cargo test --locked -p gateway-llm --lib`、`cargo fmt --all -- --check`、`python3 -B tests/protocol/check_boundaries.py`、`python3 -B tests/docs/check_docs.py`。不启用全局 V3。

本轮只核对本地响应 Body 观测。TCP 写入完成、对端应用收讫和远端业务提交均不在本轮证明范围。旧记录读取与回退说明见[执行契约](../../../docs/protocol/execution-record-contract.md)。
