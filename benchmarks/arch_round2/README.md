# ARCH-07 至 ARCH-11 运行时收敛

## 开发构建回归

本节验证功能与审计关联。开发网关为 Linux dev 构建，参照为上轮 Release 记录，禁止据此比较延迟、吞吐、内存或声明长稳达标。历史数据只读。运行需要本机 SEC-R2 语料缓存、回环端口、Python 3、OpenSSL 与 Rust 构建环境。

从仓库根目录执行以下命令。回放输出在独立的 `target/arch2/replay-*` 目录。

```bash
set -eu
sha256sum --quiet -c benchmarks/security/SHA256SUMS benchmarks/arch_round1/SHA256SUMS
(cd benchmarks/security && grep -E ' datasets/cache/(context|direct)\.jsonl$' baseline_r1/frozen.sha256 | sha256sum -c)
cargo fmt --all -- --check
python3 -B tests/protocol/check_boundaries.py
python3 -B tests/docs/check_docs.py --public
bash benchmarks/arch_round1/profiles.sh
cargo test --locked
cargo test --locked -p security-integration-runtime --features pii
cargo test --locked -p ai-security-platform-runtime --features security-pii --lib
cargo build --locked -p ai-security-platform-app --bin ai-security-platform --features security-pii
bin=target/debug/ai-security-platform
python3 -B benchmarks/arch_round2/replay.py --binary "$bin"
python3 -B tests/protocol/mcp_wire_profile.py --binary "$bin" --report target/arch2/wire.json
python3 -B tests/protocol/pii_profile.py --native-only --binary "$bin" --report target/arch2/pii-current.json
```

## 判定口径

- 冻结的 LLM 416 条逐条比较响应摘要、状态、转发及改写。以请求 ID 分组，对照 416 个请求的有序事件类型、决策和策略 ID 序列分布，要求每组恰有一次检查。随机请求 ID 不作跨运行等值比较。
- MCP 520 条比较除耗时外的全部落盘结果字段，授权签发、消费、执行与不同凭证数量均为 520。这里覆盖正常单目标路径，不代表竞态验证。
- 并行默认测试 361 通过、17 忽略。启用 PII 的运行时 252 通过，集成运行时 89 通过、2 忽略。各套件存在重叠。7 个构建组合通过检查，仍有未使用代码等编译警告。MCP Wire 16 项通过。
- 初次 Native PII 测试 20 项中 3 项读取审计文件过早，上一轮网关单跑这 3 项也重现。测试改为按完整行等待目标事件数，最长 2 秒，无请求重试，原有断言保留。此等待仅用于异步观察记录，不能作为强制同步落盘延迟证明。
- 调整测试读取后，ARCH-1 Release 与本轮 dev 分别通过 20/20 项 Native PII 测试。原始计数和失败记录在 results 中。

## Release 对照

从仓库根目录运行以下两步。需要本机保留的 ARCH-1 Release 网关、原客户端、历史 SHA256 清单指向的二进制与语料缓存。首次运行后同名结果目录受保护。再次执行前应将本轮目录整体备份，在新的工作副本运行，保留原始结果。

```bash
./benchmarks/arch_round2/build.sh
./benchmarks/arch_round2/release.sh
```

脚本以新建的 `results/release/` 存放原始输出，拒绝追加到已有结果目录。报告可用 `python3 -B benchmarks/arch_round2/report.py` 重算。统计阈值只用于标记需要复核的样本，退出码涵盖脚本执行、协议行为一致性、审计与请求正确性、数据完整性。通过 `sha256sum -c benchmarks/arch_round2/SHA256SUMS` 核验归档。

本轮覆盖的 MCP 范围是单目标请求，未重构扇出、反向调用和任务恢复。RAG 仍独立选择检索策略，未将其并入模型外发检查。未更改鉴权、策略算法、Capability、SSE 跨窗口机制和审计写入语义。未评估 Android、外部 Presidio 或长时间生产负载。
