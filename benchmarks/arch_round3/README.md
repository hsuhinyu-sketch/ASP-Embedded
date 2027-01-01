# ARCH-3 验证说明

本轮聚焦 MCP 单目标和扇出发送、跨协议出口目标选择、异步工具任务最后一次本地检查。实现边界见 [架构说明](../../docs/architecture/README.md)。测试命令从仓库根目录运行。

- Linux、本地回环、OpenSSL、Rust、Python 3，使用已有的 ARCH-2 Release 网关、ARCH-1 负载客户端以及本地冻结的安全语料。历史清单只读。
- `./benchmarks/arch_round3/run_all.sh` 串联静态检查、Rust 测试、七种构建组合、Release 构建与回环验证。已有归档时请在独立工作副本运行，保留本目录脚本，移出 results、report.md 和 SHA256SUMS。单独重算统计用 `python3 -B benchmarks/arch_round3/report.py`。
- 本次 Rust 测试、构建检查和 Release 编译分步执行。回环测试使用 `verify.sh`，测试框架的临时诊断目录位于 target/arch3。归档包括各套件 JSON、运行日志、MCP 回放与原始性能采样。测试套件存在重复用例。
- `sha256sum -c benchmarks/arch_round3/SHA256SUMS` 核验归档。results/inputs.sha256 与 results/binaries.sha256 额外校验本机输入和二进制。版本字符串只标识基准提交和构建轮次，未提交源码请以文件摘要区分。
