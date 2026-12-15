# 独立安全基线

从仓库根目录执行 `./benchmarks/security_round1/run_security_bench.sh`。需要 Linux、可绑定本机回环端口的环境、仓库 Rust 工具链与依赖、Python 3.10+、OpenSSL、GNU 工具和本地标签 bench-round4。使用仓库原有协议夹具和 Rust 负载程序。已有 results、报告和清单自动移入忽略的 archive.*。inventory 是 SEC-01 修复前盘点的原样快照，内部清单保留历史路径。diagnostics 为首次编译与单测预检。

- 执行前校验 R4 原始数据。优先使用校验过的本地原二进制，缺失时从标签独立重建并记录 rebuild-r4.log。重建不承诺字节相同。bin 不随 Git 分发。
- suite.py 读取 fixtures.jsonl，在临时目录中生成配置、有效测试凭证和回环服务。L2 每项以同一语义夹具重复，非独立随机总体。MCP counts 依次为工具执行、审批查询、签发、消费增量。end 是观察时的日志行界，完整日志在正常关机后读取。
- reliability.py 和 depth.py 用合法对照检查输入错误恢复、真实存储保留上限和断连。perf.py 对同机两份二进制交替压测。perf.jsonl.gz 单行一阶段，rows 每项为状态、全响应 ns、首内容 ns、响应校验布尔值。
- 从仓库根目录用 `python3 benchmarks/security_round1/report.py` 重算报告。用 `sha256sum -c benchmarks/security_round1/SHA256SUMS` 校验产物，另可检查 results/binaries.sha256 与 results/source.sha256。脚本成功仅表示执行及内置断言完成，各契约以报告和原始数据为准。
