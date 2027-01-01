# ARCH-4.5.8 复核入口

[报告与边界](report.md) · [执行契约](../../../docs/protocol/execution-record-contract.md) · [治理计划](../../../docs/protocol/security-governance-plan.md)

在仓库根目录运行 `./benchmarks/arch_round4/arch458/check.sh`。脚本第一行输出本次结果目录，保留全部原始日志。依赖 Python 3.11 或更新版本、仓库 Rust 工具链和本机回环监听权限。不要用 Python 优化模式跳过断言。脚本自动清除账本、线程栈和期限环境覆盖，关闭进程转储。已有两份最新构建时可用 `--built` 仅运行进程测试。

完整流程后可独立从日志和物理事件复算，参数改为所需结果目录。仅运行 `--built` 的目录不含并行单测日志。

```bash
python3 -B benchmarks/arch_round4/arch458/review.py benchmarks/arch_round4/arch458/results/check-iYCx0Iwx
```

| 入口 | 作用 |
|---|---|
| sampling.py | 账本关闭及 V3 开启，检查模型调用、反向回答、任务结果和退出码 |
| retry.py | 模拟 A2A 提交后返回 500 或断连，保留只读重试对照 |
| mcp.py | 对照 V2、V3 任务受理和无响应工具的上游副作用 |
| failures.py | 用私有副本核对拒绝、指标、告警及文件摘要 |
| verify.py | 从 V3 独立上游计数、动作审计与物理流核对授权引用 |
| recovery.py | 仅修改临时副本，检查网关拒绝不一致的终态与回执 |
| review.py | 只读复算完整结果，检查两种构建、逐次终态、恢复及期限统计 |

历史脚本和样本只读。首次失败与中间构建保留作归因，最终复测目录见报告。除脚本自动运行的检查，另用 Debug 重跑 V3、原始 Sampling 夹具，执行 llm-edge 与 mcp-edge 的独立编译检查。
