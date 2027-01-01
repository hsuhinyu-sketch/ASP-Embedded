# ARCH-4 验收复核包

所有命令从仓库根目录执行。需 Linux、本地回环、Rust 锁定依赖、Python 3、原始数据、清单中匹配的历史与候选二进制。签署判断见 [报告](report.md)。

## 离线核对

```bash
set -euo pipefail
d=benchmarks/arch_round4/acceptance
sha256sum --quiet -c "$d/SHA256SUMS"
sha256sum --quiet -c "$d/results/binaries.sha256"
python3 -B "$d/review.py" "$d/results" | diff - "$d/results/summary.json"
python3 -B "$d/frozen.py" "$d/results/frozen" offline
```

review.py 独立读取原始记录，不调用旧版统计和报告代码。先验证各轮归档、候选源码与二进制，再按文件内编号检查尝试和终态、按 requestId 检查交付。性能从每次负载响应的纳秒样本按最近秩重算，内存由预热后逐秒 RSS 计算协方差斜率。G03 使用 ARCH-2 已登记的稳定字段，比较冻结 ARCH-1 结果。旧版源码清单反映其当时工作区，不能用当前源码替代。校验和用于检测文件变化，不提供外部身份签名。

## 从头复测

```bash
./benchmarks/arch_round4/acceptance/run.sh
```

每次新建 review-XXXXXXXX 目录。入口复用冻结的回环夹具、独立客户端及独立统计。退出 2 表示证据已收集但存在 HOLD。其他执行错误见阶段日志。原始恢复测试单独保存 recovery.exit，失败仍继续对账。结果 NEEDS_REVIEW 需人工审核，工具不会自动签字。请在无其他重负载时运行。历史工具依赖严格匹配的版本，脚本不负责重建缺失版本。

- results 记录首轮逐项复核。review-* 为独立目录的一键复跑。两者分开统计。静态检查 results/checks、协议与恢复原始记录、extra 的三态策略和受限存储、pair1 与必要的 pair2、frozen 的稳定字段回放均可分别检查。
- deadline.py 为独立观察器，使用同一个本地 Gateway 启动夹具、独立的 HTTP 服务和客户端。握手后等待 Mock 收到请求并核查意图，再发 SIGTERM。每次重启核查前缀未改写且只有一个终态和一次交付。计时从发信号到客户端结束并等待进程退出，包含调度误差。HTTP 内容只保存成功标记、大小与状态。
- 复用运行记录 G01、G02、G08 和相邻版本性能，重跑契约测试、文档、Schema、架构边界、MCP OpenAPI、PII 集成、冻结投影、策略、协议、强审计、故障与跨轮短压。未复跑 15 分钟长稳或重新构建业务二进制。首次逐项流程的恢复退出码按实际命令结果手记，一键流程直接捕获退出码。
- 归档仅面向内部复核，含合成身份、请求摘要和日志。发布时应使用汇总报告，避免公开原始追踪信息。
