# ARCH-4.2 传输尝试账本试验

从仓库根目录运行 `./benchmarks/arch_round4/dispatch/run.sh`。依赖 Linux、Rust、Python 3、系统 libcrypto、可用本地回环、ARCH-3 归档和本机参照二进制。脚本使用原有 Release 构建缓存，复制到 target/arch4/gateway。每次新建 results 子目录。仓库以前的 ARCH-4.1 入口用于开工前源码，改动后应使用本目录入口。校验历史归档指纹时不要求旧源码与新实现相同。

## 启用和关闭

仅测试进程设置 ASP_EXECUTION_JOURNAL，值为独立、私有目录中的绝对文件路径，不能与其他日志或状态库共用。父目录 0700，文件由网关创建。默认关闭。已启用的部署若要回退，先停止准入、排空和核对未决操作，受影响操作未核清前保持停用。保管旧文件，禁止截断、删除或通过更换文件解除未知状态。容量和恢复时间见 [试验预算](budget.md)。

## 原始数据

- probe/single.jsonl、multi.jsonl 分别是单目标及多目标场景的完整合成账本，含初始化请求。cases.jsonl 按业务场景记录对应窗口、Mock 接收数、响应状态及过滤标记。不同文件的 id 从 1 独立编号。
- summary.json 记录 Mock 调用和业务效果计数、逐次追加耗时及最近秩 P99。耗时由 StateJournal::append 调用前后采样，包含编码、写入和 sync_data，排除互斥锁等待和首次文件头写入。无吞吐基准含义。
- 临时签名材料、网关配置和未经筛选的网关日志随临时目录销毁。夹具是确定性协议情景，端口、内部请求 ID、时间和临时签名密钥动态生成。没有对外网络服务依赖。

## 记录解释

单文件首先写 executionJournal 版本头。intent 和 end 共享单调递增的文件内 id，按文件加 id 关联，不能依赖相邻行。前者记录受保护传输的意图，后者记录最后可证实的传输事实。它们是 ARCH-4.1 的局部投影。既有授权时间线继续负责主体、动作和策略证据，可用 requestId 关联。intent 先于最后一次时效复核，单独出现时不证明已发送。MCP 的 inputDigest 是进入适配器前的请求摘要，目标是逻辑 server。LLM 的 targetDigest 来自路由目标，不额外缓存正文，inputDigest 为空。

| 观察结果 | 可证实范围 |
|---|---|
| notSent | 进入发送路径前放弃 |
| unknown、recoveredUnknown | 观察被取消、流无匹配响应或恢复时未闭合，不得推断副作用 |
| transportError、bodyError | 适配器或正文读取出错，外部业务结果未知 |
| bodyComplete | 上游 HTTP 正文结束，另核状态码。不能证明模型语义、SSE 终态或下游收到完整正文 |
| rpcResult、rpcError、toolError | ID 匹配的工具侧协议返回，位于输出过滤前。不能证明事务提交 |
| taskAccepted | 收到创建任务响应，任务最终状态另查 |

结果写入失败保留错误告警，底层日志故障后拒绝后续准入。已经发生的操作不能撤销。恢复只补未配对意图，不会自动调用上游，也不替代原有重试策略、外部幂等键或人工对账。当前没有提供生产级跨进程重复调度隔离。
