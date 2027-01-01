# SEC-3.1 流式内容投影回归

从仓库根目录执行。需要 Bash、Rust 工作区依赖、GNU Coreutils、Python 3.11+、仓库现有协议测试的签名依赖和可监听的回环端口。脚本使用本机上游及真实网关，无外部模型调用。

```bash
./benchmarks/sec3/sec31/check.sh
```

每次新建 `results/run-XXXXXXXX/`，终端第一行给出目录。脚本执行 LLM 包测试、Runtime 库测试、默认包测试、仅数据特性编译及启用 security-pii 的 Debug 和 Release 构建。随后运行投影回环、逐条交付对账和 ARCH-4.5.8 功能回归，验证本次输出的校验清单。历史功能脚本只读复用，V3 仅由测试进程显式启用。

## 复核留档

```bash
d=benchmarks/sec3/sec31
r="$d/results/run-kjHbO5Mj"
sha256sum --quiet -c "$d/SHA256SUMS"
sha256sum --quiet -c "$d/input.sha256"
python3 -B "$d/verify.py" "$r/release" "$r/debug"
python3 -B "$d/compare.py" "$r/release"
python3 -B benchmarks/arch_round4/arch458/review.py "$r"
```

`input.sha256` 记录本轮相关源码与测试输入。工作区中还有早期阶段尚未提交的工作，仅有 HEAD 无法还原该工作树。目录清单覆盖留档时的文件，新运行有独立清单。结果中的 `binary.sha256` 指向本地构建目录，重新构建后应以对应运行保存的哈希核对身份。

## 证据含义

- `fixtures/cases.jsonl` 定义 22 个合成场景。每条都按逐事件、合帧、CRLF 空行拆分发送，另选 3 条逐字节发送。HTTP 写入分片不能保证与网关的读取分片一一对应。Rust 单测额外强制覆盖混合 UTF-8 与多行事件流的每个二分切点。
- `probe.py` 只使用字面测试标记 `QA_RESERVED`，测试流式归属及交付。每条请求均使用有效测试身份，串行执行。原始 `cases.jsonl` 的 `provider` 是计划发送的 SSE 正文，`client` 是客户端读出的 HTTP 正文，均按 Base64 保存。二者不含 HTTP 分块长度。客户端观察不到网关停止读取后的上游实际发送量。
- `verify.py` 从原始字节重建事件与逻辑内容。按串行请求顺序核对 intent，按执行 ID 关联 sendStarted、end，按 requestId 关联唯一 delivery。逐条核对实际响应体、业务前缀及终止原因。测试客户端的观察不写回网关回执。
- `results/arch458/` 为修改前 Release 的实际对照。仅当另有 ARCH-4.5.8 对应哈希的旧二进制时，才可用 `python3 -B "$d/probe.py" "$old_binary" "$new_directory" --baseline` 另存旧版复跑。该参数保留不符合预期的行。日常回归不依赖旧可执行文件。`compare.py` 检查封存的旧版哈希、样本顺序、上游字节与调用次数，并区分不完整响应、误拦与未按预期阻断。
- 原始开发日志含修改前失败的四项测试、首次编译诊断及 CRLF 新增回归的失败记录。最终验收使用独立运行目录。详见[报告](report.md)与[内容契约](../../../docs/protocol/streaming-content-contract.md)。
