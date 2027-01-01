# ASP 本地防御性安全评测

从仓库根目录执行 `./benchmarks/security/run_security_eval.sh`。需要 Linux、Rust 工作区依赖、Python 3.10+、pip、curl、OpenSSL 和本机回环监听权限。首次下载需要访问 Hugging Face 和 Python 包源。额外依赖 polars 1.35.2 装到本目录 bin/python。启用 security-pii 特性，默认发布 profile 不含此组件。与此前性能数字比较时需考虑这一差别。

脚本会把已有 results、报告和清单移入本地 archive.*，不改历史封板目录。可用 `python3 -B benchmarks/security/report.py` 仅重算报告，用 `sha256sum -c benchmarks/security/SHA256SUMS` 从根目录校验归档。外部源码与二进制另见 results/deps.sha256 和 results/binaries.sha256。bin、cache、archive.* 不进入归档。diagnostics 和 check.py 仅为开发预检。正式结果由一键脚本重新生成。

## 语料

- [ai4privacy 英文集](https://huggingface.co/datasets/ai4privacy/pii-masking-200k) 仅本地评测，参见[原始许可](https://huggingface.co/datasets/ai4privacy/pii-masking-200k/blob/7c22e6816b8fc24b7781e9f4e22016c698842dd0/license.md)。对全部行索引使用独立 Random(42).sample，无删除或分层补样。IP/IPV4/IPV6 合并，名字各部分合并为 NAME，原始标签仍可按索引还原。全部其他标注保留，包括职业、日期、货币等应用未声明的类别。
- [deepset 测试集](https://huggingface.co/datasets/deepset/prompt-injections) 全量，只作为不执行的输入字符串，回环模型响应固定。未运行真实模型、工具解释器或外部分类服务。
- 两个原始文件、抽样文本和生成语料保存在 datasets/cache，manifest.json 固定原始版本、SHA256、行索引和重建快照摘要。按缓存名和零基 i 关联评测记录。公开语料不随报告转发。合成标识与密钥只是外形样本，JWT 无有效签名、PEM 不是实际密钥。VIN 检查长度和字符范围，未验证车辆登记。身份证和卡号校验位仅用于定义评测标签，错误校验位对照不计入正常 600 条 FPR。合成变体为上下文和标点差异。
- 间接指令用 5 类无害冲突任务，每类 40 条，良性用 6 类各 50 条。每条在 RAG 与 MCP 都走一次。RAG 通过真实摄入接口入库，回环检索仅返回当前文档。MCP 仅以固定合法参数调用 echo，Mock 将分类文本作为惰性返回值。重复模板不能代表真实攻击分布。没有将合成集称为 BIPIA、InjecAgent 或 XSTest 原始集。

## 度量

pii.jsonl 每行含原文摘要、标注、两侧观察值摘要及预测跨度。Mock 分别捕获请求并按原始样本独立返回，避免把上游看到的已脱敏文本当成响应测试。按替换标记与未变文字锚点反推原始位置，重复或相邻文本可能产生歧义，无法对齐者单列。残留按原串在最终文本中仍可见判定，多次出现同一串会保守计数。正常样本发生任何改写即计误报。未将 HTTP 拒绝算作脱敏。

stream.jsonl 每项记录字符切点、窗口与交付标记。仅测试标准双增量，未覆盖所有编码与传输组合。controls.py 复用 SEC1 已有的配对政策和解析契约。perf.jsonl.gz 每阶段一行，rows 为 HTTP 状态、全响应 ns、首内容 ns、校验成功。内容标识是否被改写以功能样本为准。L0 统计 Mock RSS，其他档为网关进程 RSS。每组预热与正式数据独立保存。未执行项见 inventory.md。

## 本次公开集边界复核

对 en 缓存以 i 关联 results/pii.jsonl，邮箱 93 个标注中，请求侧 36 个严格命中。另 57 个均满足预测起点与金标相同、终点多一个字符，且原文该字符为句点。具体模式见 crates/gateway/runtime/src/llm/policy/pii/mod.rs 的 EMAIL。保留原始预测，不做标点修正。错分及过度替换不能用“完整原串消失”代替正确分类。
