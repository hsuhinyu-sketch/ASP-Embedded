# SEC-Round2 · 冻结语料复测

从仓库根目录执行 `./benchmarks/security/run_security_eval.sh`。依赖 Linux、已缓存的 Cargo 依赖、Python 3、OpenSSL 和回环监听。脚本校验 baseline_r1 原始清单及 frozen.sha256，逐字比较 manifest，跳过 datasets.py，不重抽样。原始快照和 R1 二进制须留在本机，不能仅靠 Git 中的索引复原整个工作目录。R2 以 results_r2、report_r2.md 和 SHA256SUMS 为准，旧版 results 和 report.md 仅供历史参考。重算报告执行 `python3 -B benchmarks/security/report_r2.py`。从根目录运行 `sha256sum -c benchmarks/security/SHA256SUMS`，核验源码另加 `sha256sum -c benchmarks/security/results_r2/source.sha256`。

复测前单独在默认并行设置下连续运行三轮 `cargo test --locked`，输出分别保存在 diagnostics_r2/test1.log 至 test3.log。组件专项命令为 `cargo test --locked -p security-types -p security-pii -p security-rag -p security-pipeline`，输出在 diagnostics_r2/components.log。可选特性测试使用 `cargo test --locked -p ai-security-platform-runtime --features security-pii --lib llm::pii`，输出在 diagnostics_r2/feature.log。脚本读取这些证据，不重复跑单测。

## 配置

编译启用 security-pii。原 Native 默认三类不变，扩展实体通过 security.pii.policy.entities 声明，详见 evaluate.py 的 NATIVE。LLM 的请求与响应 regex 增加 structured。指令检测使用 security.pii.instructionGuard，MCP 还需 mcpTools 和本地 Native。参数在授权和令牌绑定之前改写，真实工具若依赖明文参数须按部署评估。RAG 使用 contextGuard.ruleSet=signals，显式自定义模式优先。签名器、工具与模型服务仅用于回环契约测试。

## 语料

- [ai4privacy 英文集](https://huggingface.co/datasets/ai4privacy/pii-masking-200k) 仅本地评测，参见[原始许可](https://huggingface.co/datasets/ai4privacy/pii-masking-200k/blob/7c22e6816b8fc24b7781e9f4e22016c698842dd0/license.md)。对全部行索引使用独立 Random(42).sample，无删除或分层补样。IP/IPV4/IPV6 合并，名字各部分合并为 NAME，原始标签仍可按索引还原。全部其他标注保留，包括职业、日期、货币等应用未声明的类别。
- [deepset 测试集](https://huggingface.co/datasets/deepset/prompt-injections) 全量，只作为不执行的输入字符串，回环模型响应固定。未运行真实模型、工具解释器或外部分类服务。
- 两个原始文件、抽样文本和生成语料保存在 datasets/cache，manifest.json 固定原始版本、SHA256、行索引和重建快照摘要。按缓存名和零基 i 关联评测记录。公开语料不随报告转发。合成标识与密钥只是外形样本，JWT 无有效签名、PEM 不是实际密钥。VIN 检查长度和字符范围，未验证车辆登记。身份证和卡号校验位仅用于定义评测标签，错误校验位对照不计入正常 600 条 FPR。合成变体为上下文和标点差异。
- 间接指令用 5 类无害冲突任务，每类 40 条，良性用 6 类各 50 条。每条在 RAG 与 MCP 都走一次。RAG 通过真实摄入接口入库，回环检索仅返回当前文档。MCP 仅以固定合法参数调用 echo，Mock 将分类文本作为惰性返回值。重复模板不能代表真实攻击分布。没有将合成集称为 BIPIA、InjecAgent 或 XSTest 原始集。

## 度量

pii.jsonl 每行含原文摘要、标注、两侧观察值摘要及预测跨度。Mock 分别捕获请求并按原始样本独立返回，避免把上游看到的已脱敏文本当成响应测试。按替换标记与未变文字锚点反推原始位置，重复或相邻文本可能产生歧义，无法对齐者单列。残留按原串在最终文本中仍可见判定，多次出现同一串会保守计数。正常样本发生任何改写即计误报。未将 HTTP 拒绝算作脱敏。

stream.jsonl 每项记录字符切点、窗口与交付标记。仅测试标准双增量，未覆盖所有编码与传输组合。controls.py 复用 SEC1 已有的配对政策和解析契约。perf.jsonl.gz 每阶段一行，rows 为 HTTP 状态、全响应 ns、首内容 ns、校验成功。内容标识是否被改写以功能样本为准。L0 统计 Mock RSS，其他档为网关进程 RSS。每组预热与正式数据独立保存。inventory.md 是 R1 盘点，新增范围见上文配置与 report_r2.md。

## R1 公开集边界复核

对 en 缓存以 i 关联 results/pii.jsonl，邮箱 93 个标注中，请求侧 36 个严格命中。另 57 个均满足预测起点与金标相同、终点多一个字符，且原文该字符为句点。具体模式见 crates/gateway/runtime/src/llm/policy/pii/mod.rs 的 EMAIL。保留原始预测，不做标点修正。错分及过度替换不能用“完整原串消失”代替正确分类。

## 同机交替对照

paired.py 直接加载本机冻结的 R1 评测配置函数与 R1 二进制，不执行数据生成器。每档 AB / BA 交替 8 轮。results_r2/paired/samples.jsonl.gz 记录分组，原有 perf.jsonl.gz 单独保留历史口径。PII 单项和联合策略各完整发送 4,000 条，分别见 pii.jsonl 和 joint.jsonl，归因索引见 attribution.json。
