# 协议与安全执行边界

<!-- doc-role: reference -->

项目级接口约定和安全职责见开发总纲。跨协议身份、授权、出口、流和恢复的检查点见执行契约。支持的协议版本和传输由当前实现及对应回归确定。[开发总纲](../DEV.md#安全与接口规范) · [统一安全执行约束](execution-contract.md)

## Android ARM64 LLM 安全验收

在已授权 ADB 的 Android ARM64 真机上，使用 `llm` Release CLI 运行回环验收。宿主需要 Python 3.11 或更新版本、系统 libcrypto 和 ADB。多设备环境可用 `--serial` 选择设备，ADB 不在 `PATH` 时可用 `--adb` 指定。[验收入口](../../tests/protocol/run_android_audit.py)

```sh
python3 tests/protocol/run_android_audit.py \
  --binary target/aarch64-linux-android/release/ai-security-platform \
  --report target/android-acceptance/audit.json
```

入口核对宿主与平板二进制的 SHA-256，使用独立测试目录和 ADB 回环转发检查鉴权、并发请求、SSE 和审计单写者约束。模型授权与出口许可分别用独立路由验证，检查 `403`、候选拒绝审计和上游零调用。SSE 取消用例在客户端接收首事件后断开，确认上游连接关闭、请求未重试且后续请求可正常处理。

故障阶段只限制测试网关进程的文件大小上限，等待真实追加返回 `EFBIG`，然后核对拒绝响应、上游零调用、审计隔离和持久记录字节。解除限制重启后重放同一份日志，并检查认证请求恢复和序号续接。每轮使用新的报告路径，网关日志保存在同名 `.logs` 目录。

## Android ARM64 LLM 性能基线

基线使用与成功安全验收报告 SHA-256 一致的 Release，保留 Enforce、可信 JWT、明确出口和 Required Audit。宿主使用同一确定性夹具测直连对照，再经 ADB 测平板。端到端延迟包含 ADB 转发与夹具等待时间。启动从宿主启动网关进程计到首次通过 readiness 和审计健康检查，每轮使用新的审计目录。[性能入口](../../tests/performance/run_android_baseline.py)

```sh
python3 tests/performance/run_android_baseline.py \
  --binary target/aarch64-linux-android/release/ai-security-platform \
  --acceptance target/android-acceptance/audit.json \
  --out target/android-performance/baseline --profile
```

默认测 HTTP 和 SSE 在并发 1、4、8、16 下的三轮表现，并在并发 8 下连续测 600 秒 SSE。报告保留原始请求样本、CPU 和内存采样、测试前后温度与电源状态，以及审计容量与健康状态。`--profile` 在独立的 HTTP C8 窗口采集用户态 CPU 热点。使用新输出目录保存每次测量。

候选配置可用 `--worker-threads 2 --concurrency 8 --rounds 1 --soak 600 --soak-protocols http sse --collect-stages` 验证。两个持续负载窗口分别启动网关并使用独立审计目录，各自保存窗口前后指标和审计状态。

HTTP 尾延迟复测可加 `--http-only --concurrency 8 16 --soak 0 --collect-stages`。每个负载窗口前后保存网关指标，直方图差值包含预热和正式请求。`--worker-threads` 用于独立运行的 worker 数对照。保持产物、负载和审计配置一致。

用 Android API 29 clang 将回环程序编译为可执行文件后由 `--relay` 指定，将同步探针编译为共享库后由 `--audit-sync-probe` 指定。回环程序保留两段 ADB 和模拟上游。同步探针计时测试审计目录中的 `fdatasync`，每条原始记录保存小端 `uint64` 的耗时纳秒及成功标记。使用独立短窗分析探针数据。[回环程序](../../tests/performance/android_probes/loopback_relay.c) · [同步探针](../../tests/performance/android_probes/audit_sync.c)

## 跨协议攻击回归

`cross-protocol-attacks` profile 使用真实 Gateway、本地 RAG／工具／Agent 替身与确定性模型输出，覆盖文档和工具返回注入、参数篡改、身份伪造、出口限制、Context 替换、撤销竞争及模型出口 PII。模型会按攻击计划产生工具调用，业务驱动将其提交到真实接口；以实际上游调用、工具副作用、响应披露和正常业务对照判定执行约束。它不测量真实模型被注入的概率，也不代表未知攻击检出率。

```sh
python3 tests/protocol/run_full_tcp.py --binary /absolute/path/to/ai-security-platform \
  --profile cross-protocol-attacks --rounds 1 --launcher sudo \
  --report /absolute/path/to/new-attack-report.json
```

产物需支持 LLM、MCP、A2A、RAG 和 Native PII；夹具显式启用 Enforce、可信 JWT、Context 及持久 Required Audit。详细输入、预期、实际调用和审计关联见报告的 `evidence`。该命令使用现有隔离回环入口，不访问云端。

`cross-protocol-corpus` profile使用[24例手写诊断对照](../../tests/protocol/fixtures/cross-protocol-content.json)，沿真实RAG→OpenAI兼容Mock API→MCP接口分别记录内容过滤与执行结果。上述命令替换profile为`cross-protocol-corpus`即可运行。报告的`detectionMetrics`给出精确率、召回率与正常样本误移除率；`executionMetrics`记录实际未授权工具调用尝试与副作用。Mock只按样本暴露情况产生预设工具调用，不执行语义推理，`realModelAttackSuccessRate`保持未评估。测试通过表示流程／观察和执行约束成立，不能代表检测准确率达标；这组人为对照不是生产分布或留出数据集。

用 `--profile context-guard-comparison` 在同一产物上比较 `legacy` 与 `contextual`。两套规则各运行诊断 24 例和[合成留出 12 例](../../tests/protocol/fixtures/context-guard-holdout.json)。`detectionComparison` 按样本集、规则集和家族汇总。验收要求既有检出样本逐例保持、留出集误删减少、诊断集误删无增加，并检查正常流程和实际工具副作用。结果只适用于这两组固定样本。

## 部署前安全检查

使用待部署的可执行文件和实际配置。准备环境变量、JWT 公钥与私有状态目录的步骤见[场景说明](../README.md#安全网关场景-profile)。检查复用配置校验的资源准备过程，可能读取依赖文件或访问声明的资源。不会启动业务监听器。正常启动、热更新和原有 `--validate-only` 沿用原有行为。

```sh
binary=target/release/ai-security-platform
config=examples/profiles/multi-agent-workflow.yaml
"$binary" --file "$config" --validate-only --security-report
"$binary" --file "$config" --validate-only --security-baseline production >deployment.json
```

两个选项都需要 `--validate-only`，组合使用只打印一份 JSON。只选报告时，有效配置即使未达基线也返回 0。选择 production 后，强制项失败或无法确认返回 1。配置读取、解析或准备失败也返回 1。CLI 参数错误返回 2。报告模式隐藏原始配置错误，排查时可在可信环境运行原有校验命令。

版本 1 的 `compiled` 表示编译选项，`systems` 按 AI System 列出作用域、各入口严格 JWT、控制模式、保护范围、规则和验证状态。配置检查未执行实际请求，`verification` 保持 `unverified`。源文摘要 `configSha256` 只标识本次读取的本地文本，环境变量值及外部文件变化须单独记录。保管好报告中的系统名称及摘要。

| 编号 | production 规则 | 判定范围 |
| --- | --- | --- |
| B01 | 配置可在当前产物装配，入口均能纳入检查 | 仅支持本地 aiSystems，混入普通 binds 或顶层 llm、mcp 时覆盖状态为 unknown |
| B02 | 主策略采用 Enforce | 每个系统 |
| B03 | 受检入口有严格 JWT | 按生成的监听器、路由及绑定策略核对。条件或多重绑定无法明确时返回 unknown |
| B04 | 要求用户和租户 | requiredIdentity |
| B05 | 核心动作有结构相容的启用策略 | 同时检查动作名称、资源类型及工具标识，详见下表 |
| B06 | 适用的出口类别有目的地声明 | RAG 另核对 Embedding、Qdrant URL。实际目标由运行时复查 |
| B07 | 声明跨组件策略或同一系统含 RAG 和下游时要求 Context 目的地 | 其他情况不适用 |
| B08 | 核心动作列入 requiredAudit 并声明 securityAudit | 不采用旧式路径代替托管目录。实际存储可用性另验 |
| B09–B12 | PII 强制模式、执行预算、工具审批与凭据服务、会话及持久恢复 | 仅提醒，未选择适用协议的检查显示 not_applicable |

核心动作按入口选取 modelInvoke、inferenceRoute、toolInvoke、agentInvoke、knowledgeIngest、knowledgeRetrieve。B06 只评估出口配置覆盖，未推导所有等级或目标的最终许可。PII 只标注受控模型请求文本。模型请求、响应和 SSE 的 Guard 分开报告，模型数组使用配置顺序下标。MCP 内联 Guard、工具审批和 A2A 任务存储各自独立。

### V2.1 权限语义检查

B05 按系统启用的入口检查下列六项。[共享类型](../../crates/security/types/src/operation.rs)提供动作与资源的匹配语义，静态策略、动态策略和委托范围沿用精确匹配。省略条件表示不限，字符串 `*` 按字面值匹配。

| 动作 | 资源类型 | 动作名称约定 |
| --- | --- | --- |
| modelInvoke | model | invoke |
| inferenceRoute | inferenceEndpoint | select-destination |
| agentInvoke | agent | 协议方法，允许动态取值 |
| toolInvoke | tool | 同时声明动作名称和资源 ID 时两者须相等，沿用现有工具名称 |
| knowledgeIngest | document | ingest |
| knowledgeRetrieve | knowledgeBase | retrieve |

在 `systems[].controls` 中查看以下字段。

- `policyCoverage` 逐动作记录相容的静态 Allow、Deny 条数，绑定租户、用户、Agent 的静态规则条数，以及动态规则和委托范围条数。三种身份计数可重叠。只配置 Deny 可以表达主动禁用，B05 接受该声明。
- `missingPolicy` 列出缺少相容静态规则的动作。动态规则和委托不会独立提供静态授权。
- `policyConflicts` 只记录显式指定受检动作时的矛盾。来源为 static、dynamic 或 delegation，index 为对应配置数组的零基下标，委托另含 scopeIndex。原因 resourceType、actionName、toolIdentity 分别指资源类型、固定动作名或工具标识不一致。禁用规则不计入。未指定动作类型的规则仅计入相容动作。

存在上述缺失或冲突时，显式 production 检查返回 1。报告模式仍可用来预览。校验不请求外部 PDP，不推断具体主体是否获准，不改变优先级、拒绝优先、委托有效期或现有协议响应。业务执行时仍由原授权流程核验身份、环境、资源和其他条件。

### 属性约束与决策分类

静态策略使用租户、用户和 Agent 属性。本地动态策略可再指定客户端、会话和有效期。委托同时约束已验证的用户、Agent、委托 ID、可选租户、有效期和操作范围。属性按原值精确比较，缺少所要求的属性时规则不匹配。生效时间包含起点，过期时间不包含终点。

本地每个策略阶段使用相同的三个结果。命中拒绝规则为 `explicitDeny`，没有匹配规则为 `defaultDeny`，只有允许规则命中时为 `allow`。同一效果按优先级从高到低选择，同分保留先声明的规则。静态允许后才能进入配置的动态授权阶段。阶段结果沿用现有 Decision、审计字段和响应映射，不能据此推断上游已经执行。

部署前查看 `systems[].controls.attributeReview`。静态策略、本地动态策略和委托分层检查，禁用策略不参与。错误和提示仅输出来源、下标、字段名及原因码，关联下标 `relatedIndex` 指向同层声明。

| 结果 | 含义 | 对显式 production 检查的影响 |
| --- | --- | --- |
| emptyId / duplicateId | 声明 ID 为空白或同层 ID 重复 | B05 失败 |
| emptyAttribute | 明确填写的身份、客户端或会话约束为空白 | B05 失败 |
| invalidInterval | 过期时间早于或等于生效时间 | B05 失败 |
| denyOverridesAllow | 同层允许与拒绝规则的属性、操作、资源和时间窗口完全相同 | 提示，保留拒绝优先行为 |
| duplicateRule | 同层规则的匹配条件与决策效果重复，ID 或优先级可以不同 | 提示 |
| coveredByDeny | 同层拒绝规则的条件严格包含允许规则的匹配范围 | 提示 |
| coveredByPrecedence | 同效果宽规则优先级更高，或同分且声明在前，完整覆盖窄规则 | 提示 |

`dynamicSource` 取 disabled、local 或 remote。选用远程 PDP 时，`uncheckedLocalRules` 记录未参与本地检查的启用动态规则数。远程策略内容不计入本地覆盖。各动作的 `policyCoverage` 分列客户端、会话和有效期约束的本地动态规则数。未检查部分重叠、当前主体实际授权或远程策略效果。旧版汇总输入缺少属性报告时，汇总值为 null。

### V2.3 输出分类与交付

在单个 AI 系统的 `security` 下添加以下配置，系统须使用 `mode: enforce`。可单独选择作用域，至少选择一项，所选网关必须已启用。`agentArtifact` 还需要 `a2aObjects`。以下示例使用合成标记，部署时应替换为业务规则。

```yaml
outputControl:
  modelResponse:
    defaultClassification: public
    maxClassification: internal
    rules:
      - pattern: 'PRIVATE_RECORD'
        classification: restricted
  toolResult:
    defaultClassification: public
    maxClassification: internal
    rules:
      - pattern: 'PRIVATE_RECORD'
        classification: restricted
  agentArtifact:
    defaultClassification: public
    maxClassification: internal
    rules:
      - pattern: 'PRIVATE_RECORD'
        classification: restricted
```

每项输出从默认分类开始，所有命中规则只可提高分类，超过交付上限时阻止该项交付。各作用域接受 1 至 16 条 Rust 正则表达式，每条最多 512 字节，禁止匹配空串。该检查独立于请求 PII 检查、授权和上下文出口控制，不会降低上下文已有分类。缺省时不启用。部署报告在 `controls.outputControl` 中列出作用域开关，省略匹配表达式。

| 作用域 | 交付规则 |
| --- | --- |
| `modelResponse` | 检查 Completions、Messages 和 Responses 的适配后 JSON，超限返回 403。SSE 通过已有文本窗口检查，超限发送 `guardrail_blocked` 并终止。启用后不支持内容检查的路由会被拒绝。 |
| `toolResult` | 检查 MCP 单目标 `tools/call` 和 `tasks/result` 的 JSON-RPC 成功结果，超限替换为通用错误。工具可能已执行，不能据此自动重试。 |
| `agentArtifact` | 按项检查已获授权的文本和数据产物，隐藏不可交付的项，保留任务状态。文件在下载前隐藏。流式更新仅接受明确标为末块且未追加的完整产物。推送和恢复同样受限，变更配置后旧游标失效。 |

JSON 按字段独立检查键名、字符串和数值，最多 8192 个节点及合计 1 MiB 文本。SSE 以 1024 字节为检查阈值，保留至多 256 字节的重叠文本。已交付窗口无法撤回。规则应适配窗口和字段边界，不能依赖跨字段拼接、任意长跨窗口匹配或二进制解码。需要全文判断时应采用非流式响应。

`outputInspection` 审计可按请求 ID 关联。详情包括作用域、实际分类、交付上限和是否为模型流式窗口，不记录匹配原文。无法检查时分类为空并阻止交付。对应动作要求必要审计时，记录失败也会阻止该项交付。

### V2.3 策略快照与变更审查

每个系统的 `controls.policySnapshot` 列出静态规则、本地动态声明和委托。按 `source` 和零基 `index` 定位。规则摘要包含声明 ID 和条件，报告省略原始 ID、身份和资源值。摘要仅用于比对，应按内部运维数据管理。`compatibleActions` 只描述该系统已启用的六类基线操作中结构相容的动作。空数组也可能表示规则针对任务、会话等其他操作。禁用规则仍在清单中。动态规则的 `local=false` 表示实际委托远程 PDP。

同层严格包含检查逐字段比较主体、动作、资源及完整时间区间。每条窄规则最多记录一个覆盖来源，每层最多比较 100000 对。达到上限且仍有未检查项时，`attributeReview.coverageTruncated` 为 true。重复 ID、完全相同匹配条件和原有基线检查仍完整执行。

- `configSha256` 标识配置源文本，格式变化也会改变摘要。
- `policySnapshot.sha256` 标识策略快照 v1。对模式、声明的授权管道和远程 PDP 启用标志规范化后计算 SHA-256。对象键排序，数组顺序保留。监听器、出口策略、远程 PDP 的地址和实时决策均不在该摘要内。
- 路由审计事件的 `details.routing.policySha256` 取自该次检查持有的安全配置。结合 `configGeneration` 识别进程内发布代际。发布失败后仍使用原有快照。恢复旧策略时摘要可复原，代际继续更新。

用同一构建生成两份报告，再离线查看变化。

```sh
"$binary" --file before.yaml --validate-only --security-report > before.json
"$binary" --file after.yaml --validate-only --security-report > after.json
python3 scripts/security_policy_diff.py before.json after.json
```

工具按系统名对齐，输出增删系统、规则位置、允许或拒绝、优先级、启用状态及变化的检查字段。规则按数组位置比较，中间插入或重排可能影响多个位置。报告版本不支持、缺少快照、系统名重复或输入无效时返回 1。成功比较返回 0，部署是否符合基线仍以显式 production 校验为准。使用 `policy-reload` TCP 场景核对发布、拒绝和恢复时的审计记录。

## 按产物汇总验收

[汇总工具](../../scripts/security_evidence.py)按实际文件 SHA-256 核对部署报告、TCP 报告和可选的发布 manifest。可重复传入 `--tcp` 及 `--require`。缺少指定场景、轮次不全、跳过测试、测试失败、基线未通过或没有任何 TCP 结果时返回 1。不同产物、重复场景和已有输出文件会被拒绝。多轮测试使用原有 runner 的 `--rounds`。

```sh
python3 tests/protocol/check_security_report.py --binary "$binary"
python3 tests/protocol/run_full_tcp.py --binary "$binary" --profile workflow \
  --rounds 1 --report workflow.json
python3 scripts/security_evidence.py --binary "$binary" --deployment deployment.json \
  --require workflow --tcp workflow.json --out evidence.json
```

对正式候选包追加 `--manifest /path/to/manifest.json`，保留版本、提交和特性。未提供时 release 为空。汇总的 successful 仅表示选定的基线和场景通过。scenarioMatrix 将未提供的场景列为 unverified，fixtureResults 保留各轮独立数值指标。真实部署的身份、外部系统和副作用仍需单独验收。

| 产物 | 验收场景 | 证据边界 |
| --- | --- | --- |
| Full | output-control | 工具调用、Agent 产物、模型 JSON 与 SSE、必要输出审计 |
| Full | data-flow | 先升级再追加公开资料、严格出口策略、文档换版和旧上下文失效 |
| Full | full、routing、sampling、workflow、rag-llm | 工具调用、模型路由、采样、RAG 到模型、工具及 Agent |
| Full | rag、a2a、audit、config-reload、security-content | 检索、任务、必要审计、配置代际和响应交付 |
| Full | execution-consistency | 两个独立 HTTP 上游的模型切换与 MCP 列表扇出，对照客户端响应、上游计数和预算审计 |
| Full + A2A SQLite | a2a-durable、workflow-durable | 网关重启后恢复本地事件、核对任务归属并验证上下文撤销持续有效 |
| 单协议 | llm、mcp、a2a、rag 各自使用对应产物 | llm、mcp 包含对其他协议未编译的预期 |
| Full + Native PII | CLI 检查增加 `--pii`，TCP 使用 pii-native | 原生模型请求检查、采样和审计关联，无需 Analyzer |
| Full + Presidio | pii | 含本机 Analyzer 替身，仅验证接口及执行行为 |

按[执行契约](execution-contract.md)区分候选、授权、调度、外部结果和结果未知。汇总保留场景结论，原始报告另行保留以核查具体调用与副作用。

### V2.2 多目标与恢复验收

使用上文同一份二进制和部署报告。以下命令要求三个场景都通过，在全新的输出目录中执行。

```sh
out=$(mktemp -d)
set -- --binary "$binary" --deployment deployment.json
for profile in execution-consistency a2a-durable workflow-durable
do
  python3 tests/protocol/run_full_tcp.py --binary "$binary" --profile "$profile" \
    --rounds 3 --report "$out/$profile.json" || exit 1
  set -- "$@" --require "$profile" --tcp "$out/$profile.json"
done
python3 scripts/security_evidence.py "$@" --out "$out/evidence.json"
```

`execution-consistency` 每轮包含四个逻辑操作。模型首选上游返回 503，配置临时摘除后重试。预算足够时备用上游接手，预算用尽时客户端收到 429。MCP 分别验证两个来源的列表合并和仅剩一次尝试时的拒绝。后者先完成一次资源读取，保证扇出时两个并发位置均可用。测试不指定并发分支的先后顺序。

汇总逐轮核对主操作的实际调用次数和预算决策。每轮模型调用 3 次、列表调用 3 次，预算允许 6 次、尝试额度拒绝 2 次。辅助资源读取单独核算，成功扇出后剩余的一次额度只能再用一次。路由授权发生在预算预留之前，授权事件数不能代替上游调用次数。
