"""Generate the numeric tables from the captured samples only."""
from pathlib import Path
from statistics import median,linear_regression
from collections import Counter,defaultdict
import gzip,json,math,re

root=Path(__file__).resolve().parent
r=root/'results'
MiB=2**20
def read(name):
    p=r/name
    with (gzip.open(p,'rt') if name.endswith('.gz') else p.open()) as f:
        return [json.loads(line) for line in f]
def pct(data,qs=(.5,.95,.99)):
    xs=sorted(data)
    return [xs[math.ceil(q*len(xs))-1] for q in qs] if xs else [None]*len(qs)
def fmt(xs,d=3):
    return ' / '.join('N/A' if x is None else f'{x:.{d}f}' for x in xs)
def slope(rows):
    return linear_regression([t/60 for t,v in rows],[v for t,v in rows]).slope
def tests(name):
    s=(r/name).read_text()
    return tuple(map(sum,zip(*(map(int,row) for row in re.findall(r'test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored',s)))))
def table(header,rows):
    return '\n'.join('| '+' | '.join(map(str,row))+' |' for row in [header,['---']*len(header),*rows])

micro=read('micro.jsonl')
assert len(micro)==19 and all(len(v['ns'])>=1000 for v in micro)
mt=table(['组件','n','P50 / P95 / P99 µs'],[(v['name'],len(v['ns']),fmt(pct(t/1000 for t in v['ns']))) for v in micro])
groups=defaultdict(dict)
def metrics(v):
    rows=v['rows']
    valid=[row for row in rows if row[3]]
    qps=len(valid)/v['seconds']
    cpu=(v['ticks'][1]-v['ticks'][0])/v['hz']/v['seconds']
    peak=max(stats['rss'] for _,stats in v['resources'])/MiB
    return dict(qps=qps,ms=pct(row[1]/1e6 for row in valid),ttft=pct(row[2]/1e6 for row in valid if row[2]),cpu=cpu,peak=peak,errors=len(rows)-len(valid),n=len(rows))
for v in read('e2e.jsonl.gz'):
    key=v['kind'],v['mode'],v['c']
    assert len(v['rows'])==3072 and len(v['warm']['rows'])==max(256,v['c']*3)
    assert v['seconds']>0 and v['ticks'][1]>=v['ticks'][0]
    groups[key][v['rep'],v['side']]=metrics(v)
assert len(groups)==16 and all(len(group)==6 for group in groups.values())
erows=[]
summary={}
for key,g in groups.items():
    kind,mode,c=key
    ds,gs=([g[i,side] for i in range(3)] for side in ['direct','asp'])
    def stats(rows):
        return dict(qps=median(x['qps'] for x in rows),peak=max(x['peak'] for x in rows),cpu=median(x['cpu'] for x in rows),
            errors=sum(x['errors'] for x in rows),n=sum(x['n'] for x in rows),
            ms=[median(a) if None not in a else None for a in zip(*(x['ms'] for x in rows))])
    def delta(field):
        return [median(a-b for a,b in zip(y,x)) if None not in x+y else None for x,y in zip(zip(*(d[field] for d in ds)),zip(*(s[field] for s in gs)))]
    a,b=stats(ds),stats(gs)
    diff=delta('ms')
    name=f'{kind.upper()} {mode} {c}'
    summary[name]=dict(direct=a,asp=b,delta=diff,ttft=delta('ttft'),runs=[ds,gs])
    erows.append([name,fmt([a['qps'],b['qps']],0),fmt(a['ms']),fmt(b['ms']),fmt(diff),fmt([a['cpu'],b['cpu']],2),fmt([a['peak'],b['peak']],1),f"{a['errors']} / {b['errors']}"])
et=table(['路径 模式 C','成功 QPS D/G','D ms','G ms','Δ ms','核 D/G','峰值 MiB D/G','失败数 D/G'],erows)
(r/'summary.json').write_text(json.dumps(summary,indent=2))
soak=read('soak.jsonl')
counts=read('counts.jsonl')
assert len(counts)==32 and all(len(row)==300 for row in counts)
failed,passed=[sum(t[k] for row in counts for t in row) for k in (0,1)]
steady=[(s['t'],s['rss']/MiB) for s in soak if 30<=s['t']<300]
full=[(s['t'],s['rss']/MiB) for s in soak if 0<=s['t']<300]
stores=[]
for mode in ['paired','unused','pipeline-unused']:
    series=read('store-'+mode+'.jsonl')
    assert len(series)==40
    stores.append((mode,fmt([series[i]['rssKiB']/1024 for i in (0,-1)],2),fmt(pct(t/1000 for v in series[5:] for t in v['ns']))))
st=table(['进程','首批后 / 末批后 RSS MiB','后 35 批 P50 / P95 / P99 µs'],stores)
policy=[]
for mode in ['audit','shadow','enforce']:
    rows=read('policy'+mode+'.jsonl')[:-1]
    journal=read('policy'+mode+'-journal.jsonl.gz')
    events=[v['event'] for v in journal]
    assert len(rows)==len(set(x['user'] for x in rows))==100
    assert all(v['sequence']==i+1 for i,v in enumerate(journal))
    def hit(x,strict=False):
        return any(e.get('userId')==x['user'] and e.get('requestId') and (not strict or e.get('policyId')==('fixture-deny-'+str(x['i']) if x['user'].startswith('fixture') else 'model')) and e.get('action','').startswith('ModelInvoke') and e.get('decision')==('deny' if x['user'].startswith('fixture') else 'allow') for e in events)
    def count(kind,status):
        return sum(v['user'].startswith(kind) and v['status']==status for v in rows)
    policy.append([mode,count('fixture',403),count('fixture',200),count('alice',403),count('alice',200),sum(map(hit,rows)),sum(hit(x,True) for x in rows),len(events)])
pt=table(['模式','Deny 403/50','Deny 200/50','Allow 403/50','Allow 200/50','落盘匹配/100','原规则 ID 匹配/100','事件条数'],policy)
capacity=read('capacityenforce.jsonl')[:-1]
fault=read('faultenforce.jsonl')
fr=[]
for phase in ['before','503','recovery']:
    data=[v for v in fault if v.get('phase')==phase and v['i']>=10]
    assert len(data)==100
    fr.append([phase,str(dict(Counter((v['status'],v.get('content')) for v in data))),fmt(pct((v['ms'] for v in data if 'ms' in v),(.5,.99)))])
ft=table(['阶段','(HTTP, 回复) 次数','端到端 P50 / P99 ms'],fr)
prot=read('protected.jsonl')
assert len(prot)==331
pm=fmt(pct(x['ms'] for x in prot[:-1] if x['i']>=0 and x['ok']))
env=(r/'environment.log').read_text().splitlines()
def field(key):
    return next(x.split(':',1)[1].strip() for x in env if x.startswith(key+':'))
size=int((r/'binary.log').read_text().splitlines()[0])
hot=summary['LLM enforce 1']
sse=summary['SSE enforce 16']
sessions=read('sessions.jsonl')
assert len(sessions)==97
ct=[]
for mode in ('audit','shadow','enforce'):
    sample=read('content'+mode+'.jsonl')[:-1]
    ct.append([mode,*[dict(Counter(v['status'] for v in sample if v['text']==text)) for text in ['BENCHMARK_RESERVED','hello']]])
content_table=table(['模式','保留标记 HTTP 次数','普通文本 HTTP 次数'],ct)
eviction=read('evictionenforce.jsonl')
def outcomes(data):
    return [v for v in data[:-1] if v['i']>=10]
def correct(v, expected):
    return v['status']==200 and v.get('content')==expected
def accuracy(data):
    return sum(correct(v,'local' if v['phase']=='503' else 'cloud') for v in outcomes(data))
fn=[]
for phase in ['before','503','recovery']:
    data=[v for v in outcomes(eviction) if v['phase']==phase]
    assert len(data)==100
    fn.append([phase,str(dict(Counter((v['status'],v.get('content')) for v in data))),fmt(pct((v['ms'] for v in data if 'ms' in v),(.5,.99)))])
fe=table(['阶段','(HTTP, 回复) 次数','端到端 P50 / P99 ms'],fn)
pairs=[(a,b) for a,b in zip(outcomes(eviction),outcomes(eviction)[1:]) if a['phase']=='before' and correct(a,'cloud') and correct(b,'local')]
switch=fmt(pct([b['ms'] for a,b in pairs],(.5,.99)))
prows=[v for v in prot[:-1] if v['i']>=0]
assert len(prows)==300
failprot=sum(not v['ok'] for v in prows)
first_denial=next((v['i']+1 for v in capacity if v['status']==403),None)
from charts import charts
charts(r,summary,full)
levels=[1,16,64,256]
peakrows=[]
for mode in ['audit','shadow','enforce']:
    def group(c):
        return summary[f'LLM {mode} {c}']['asp']
    best=max(levels,key=lambda c:group(c)['qps'])
    peakrows.append([mode,best,round(group(best)['qps']),fmt([group(c)['errors']*100/group(c)['n'] for c in levels],2)])
peaktable=table(['模式','实测最高 QPS 所在并发','成功 QPS','C1 / 16 / 64 / 256 错误率 %'],peakrows)

pressure=read('pressure.jsonl.gz')
pres=[]
for c in [16,64,256]:
    runs=[v for v in pressure if v['c']==c]
    assert len(runs)==3
    rows=[row for v in runs for row in v['rows']]
    assert len(rows)==1536
    pres.append([c,sum(v[3] for v in rows),sum(v[0]==403 for v in rows),
                 round(median(sum(v[3] for v in run['rows'])/run['seconds'] for run in runs)),
                 fmt(pct(v[1]/1e6 for v in rows if v[3]))])
prtable=table(['并发','成功/1536','403/1536','成功 QPS','成功 P50 / P95 / P99 ms'],pres)
journal=read('pressure-journal.jsonl.gz')
npressure=sum(len(v[k]) for v in pressure for k in ['rows'])+sum(len(v['warm']['rows']) for v in pressure)
limited=(r/'pressure.log').read_text().count('remote security worker limit reached')
parallel=tests('parallel-recheck.log') if (r/'parallel-recheck.log').exists() else None

notes=(r/'observations.md').read_text() if (r/'observations.md').exists() else ''
micro_p50={v['name']:pct(v['ns'])[0]/1000 for v in micro}
text=f"""# ASP 本地 Release 性能与安全评测

本次基线是工作树实测。Git HEAD 为 `{env[1]}`，构建时存在未提交与未跟踪源码。复现实验需要同一工作树，单独检出该提交不足以还原结果。可执行 `sha256sum -c benchmarks/results/source.log` 核验。未改业务代码。

## 核心结果

- 本机 Enforce LLM 无持久落盘，16 并发成功吞吐 {summary['LLM enforce 16']['asp']['qps']:.0f} QPS，P99 {summary['LLM enforce 16']['asp']['ms'][2]:.3f} ms。256 并发为 {summary['LLM enforce 256']['asp']['qps']:.0f} QPS，P99 {summary['LLM enforce 256']['asp']['ms'][2]:.3f} ms。
- 强制同步审计组 16 并发成功吞吐 {pres[0][3]} QPS，64 并发出现 {pres[1][2]}/1536 次 403。两组配置和采样时长不同。
- 显式健康驱逐下，{len(pairs)}/100 个故障周期观察到主备切换。三态合成策略决策落盘匹配 {sum(x[5] for x in policy)}/300，原始规则 ID 匹配 {sum(x[6] for x in policy)}/300。

## 测试边界与复现

- {env[0]}，{next(x for x in env if x.startswith('PRETTY_NAME='))}，{next(x for x in env if x.startswith('Linux ')).split()[2]}，{field('Model name')}，{field('Core(s) per socket')} 物理核、{field('CPU(s)')} 逻辑核，内存 {int(next(x for x in env if x.startswith('Mem:')).split()[1])/2**30:.2f} GiB。{next(x for x in env if x.startswith('rustc '))}。审计测试文件系统为 {(r/'fs.log').read_text().strip()}。
- `cargo build --release --locked -p ai-security-platform-app --bin ai-security-platform`，默认特性，LTO、单 codegen unit。文件 {size:,} B（{size/MiB:.2f} MiB），LLM Enforce 单监听配置就绪后等待 0.5 秒、业务请求前 RSS {soak[0]['rss']/MiB:.2f} MiB。散列见 binary.log。
- 根目录运行 `./benchmarks/run_all.sh`。需要 Linux /proc、回环 TCP、Python 3.11+、libcrypto、仓库 Rust 工具链和依赖。脚本会归档旧结果，自动重建报告，任一 Cargo 测试轮失败则最终返回非零。原始数据可用 `sha256sum -c benchmarks/results/SHA256SUMS` 核验。仅重算时运行 `python3 benchmarks/report.py`。
- Rust 工作区测试使用 test profile，独立于性能统计。按通过、失败、忽略计，默认并行 {tests('tests.log')}，单线程 {tests('serial.log')}。默认并行复测 {parallel}。详见 tests.log、serial.log 和 parallel-recheck.log。外部 Python 全 TCP 验收套件未全跑。
- `crates/gateway/app/src/commands/run.rs::execute` 读配置，runtime 的 `proxy/httpproxy.rs` 负责转发，`proxy/route_dispatch.rs` 在发送前复核。LLM 走 OpenAI Chat 与 SSE，MCP 走 Streamable HTTP，A2A 走 message/send，RAG 走 embedding 与 Qdrant 空结果检索。未测真实推理、跨机 TLS 网络、向量召回质量或额外 PII 特性。
- 严格 JWT 在协议策略层验证。安全管线依次处理身份控制、授权、动作控制和记录。integration-runtime 的 Audit 和 Shadow 对普通策略拒绝保留转发，Shadow 另告警。此语义不能外推至 JWT、格式错误等所有拒绝。远程 Capability 依赖 Enforce、可信审批和相应工具配置。

## 微基准

{mt}

每项预热 100 次。单线程 Instant 墙钟计时，包含析构、时钟及可能的调度噪声，未扣除空循环。微基准在临时工作区副本增加独立 Release bin，私有映射函数直接从 crates/gateway/runtime/src/security.rs 提取。Ed25519 对比复用 Provider 与逐次解析 JWKS 并建 Provider，均实际验签。未见按 Token 缓存验签结果，缓存命中 N/A。四协议以已映射身份构造 ActionRequest，静态规则仅末条租户匹配，无远程 PDP。issue 与 consume 使用 pipeline 本地 Broker，TTL 10 秒，匹配上下文与参数，成功消费一次。append 使用真实 RotatingAuditJournal，含序列化及 sync_data，属于 I/O 时间。

## 代理性能

{et}

{peaktable}

以上仅为四个离散并发点的最高值。短轮次不能证明持续容量或精确拐点。

![吞吐](results/qps.svg)
![尾延迟](results/tail.svg)
![错误率](results/errors.svg)

- D 为直连，G 为网关。两端使用同一 Rust Tokio 客户端和回环 Axum Mock，HTTP/1.1 持久连接闭环负载。成功判据为 HTTP 200、预期内容标记且未发现 JSON error 标记，SSE 另要求首段内容和 [DONE]。网关配置 4 worker，Mock 与客户端各 4 worker。同机竞争、连接池和排队均计入。每轮预热 max(3×C,256) 次，正式 3072 次，三轮依次 D→G、G→D、D→G。延迟格按 P50 / P95 / P99 排列，nearest-rank，仅统计通过响应校验的请求。各轮独立计算后取中位数，Δ 先同轮相减再取中位数。负值保留，分位差不代表单次请求的固有开销。
- CPU 核数用进程 utime+stime 增量除以时长，短轮次受时钟 tick 量化。RSS 是约 10 ms 采样峰值，包含进程先前组的驻留量。D 只测 Mock，G 只测 ASP，均排除客户端。失败每侧分母 9216，含超时、非 200 和响应校验失败。各轮详见 summary.json。
- SSE 16 并发 TTFT 增量 {fmt(sse['ttft'])} ms，到首个包含 hello 的 body 分块为止。Mock 连发静态事件，未模拟生成间隔。MCP 复用已初始化会话，调用普通 echo。RAG 直连依次执行网关预采的 embedding 与 points/query 两个请求，固定向量、无命中文档，差值包含编排和协议处理。
- 受保护 MCP 单独使用仓库 mcp_remote_security 的正常授权夹具。串行三轮各预热 10 次再测 100 次，正式样本失败 {failprot}/300，成功请求端到端 {pm} ms。含 Python 客户端签发测试 JWT、新连接、TLS Mock PDP、审批、签发和工具端绑定核对与消费。含预热共 {prot[-1]['approved']} 次审批端点调用、{prot[-1]['issued']} 次签发、{prot[-1]['consumed']} 次消费。与普通 echo 不可直接相减。

## 故障与恢复

未配置健康驱逐

{ft}

显式配置主模型 health.eviction，连续一次失败后驱逐基准时间 50 ms，恢复健康值 1，撤销故障后等 100 ms 再采样

{fe}

按“正常 cloud、故障 local、恢复 cloud”计，默认组符合预期 {accuracy(fault)}/300，显式驱逐组 {accuracy(eviction)}/300。默认组故障由 local 返回 {sum(correct(v,'local') for v in outcomes(fault) if v['phase']=='503')}/100 次，无接管时切换时间 N/A。显式组仅取前一请求命中 cloud 且故障请求由 local 成功响应的 {len(pairs)} 个周期，接管请求 P50 / P99 为 {switch} ms，含 HTTP、重试与排队。未独立测量网关内部切换瞬间。此处测试模型可用性，不代表策略异常时的安全兜底。

虚拟 pool 将 cloud 和 local 设为优先级 0、1，同一 Mock 按模型响应。503 重试配置 attempts=2。串行每周期正常、故障、撤销故障各一次，预热 10 周期后统计 100 周期。客户端超时 5 秒。以回复内容判定来源。网关 FD 起点 {fault[0]['fd']}、峰值 {max(x['fd'] for x in fault)}、关闭客户端等待 1 秒后 {fault[-1]['fd']}。短窗口内 FD 只能提供趋势证据，不能证明无连接泄漏。

## 持续负载与存储

Enforce LLM 并发 32，持续 300 秒，成功 {passed:,}，失败 {failed:,}。每秒采样，负载期峰值 {max(y for _,y in full):.2f} MiB，0–300 秒 RSS 最小二乘斜率 {slope(full):+.3f} MiB/min，去掉前 30 秒为 {slope(steady):+.3f} MiB/min，停载后 {soak[-1]['rss']/MiB:.2f} MiB。固定有效 JWT，无持久审计、会话轮换或远程审批，不能据此判断过期会话清理。

![RSS](results/rss.svg)

单独的 MCP 会话实验设上限 4、空闲 TTL 2 秒、最大寿命 3 秒，每批创建 4 个、间隔 3.1 秒。24 批成功 {sum(v['ok'] for v in sessions[:-1])}/96，首个创建后至末次等待后 RSS {fmt([sessions[i]['rss']/MiB for i in (0,-1)],2)} MiB，FD {sessions[0]['fd']} → {sessions[-1]['fd']}。只验证新会话可用性，未直接读取内部表长。

{st}

三个独立进程各运行 40 秒，每秒签发 500 个，TTL 2 秒。paired 在独立 Broker 内立即消费，unused 仅签发后自然过期，pipeline-unused 使用 security-pipeline 内置 Broker 仅签发。时延包含构造与哈希。不要把进程 RSS 直接换算成活跃对象数。

强制审计限容量为 2 × 1 MiB，保留 3600 秒，串行 500 次请求，HTTP 分布 {dict(Counter(x['status'] for x in capacity))}。首次 403 请求序号为 {first_denial}。持久段包含 {len(read("capacityenforce-journal.jsonl.gz"))} 条记录。这是存储容量测试。阻塞工作通过 remote_worker::reserve 的 32 个共享许可准入，采用非等待式准入，未提供可直接读取的异步审计队列长度。

### 强制落盘与共享工作池饱和

另启默认分段容量的 requiredAudit。每个并发点三轮，每轮每客户端预热 1 次再合计测 512 次。成功 QPS 取三轮中位数，延迟汇总三轮成功请求。

{prtable}

含预热 {npressure} 个请求，持久日志中有 {len(set(v['event']['requestId'] for v in journal))} 个不同 requestId，错误日志出现 {limited} 次工作许可耗尽。该组请求均合法，403 属于过载拒绝，未计入低负载策略 FPR。持久化开销会改变系统容量，不能把无持久落盘组的 QPS 用作强制审计容量承诺。

## 策略回归

{pt}

每种模式 50 个明确拒绝和 50 个允许的合成身份，均有有效签名，每个身份仅一个请求。按唯一 userId、非空 requestId、ModelInvoke 动作和预期 decision 核对实际持久化 JSON。若再要求 policyId 等于配置中的原始规则标识，则匹配 {sum(x[6] for x in policy)}/300。此处只评估声明式策略，未执行凭证篡改、跨上下文复用、重放等攻击。Enforce 合成策略 TPR {policy[-1][1]*2}%、FPR {policy[-1][3]*2}%，三态匹配率 {sum(x[5] for x in policy)}/300。真实攻击 TPR 与全量攻击审计覆盖率 N/A。

另设请求正则 reject，使用无害保留字 BENCHMARK_RESERVED 与普通 hello 各 50 个编号样本。该模型级 guardrail 与安全管线模式分别配置。

{content_table}

## 瓶颈诊断与优化建议

以下按证据与潜在影响排序，未做业务改动。没有采集 CPU 火焰图，不能推断每项占网关总耗时的比例。

1. **未消费凭证的内存回收。** `crates/security/pipeline/src/lib.rs` 中 `CapabilityBroker::issue_until` 向 `Mutex<HashMap>` 插入，`consume` 按键移除。未见该实现主动回收未消费条目，40 批前后 RSS见上表。可按过期时间建索引、限制容量并监测未消费数。另一实现 `crates/security/capability-broker/src/lib.rs` 的 `InMemoryCapabilityStore::issue` 在锁内逐项 retain，建议同时对比按截止时间分批清理的成本。
2. **持久化串行区。** `crates/gateway/runtime/src/security_events.rs` 的 `SecurityEventStore::record_inner` 持有 journal 锁，`crates/security/audit/src/state_journal.rs` 的 `StateJournal::append` 执行 sync_data。JSON 与持久追加 P50 分别为 {micro_p50['Audit JSON']:.3f} 和 {micro_p50['Audit append']:.3f} µs。建议先分开记录等待锁、同步和许可拒绝，再验证有界批量提交，保留 requiredAudit 确认成功后才允许转发的语义。默认 E2E 未启用持久审计。
3. **策略规模。** `crates/security/policy/src/lib.rs` 的 `classify`、`select` 扫描规则并比较拒绝优先级。LLM 构造与匹配 P50 从 10 条的 {micro_p50['LLM 10']:.3f} µs 到千条的 {micro_p50['LLM 1000']:.3f} µs。可在准备阶段按租户和动作建立候选索引，保留通配规则和相同优先级下的先后顺序，再用相同样本复测。

## 可直接写入简历的精炼数据摘要

- 搭建 Rust 回环代理基准，严格 Ed25519 JWT、Enforce、单并发、静态 OpenAI Mock、无持久审计条件下，三轮各 3072 次的成功吞吐中位数 {hot['asp']['qps']:.0f} QPS，配对 ΔP50 / ΔP99 为 {hot['delta'][0]:.3f} / {hot['delta'][2]:.3f} ms。
- 在 32 并发固定 JWT 的本机 Mock LLM 负载下运行 300 秒，成功 {passed:,} 次、失败 {failed:,} 次，第 30–300 秒网关 RSS 斜率 {slope(steady):+.3f} MiB/min。
- 以每模式 50 条显式拒绝、50 条合法请求回归三态策略，持久日志按身份与决策匹配 {sum(x[5] for x in policy)}/300，Enforce 合成样本误报 {policy[-1][3]}/50。

{notes}

## 原始证据

results/ 下 micro.jsonl 的 ns 为单次纳秒，e2e.jsonl.gz 的 rows 为 [HTTP 状态, 总纳秒, SSE 首内容纳秒, 是否通过]，状态 0 表示客户端错误。resources 为相对秒与进程快照，rss 单位 B。counts.jsonl 每行对应一个长稳客户端，按秒记录 [失败, 成功]。store-*.jsonl 的 rssKiB 单位 KiB。策略与容量的 *-journal.jsonl.gz 是实际落盘段的压缩副本。只保留合成业务数据。
"""
(root/'report.md').write_text(text)
