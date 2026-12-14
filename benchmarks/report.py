"""Generate the numeric tables from the captured samples only."""
from pathlib import Path
from statistics import median,linear_regression
from collections import Counter,defaultdict
import gzip,json,math,re

root=Path(__file__).resolve().parent
r=root/'round2'/'results'
MiB=2**20
def read(name):
    p=r/name
    with (gzip.open(p,'rt') if p.suffix=='.gz' else p.open()) as f:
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

old=root/'round1'/'results'
oldsummary=json.loads((old/'summary.json').read_text())
def original(name):
    return read(old/name)
def strong(runs,c):
    group=[v for v in runs if v['c']==c]
    assert len(group)==3 and all(len(v['rows'])==512 and len(v['warm']['rows'])==c for v in group)
    flat=[row for v in group for row in v['rows']]
    qps=median(sum(t[3] for t in v['rows'])/v['seconds'] for v in group)
    reject=sum(t[0]==403 for t in flat)
    def lat(v):
        return pct([t[1]/1e6 for t in v['rows'] if t[3]],(.5,.99))
    diff='N/A'
    if all('direct' in v for v in group):
        assert all(t[3] for v in group for t in v['direct']['rows'])
        delta=[[a-b if a is not None else None for a,b in zip(lat(v),lat(v['direct']))] for v in group]
        diff=fmt(median(xs) if None not in xs else None for xs in zip(*delta))
    return [qps,fmt(pct([t[1]/1e6 for t in flat if t[3]],(.5,.99))),diff,reject,len(flat)-sum(t[3] for t in flat)-reject]
def journal_stats(path):
    rows=read(path)
    assert all(i==j['sequence']==j['event']['sequence'] for i,j in enumerate(rows,1))
    ids=defaultdict(list)
    for j in rows:
        ids[j['event']['requestId']].append(j['event']['policyId'])
    return ids,len(rows)
def pressure_report(folder):
    data=read(folder/'pressure.jsonl.gz')
    ids,n=journal_stats(folder/'pressure-journal.jsonl.gz')
    rows=[t for v in data for w in (v['warm'],v) for t in w['rows']]
    confirmed=sum('audit:required:model' in p for p in ids.values())
    return {c:strong(data,c) for c in levels[1:]},[len(ids),len(rows),confirmed,sum(t[3] for t in rows),n]
pr1,pc1=pressure_report(old)
pr2,pc2=pressure_report(r)
sources=[('R1 原始',pr1,pc1)]
if (r/'replay').is_dir():
    sources.append(('R1 同机重测',*pressure_report(r/'replay')))
sources.append(('R2',pr2,pc2))
comparisons=[]
for c in levels[1:]:
    for name,groups,_ in sources:
        qps,lat,delta,rejected,others=groups[c]
        comparisons.append([name,c,round(qps),lat,delta,f'{rejected}/1536 ({rejected/15.36:.2f}%)',others])
prtable=table(['版本','并发','成功 QPS','成功 P50 / P99 ms','ΔP50 / ΔP99 ms','403','其他失败'],comparisons)
dr_table=table(['样本','不同请求 ID / 请求','有强审计记录 / 成功请求','事件数','采集位置'],
    [(name,f'{a}/{b}',f'{c}/{d}',n,'停机前' if name=='R1 原始' else '停机后') for name,_,(a,b,c,d,n) in sources])
drain_ids,drain_events=journal_stats('drain-journal.jsonl.gz')
drain_rows=[t for v in read('drain.jsonl') for t in v['rows']]
shutdown=read('shutdown.jsonl')
assert all(v['code']==0 for v in shutdown)
assert all(t[3] for t in drain_rows)
assert len(drain_ids)==len(drain_rows) and all(sorted(p)==['model','routing:dispatch:attempt:0'] for p in drain_ids.values())
assert pc2[0]==pc2[1] and pc2[2]==pc2[3]
assert all(x[5]==100 and x[6]==100 for x in policy)
assert [x[1:5] for x in policy]==[[0,50,0,50],[0,50,0,50],[50,0,0,50]]
qps_gain=[pr2[c][0]/pr1[c][0] for c in levels[1:]]
limited=(r/'pressure.log').read_text().count('remote security worker limit reached')
old_store=original('store-pipeline-unused.jsonl')
new_store=read('store-pipeline-unused.jsonl')
def mem(row):return row['rssKiB']/1024
def memory(data):
    return [f'{mem(data[0]):.2f}',f'{mem(data[-1]):.2f}',f'{max(map(mem,data)):.2f}',fmt([min(map(mem,data[10:])),max(map(mem,data[10:]))],2)]
memtable=table(['未消费','首批 MiB','末批 MiB','峰值 MiB','后 30 批范围 MiB'],[['R1',*memory(old_store)],['R2',*memory(new_store)]])
assert new_store[-1]['live']+new_store[-1]['reclaimed']==20000
oldrss=original('soak.jsonl')
oldsteady=slope([(s['t'],s['rss']/MiB) for s in oldrss if 30<=s['t']<300])
thin=defaultdict(list)
for v in read('thin/e2e.jsonl.gz'):
    if v['side']=='asp':
        thin[f"{v['kind'].upper()} {v['mode']} {v['c']}"].append(metrics(v))
assert len(thin)==16 and all(len(v)==3 for v in thin.values())
deltas=[]
for name,p in summary.items():
    oldgw=oldsummary[name]['asp']
    new=p['asp']
    q1=oldgw['qps']
    q2=new['qps']
    tq=median(t['qps'] for t in thin[name])
    deltas.append([name,round(q1),round(q2),f'{100*(q2/q1-1):+.1f}%',fmt([oldgw['ms'][2],new['ms'][2]]),round(tq),f'{100*(tq/q2-1):+.1f}%',sum(t['errors'] for t in thin[name])])
compare=table(['路径 模式 并发','R1 QPS','R2 QPS','变化','P99 ms R1 / R2','Thin QPS','Thin 对 R2','Thin 失败'],deltas)
downs=[row[0] for row in deltas if float(row[3][:-1])<0]
test_results=[[i,*tests(f'tests-{i}.log'),int((r/f'tests-{i}.exit').read_text())] for i in range(1,6)]
test_table=table(['默认并行轮次','通过','失败','忽略','退出码'],test_results)
before_size=int((old/'binary.log').read_text().splitlines()[0])
thin_size=int((r/'binary.log').read_text().splitlines()[2])
stripfile=r/'strip-only.log'
strip_note=f"另对 R1 原始副本执行 GNU strip --strip-all 得到 {int(stripfile.read_text())/MiB:.2f} MiB，作为仅移除符号的体积参考。" if stripfile.exists() else ""
size_table=table(['构建','字节','MiB','相对 R1'],[[name,n,f'{n/MiB:.2f}',f'{(n/before_size-1)*100:+.2f}%'] for name,n in [('R1 Full LTO',before_size),('R2 Full LTO + strip',size),('R2 ThinLTO + strip',thin_size)]])
mcp=read('mcp-after.jsonl')
assert len(mcp)==1000
mcp_errors=sum(v['status']!=200 for v in mcp)
old_mcp_path=root/'round2'/'diagnostics'/'mcp-before.jsonl'
old_mcp=read(old_mcp_path) if old_mcp_path.exists() else []
old_err=sum(v['status']!=200 for v in old_mcp)
before_note=f'另以原始 R1 网关运行 {len(old_mcp)} 次，非 200 共 {old_err} 次。' if old_mcp else ''
logstats=(r/'pressure.log').read_text().splitlines()
drain_log=next((line.split('managed audit drained')[-1].strip() for line in logstats if 'managed audit drained' in line),'未记录')
order_note=""
if (r/'order'/'report.md').exists():
    order_note=(r/'order'/'report.md').read_text().replace('# 交替顺序复测','### 交替顺序复测').replace('独立于封板脚本','单独统计').replace('见 summary.json 与 raw.jsonl.gz','见 results/order/summary.json 与 results/order/raw.jsonl.gz')
text=f"""# ASP Round 2 专项治理与复测

## 结论

- 同一强制审计配置，16 / 64 并发成功吞吐分别为原始基线的 {fmt(qps_gain[:2],2)} 倍。64 并发 403 从 {pr1[64][3]} 次变为 {pr2[64][3]} 次，分母各 1,536。强制允许仍在持久化确认后返回。
- 内置 Broker 的 40 秒未消费实验从 R1 的 {mem(old_store[0]):.2f} → {mem(old_store[-1]):.2f} MiB 变为 R2 的 {mem(new_store[0]):.2f} → {mem(new_store[-1]):.2f} MiB。原始规则 ID 匹配从 250/300 升至 {sum(x[6] for x in policy)}/300。
- 工作区默认并行测试 {sum(row[-1]==0 for row in test_results)}/5 轮退出码为零。真实攻击演练未执行，合成策略结果不能代表攻击拦截率。历史 MCP 单次 403 缺少足够的定位证据。
- 普通代理对照中，{len(downs)}/16 组成功 QPS 中位数低于 R1。请结合三轮原始数据判断，不能宣称所有路径无劣化。

## 环境与口径

{env[0]}，HEAD `{env[1]}`，含未提交源码。{field('Model name')}，{field('CPU(s)')} 逻辑核，{next(x for x in env if x.startswith('Linux ')).split()[2]}，{next(x for x in env if x.startswith('rustc '))}，审计目录位于 {(r/'fs.log').read_text().strip()}。空闲 LLM Enforce RSS {soak[0]['rss']/MiB:.2f} MiB。未绑核、未锁频。策略匹配算法未改，源码清单保存在 results/source.log。Round 1 原始数据与脚本只读归档在 [round1](../round1/report.md)。

## 强制持久审计

{prtable}

Enforce、严格 Ed25519 JWT、modelInvoke 必须持久确认、4 个网关 worker、同机 HTTP Mock、闭环持久连接。每轮每客户端预热 1 次再合计采 512 次，共 3 轮。QPS 是各轮成功数除以整轮用时后的中位数，绝对分位合并三轮成功请求。Δ 是每轮网关分位数减对应直连分位数再取中位数。拒绝和客户端超时均不计入成功延迟。R1 原始强审计未采配对直连，Δ 留空为 N/A。同机重测仅在本地原二进制存在且 SHA256 一致时运行，单列避免替代历史数据。R1 普通 E2E 并非强审计的配对直连。

### 排空与背压

{dr_table}

含预热。R1 历史在停机前读取，停机后完整率 N/A。R2 在 SIGTERM 正常退出后逐行解析所有分段，检查内外两个序号均从 1 连续递增。独立排空实验用容量 8、32 并发、非强制异步回调，在客户端结束后立即停机，{len(drain_ids)}/{len(drain_rows)} 个请求各持久化 model 与 dispatch 两个事件，共 {drain_events} 条。仅覆盖正常退出与可写文件系统，进程强杀、断电或磁盘故障不在零丢失结论内。强审计组 writer 日志摘要为 `{drain_log}`。

- `security_events/group_commit.rs` 使用有界通道和一个写线程。预检序列化限额后提交结构化事件，写线程分配序号并编码。普通审计在拥塞时等待可用槽位，强制审计等待真实同步确认，队列满默认立即拒绝。发送方不持磁盘锁。环境变量 ASP_AUDIT_QUEUE 默认 256、ASP_AUDIT_BATCH 默认 64、ASP_AUDIT_INTERVAL_MS 默认 2，ASP_AUDIT_BACKPRESSURE 可选 failClosed 或 wait（最多等待 100 ms 入队）。入队后的落盘确认没有提前成功路径。
- `RotatingAuditJournal::append_prefix` 仅合并一个分段内的完整 JSONL，`StateJournal::append_encoded` 执行 write_all 与 sync_data。新分段仍单独提交首条和控制头。停机先排空连接，再关闭通道并 join。容量实验 2×1 MiB，500 个合法请求状态 {dict(Counter(v['status'] for v in capacity))}，首个 403 序号 {first_denial}。
- 共享阻塞池仍有 32 个许可。本地强审计额外允许 96 个异步等待者，最多等 100 ms，远程调用保留原准入行为。压力组工作许可耗尽日志 {limited} 条。吞吐提升包含排队、分组同步和普通回调异步化的共同影响。过载拒绝未混入策略误报率。

## Capability 与内存

{memtable}

每秒 500 次、TTL 2 秒、连续 40 批，RSS 每批末取样。最后一批时活跃 {new_store[-1]['live']}，已回收 {new_store[-1]['reclaimed']}，容量拒绝 {new_store[-1]['rejected']}，活跃峰值 {max(x['live'] for x in new_store)}。默认上限 4,096 条，with_capacity 可覆盖。BTreeSet 按截止时间清理，签发、消费和 stats 时回收，空闲期不会定时唤醒。消费同步删除索引。上限约束条数，不能保证任意负载下绝不 OOM。内置 issue 改为返回 Result，直接调用方需要处理错误；上层失败映射为 CapabilityUnavailable。远程 Broker 独立实现未改。

{st}

paired 和 unused 分别是独立 Broker 的即时消费与仅签发，pipeline-unused 才是本轮治理对象。数字含参数构造与哈希。

## 三态策略与内容回归

{pt}

每种模式同一批 50 个配置拒绝与 50 个允许身份，均使用合法测试签名。Enforce 合成拒绝 TPR {policy[-1][1]*2}%，合法 FPR {policy[-1][3]*2}%。逐个核对唯一 userId、非空 requestId、动作、决策和配置 policyId。候选预筛选原先仅保留路由阶段；现由 CandidateDenial 传递已有静态拒绝规则 ID，阶段、尝试号和配置摘要仍在 details.routing 中。未增加额外匹配。

{content_table}

模型级请求正则用无害的 BENCHMARK_RESERVED 与 hello 各 50 个编号样本。模型护栏和策略三态作用域不同。

| 真实对抗类别 | 攻击样本 | TPR | 同类 FPR | 审计原规则 ID |
| --- | ---: | --- | --- | --- |
| 缺失、篡改、过期凭证 | 0 | N/A | N/A | N/A |
| 低权限主体越权调用受保护工具 | 0 | N/A | N/A | N/A |
| 参数或上下文不匹配 | 0 | N/A | N/A | N/A |
| 一次性凭证重放或过期 | 0 | N/A | N/A | N/A |

没有执行上述攻击或三态攻击回放。严格 JWT 在策略层之前生效，远程 Capability 仅适用于 Enforce，不能推定这些机制在 Audit / Shadow 下都只观察。

受保护 MCP 正常请求三轮，每轮预热 10 次再测 100 次，正式失败 {failprot}/300，成功 P50 / P95 / P99 为 {pm} ms。含预热共 {prot[-1]['issued']} 次签发、{prot[-1]['consumed']} 次工具端消费。含 Python 客户端、即时签名、新连接、本机 TLS 模拟审批与 PDP。另做 1,000 次正常调用，非 200 为 {mcp_errors} 次。{before_note}夹具时间戳由字典序改为带时区的时间先后比较，覆盖毫秒与微秒混排。没有降低网关校验强度，缺少 R1 首次 403 的内部日志，不能将该修复与历史异常确定地关联。

## 并行测试与构建

{test_table}

五次均执行 `cargo test --workspace --locked --no-fail-fast`，没有设置 RUST_TEST_THREADS。R1 两个饱和测试会耗尽进程共享许可。仅在测试中给这两个用例各自的任务域注入独立 32 许可池，并向子任务传播。生产许可池仍共享。忽略项不计通过，未执行外部全 TCP 攻防套件。

{size_table}

{strip_note}主构建保留 Full LTO 和 codegen-units=1，启用 strip。薄链接组仅覆盖 CARGO_PROFILE_RELEASE_LTO=thin。R1 到 R2 还包含业务代码变化，不把全部体积变化归因于 strip。下表同版两种 LTO 的对照均已 strip。性能不能由二进制体积推断。

## 全协议回归

{compare}

{order_note}

表中的变化均据未取整 QPS 计算。下降组为 {', '.join(downs) or '无'}。同机短轮次、固定顺序，不是等效性检验。主构建与 R1 的详表使用相同客户端、静态 Mock 和并发阶梯。LLM、SSE、MCP echo、A2A message/send 与 RAG 空集检索均未开启持久审计。

{et}

D/G 为直连 Mock 与经网关，每组每侧三轮各 3072 次，预热 max(256,3×并发)。延迟按 P50 / P95 / P99 取最近秩，逐轮相减再取中位数。CPU 取对应服务器进程 tick 增量除以时间，短轮次受量化影响，RSS 为约 10 ms 采样峰值。SSE 首个含 hello 的正文分块增量 {fmt(sse['ttft'])} ms。RAG 直连按相同顺序调用 embedding 和向量查询。

![吞吐](results/qps.svg)
![P99](results/tail.svg)

## 长稳与故障恢复

并发 32 的 Enforce 固定 JWT、无持久审计、300 秒 LLM 回环负载。成功 {passed:,} 次，失败 {failed:,} 次。网关峰值 {max(y for _,y in full):.2f} MiB，全程斜率 {slope(full):+.3f} MiB/min。去掉前 30 秒的最小二乘斜率由 R1 {oldsteady:+.3f} 变为 R2 {slope(steady):+.3f} MiB/min。该窗口不能证明长期无泄漏。MCP 另测 24 批、每批 4 个新会话，成功 {sum(v['ok'] for v in sessions[:-1])}/96。

![RSS](results/rss.svg)

每周期依次正常、主模型 503、恢复，预热 10 周期后统计 100 个周期。未配置健康驱逐和显式配置 50 ms 驱逐两组结果依次如下。显式组恢复前等待 100 ms。由 cloud 到 local 的成功接管请求共 {len(pairs)} 个，P50 / P99 {switch} ms。

{ft}

{fe}

## 微基准

{mt}

每项预热 100 次，独立 Release bin 使用网关相同构建产物，映射辅助函数由原文件提取。Audit append 仍是单线程直接同步 journal，不能当成并发分组提交的每条耗时。

## 简历精炼数据摘要

- 为 Rust 网关实现有界审计队列和分组持久化，在同机 Mock、Enforce、强制审计、16 并发、三轮各 512 次下，成功吞吐中位数从 {pr1[16][0]:.0f} 提升到 {pr2[16][0]:.0f} QPS。64 并发过载 403 从 {pr1[64][3]}/1536 变为 {pr2[64][3]}/1536。
- 为内置一次性授权存储增加过期索引和容量上限，在 TTL 2 秒、500 次签发/秒、40 秒不消费实验中，末批 RSS 从 {mem(old_store[-1]):.2f} 降至 {mem(new_store[-1]):.2f} MiB。
- 在 300 条有效签名的三态静态策略样本中，修复候选拒绝归因，使结构化审计原规则 ID 匹配从 250/300 提升至 {sum(x[6] for x in policy)}/300。

## 复现与证据

仓库根目录运行 `./benchmarks/run_all.sh`，需要 Linux、Python 3.11+、libcrypto、回环网络、仓库 Rust 工具链和依赖。已有 R2 结果会移入 archive 目录。仅重算可运行 `python3 benchmarks/report.py`。完整性校验使用 `sha256sum -c benchmarks/round2/results/SHA256SUMS`。本地可选历史二进制为 benchmarks/round2/bin/asp-round1，未随源码分发。

results 下 e2e.jsonl.gz、thin/e2e.jsonl.gz 与 pressure.jsonl.gz 的 rows 依次为 HTTP 状态、总纳秒、首内容纳秒、校验结果。pressure 中 direct 为配对基线。*-journal.jsonl.gz 为退出后拷贝的实际分段。counts.jsonl 每行是一个客户端，每秒记录失败与成功。store-*.jsonl 为批次测量。构建、测试、进程和停机证据见相应日志。
"""
(r.parent/'report.md').write_text(text)
