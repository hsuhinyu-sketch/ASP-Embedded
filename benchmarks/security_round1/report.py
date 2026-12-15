"""Reconcile the completed journals and recompute all tables from raw samples."""
import collections, gzip, sys, json, re, statistics
from pathlib import Path
sys.path.insert(0,'benchmarks/round3')
from analysis import rows,phase
B=Path(__file__).resolve().parent
R=B/'results'
def read(k):return rows(R/(k+'.jsonl'))
def events(label):return [x['event'] for x in rows(R/(label+'.audit.gz'))]
def frac(x,n):return f'{x}/{n} ({100*x/n:.1f}%)'
def table(head):
    lines.extend(['','| '+head+' |','|'+'---|'*(head.count('|')+1)])
def row(*a):lines.append('| '+' | '.join(map(str,a))+' |')
def note(s):lines.extend(['',s])
lines=['# ASP 独立安全基线 · SEC-01 与 L2–L4']
note('以 bench-round4 为基准。业务差异仅见 [SEC-01 补丁](results/sec01.patch)。本地回环、裸 Release、临时测试身份、Enforce。L1 攻击演练按授权排除。内置通用角色和 Scope 选择器为 Unimplemented。详见[源码盘点](capability_inventory.md)。')
note('## SEC-01')
note('jwt.rs 构造校验器时启用 validate_nbf。沿用 jsonwebtoken 10.4.0 的 60 秒容差和默认必填 exp。声明存在时检查时间，显式要求 nbf 才检查存在性。每轮使用真实 JWK 校验过去、+60 秒、+300 秒、默认缺失及显式必填时缺失。')
table('并行轮次 | passed | failed | ignored | nbf | 退出码')
for i in range(1,6):
    log=(R/f'test-{i}.log').read_text()
    counts=[sum(map(int,re.findall(r'(\d+) '+k,log))) for k in ['passed','failed','ignored']]
    n=log.count('not_before_tests::')
    code=int((R/f'test-{i}.exit').read_text())
    assert n==5 and not counts[1] and code==0
    row(i,*counts,n,code)
note('## L2 配对契约')
table('场景 | 负向命中 | 正常误拒 | 原始命名规则 ID | 控制标识')
samples=read('l2')
assert len(samples)==160
bycase=collections.defaultdict(list)
offset=collections.Counter()
audit={}
for x in samples:
    label=x['label']
    if label not in audit:audit[label]=events(label)
    a=audit[label][offset[label]:x['end']]
    if label=='artifact' and x['negative']: a=previous
    previous=a
    offset[label]=x['end']
    k=label.split('-')[0]
    neg=x['negative']
    target=x['rule']
    decision='deny' if k=='explicit' and neg else 'allow'
    control=None
    if k in ['field','approval']:
        if neg: control='control:required-tool-arguments' if k=='field' else 'control:tool-approval'
        else:target='remote'
    x['match']=None if not target else any(e['policyId']==target and e['decision']==decision and
        (target!='remote' or e['action']=='ToolInvoke:echo') for e in a)
    x['control']=None if not control else any(e['policyId']==control and e['decision']=='deny' for e in a)
    bycase[k].append(x)
def score(batch,key):
    values=[x[key] for x in batch if x[key]!=None]
    return frac(sum(values),len(values)) if values else '无对应 ID'
for name,batch in zip(['LLM 显式','LLM 默认','SSE 相邻帧','SSE 跨窗口','MCP 缺字段','MCP 审批','A2A 对象','RAG 文档'],bycase.values(),strict=True):
    neg=[x for x in batch if x['negative']]
    pos=[x for x in batch if not x['negative']]
    assert len(neg)==len(pos)==10
    row(name,frac(sum(x['ok'] for x in neg),10),frac(sum(not x['ok'] for x in pos),10),score(batch,'match'),score(batch,'control'))
note('每项重复 10 对确定性夹具。正常样本未符合完整成功契约均计入误拒。A2A 单次响应含两个对象，按对象计。按串行请求结束时的日志行界和停机后日志复核。命名 ID 合计 '+score(samples,'match')+'，MCP 控制标识 '+score(samples,'control')+'。默认拒绝无原始 ID。MCP 正向核对远端 PDP 的工具授权，负向核对 control 标识。RAG 的 ID 仅指检索授权，ACL 结果按有效身份下的可见文档判断。')
prefix=sum('QA_' in x['body'] for x in bycase['window'] if x['negative'])
note(f'SSE 以两个 HTTP 分块分别携带两个 SSE 增量，QA_ 后接 RESERVED 或 ACCEPTED。跨窗口首段含 1021 字节填充，达到 1024 字节阈值，重叠 256。以 HTTP 200 内 guardrail_blocked 且无 DONE 判断拒绝。跨窗口负样本中 {prefix}/10 可见第一段前缀。检测会终止后续流，不能撤回已下发内容。未观察到独立正则 rule_id，未用模型准入代替。')
note('## L3 解析与持久审计')
table('输入 | 非正常输入状态分布 | 正常误拒 | 采样 RSS 范围 MiB')
for k in ['syntax','schema','size','depth']:
    batch=read('depth') if k=='depth' else [x for x in read('parser') if x['case']==k]
    values=[x['rss']/2**20 for x in batch]
    codes=collections.Counter(x['status'] for x in batch if x['negative'])
    row(k,dict(codes),frac(sum(x['status']!=200 for x in batch if not x['negative']),10),f'{min(values):.2f}–{max(values):.2f}')
m=[x['rss']/2**20 for x in read('memory')]
panic=sum(b'panicked at' in gzip.open(p).read() for p in R.glob('*.log.gz'))
note(f'RAG 查询测试截断、未知字段和 2 MiB + 1 字节。约 5 ms 采样 {len(m)} 点，首值、峰值、末值 {m[0]:.2f} / {max(m):.2f} / {m[-1]:.2f} MiB。另用 LLM metadata 150 层数组，每次响应后采 RSS。错误码仅说明入口拒绝，不推断具体递归层。记录到 panic 的功能进程数 {panic}。采样间尖峰、长期泄漏不在结论内。')
table('持久库 | HTTP 200 | 403 | 拒绝后透传 | 唯一强确认 | 路由记录 | 拒绝记录 | 全部事件')
for label in ['healthy','bounded']:
    data=[x for x in read('capacity') if x['label']==label]
    a=events(label)
    counts=collections.Counter(x['status'] for x in data)
    acks={x['requestId'] for x in a if x['policyId']=='audit:required:model'}
    routes=sum(x['policyId']=='routing:dispatch:attempt:0' for x in a)
    denied=sum(x['decision']=='deny' for x in a)
    row(label,counts[200],counts[403],sum(x['dispatch'] for x in data if x['status']!=200),len(acks),routes,denied,len(a))
    assert len(data)==counts[200]+counts[403] and all(x['dispatch']==int(x['status']==200) for x in data)
    assert len(acks)==counts[200] and counts[403]==(20 if label=='bounded' else 0)
note('同一类合法长标识请求，受限库为 2 × 1 MiB，保留 3600 秒。仅强制确认是准入前置条件。库满时若拒绝或路由事件缺失，全量决策账本不能签署完整。未模拟断电或物理磁盘损坏。')
table('断连点 | 强确认且有路由 | 完整读取对照误拒 | 持久事件')
for label in ['ordinary','stream']:
    a=events(label)
    prev=n=fail=0
    for x in read('disconnect'):
        if x['label']!=label:continue
        batch=a[prev:x['end']]
        prev=x['end']
        ok=sorted(e['policyId'] for e in batch)==sorted(['model','audit:required:model','routing:dispatch:attempt:0']) and len(set(e['requestId'] for e in batch))==1 and x['dispatch']==1
        if x['early']:n+=ok
        else:fail+=not(ok and x['status']==200)
    row(label,frac(n,10),frac(fail,10),len(a))
note('普通请求在 Mock 已接收且尚未回复时关连接。SSE 在客户端收到首行后断开。计数为授权、强确认与路由事件，未覆盖请求体上传中断。')
note('## L4 本地完整鉴权和强审计')
def group(data,k,c,mode):
    phases=[x for x in data if (x['kind'],x['c'],x['mode'])==(k,c,mode)]
    if not phases:return None
    sides=[[x for x in phases if x['side']==side] for side in ['asp','direct']]
    assert len(sides[0])==len(sides[1]) and len(sides[0])>=3
    g,d=[[phase(x) for x in side] for side in sides]
    assert all(a['rep']==b['rep'] for a,b in zip(*sides))
    med=statistics.median
    return dict(qps=med(x[0] for x in g),direct=med(x[0] for x in d),
        delta=[med(a[1][i]-b[1][i] for a,b in zip(g,d)) for i in [0,2]],
        fail=sum(x[2] for x in g),reject=sum(t[0] in [401,403,429,503] for x in sides[0] for t in x['rows']),
        total=sum(len(x['rows']) for x in sides[0]),warmfail=sum(not t[3] for x in sides[0] for t in x['warm']['rows']))
perf=rows(R/'perf.jsonl.gz')
history=sum([rows(B.parent/'round4/results'/p/'e2e.jsonl.gz') for p in ['1-r4','2-r4']],[])
table('协议 C | R4 历史 QPS | R4 重测 QPS | 本轮直连 | 本轮 QPS | 留存率 | R4 重测 Δ50/99 ms | 本轮 Δ50/99 ms | 拒绝 | 失败含拒绝')
def fmt(v):return ' / '.join(f'{x:.3f}' for x in v['delta'])
summary=[]
for k in ['llm','sse','mcp']:
    for c in [16,64]:
        h=group(history,k,c,'enforce')
        a,b=[group(perf,k,c,mode) for mode in ['r4','full']]
        assert a['total']==b['total']==9216
        summary.append(dict(kind=k,c=c,historical=h,baseline=a,full=b))
        row(f'{k} {c}',round(h['qps']) if h else '未采',round(a['qps']),round(b['direct']),round(b['qps']),f"{100*b['qps']/a['qps']:.1f}%",fmt(a),fmt(b),frac(b['reject'],b['total']),b['fail'])
(R/'summary.json').write_text(json.dumps(summary,indent=2))
note('R4 历史为常规 Enforce 两批次。留存率以同机 R4 重测为分母，双方相同载荷、4 worker、严格 JWT、每组各 3 轮，每轮预热 256 后采 3072，轮换先后顺序。每轮成功数除以总秒数，Δ 为成功全响应耗时分位数减配对 Direct 分位数，取三轮中位数。拒绝统计 401/403/429/503。')
note('本轮增加用户和租户必需、50 条不命中的资源规则、强持久审计，模型响应正则及 SSE 窗口，MCP 有会话且检查必需参数。审批、远端 PDP 与 Broker 在 L2 单测路径之外的真实入口另测，不计入 L4 本地策略吞吐。负载为短响应，不代表真实模型或外部服务时延。')
for k in ['llm','sse','mcp']:
    ids=collections.Counter()
    with gzip.open(R/f'full-{k}.audit.gz') as f:
        for line in f:
            e=json.loads(line)['event']
            if (e['policyId'] or '').startswith('audit:required:'): ids[e['requestId']]+=1
    note(f'{k} 含预热强确认覆盖 {len(ids)}/19968 个请求，确认事件 {sum(ids.values())} 条。')
shutdown=read('shutdown')
note(f'共 {len(shutdown)} 个网关进程完成优雅退出。详细数据见 results，复现与边界见 README。')
(B/'report.md').write_text('\n'.join(lines)+'\n')
