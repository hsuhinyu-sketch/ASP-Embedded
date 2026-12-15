"""Recompute R4 tables from archived and current samples. Run from repository root."""
import json
import statistics
from statistics import median
from control import B, DIAG, ROOT as r, sample, options, verify
from analysis import rows, phase, strong, policy, e2e, regression, durability, journal, totals, timings, triple, pct

def table(head,records):
    return '\n'.join('| '+' | '.join(map(str,row))+' |' for row in [head,['---']*len(head),*records])

def change(value,base):
    return f'{(value/base-1)*100:+.2f}%'

def rates(group):
    values=[]
    for v in group:
        assert len(v['rows'])==3072 and len(v['warm']['rows'])==256
        qps,lat,errors=phase(v)
        cores=(v['ticks'][1]-v['ticks'][0])/v['hz']/v['seconds']
        assert cores>0
        values.append((qps,cores,qps/cores,lat[-1],errors))
    return [*map(median,zip(*(v[:4] for v in values))),sum(v[-1] for v in values)]

def mcp4(dirs):
    group=[v for d in dirs for v in rows(d/'e2e.jsonl.gz')
           if v['kind']=='mcp' and v['side']=='asp' and v['c']==16]
    assert len(group)==6
    return rates(group)

def statsrow(tag,v,base):
    return [tag,round(v[0]),f'{v[1]:.2f}',round(v[2]),f'{v[3]:.3f}',v[4],change(v[0],base[0])]

def parse_six(path):
    allrows=rows(path)
    assert len(allrows)==75
    data={}
    for arm in ('r2','r3','r3env','r4','relaxed'):
        group=[x for x in allrows if x['arm']==arm]
        assert sorted(x['pos'] for x in group)==sorted(list(range(5))*3)
        data[arm]=rates(group)
    return data

def score_normal(data):
    result=[]
    for kind in ['llm','mcp']:
        g=[v for v in data if v['kind']==kind]
        assert len(g)==100
        rejected=sum(v['status'] in (401,403) for v in g)
        success=sum(v['ok'] for v in g)
        result.append([kind,len(g),success,rejected,f'{100*rejected/len(g):.2f}%',len(g)-success-rejected])
    return result

versions=[B.parent/f'round{i}'/'results' for i in range(1,5)]
r1,r2,r3,_=versions
pairs=[[r/'0-r2',r/'3-r2'],[r/'1-r4',r/'2-r4']]
historical=[[r3/'0-r2',r3/'3-r2'],[r3/'1-r3',r3/'2-r3']]
four=[mcp4(dirs) for dirs in historical+pairs]
six=parse_six(r/'six.jsonl.gz')
sixnames={'r2':'R2','r3':'R3 裸进程','r3env':'R3 外部参数','r4':'R4 固化','relaxed':'R4 放宽'}
abmetrics=[e2e(x) for x in pairs]
a,b=abmetrics
protocols=[[k,round(a[k]['qps']),round(x['qps']),change(x['qps'],a[k]['qps']),triple(x['delta']),x['errors']] for k,x in b.items()]
down=[k for k in a if a[k]['qps']>b[k]['qps']]
pressures=[{c:strong(g,c) for c in (16,64,256)} for g in [[d] for d in versions]+pairs]
pressure_rows=[]
for c in (16,64,256):
    for label,item in zip(('R1','R2','R3','R4','ABBA R2','ABBA R4'),pressures):
        v=item[c]
        pressure_rows.append([label,c,round(v['qps']),v['delta'],f"{v['rej']}/{v['n']}",v['fail']-v['rej'],v['warmfail']])
persist=[durability(z) for z in [r,*pairs[1]]]
ids,n_events=journal(r,'drain')
dr=[t for w in rows(r/'drain.jsonl') for t in w['rows']]
assert len(dr)==len(ids)==1056 and all(t[3] for t in dr)
assert all(sorted(v)==['model','routing:dispatch:attempt:0'] for v in ids.values())
timing,reasons=timings(r/'timing')
stores=[rows(d/'store-pipeline-unused.jsonl') for d in versions]
assert all(len(x)==40 for x in stores)
last=stores[-1][-1]
policies=list(map(policy,versions))
expected=[['audit',0,50,0,100],['shadow',0,50,0,100],['enforce',50,50,0,100]]
tests=[[i,*totals(r/f'tests-{i}.log'),int((r/f'tests-{i}.exit').read_text())] for i in range(1,6)]
assert all(len(t)==5 and t[2]==t[4]==0 for t in tests)
caps=rows(r/'limits.jsonl')
prot=rows(r/'protected.jsonl')
extra=rows(r/'mcp-after.jsonl')
assert len(prot)==331 and len(extra)==1000
prot_ok=sum(v['ok'] for v in prot[:-1] if v['i']>=0)
extra_ok=sum(v['status']==200 for v in extra)
normal=score_normal(rows(r/'normal.jsonl'))
mcpcounters=json.loads((r/'normal-counts.json').read_text())
content=[]
for mode in ['audit','shadow','enforce']:
    z=rows(r/f'content{mode}.jsonl')[:-1]
    content.append([mode,sum(x['text']=='BENCHMARK_RESERVED' and x['status']==403 for x in z),
                    sum(x['text']=='hello' and x['status']==403 for x in z)])
fault=[]
for name in ('fault','eviction'):
    z=rows(r/(name+'enforce.jsonl'))
    group=[v for v in z if v.get('phase')=='503' and v['i']>=10]
    ok=[v['ms'] for v in group if v['status']==200 and v['content']=='local']
    fault.append([name,len(group),len(ok),triple(pct(ok)) if ok else '未接管'])
assert len(rows(r/'micro.jsonl'))==19
opt=rows(DIAG/'options.jsonl')
opt_names=['arm','arenas.narenas','opt.narenas','opt.tcache_max','opt.dirty_decay_ms','opt.muzzy_decay_ms','env_present']
mem={}
memrows=[]
for label,n in [('standard',300),('extended',600),('relaxed',300)]:
    entry,=options(r/(label+'.log'))
    verify(entry,[4,16384 if label=='relaxed' else 8192,250,0,label=='relaxed'])
    proc=json.loads((DIAG/(label+'-process.json')).read_text())
    assert proc['env_present']==(label=='relaxed') and proc['binary'].endswith('/round4/bin/r4')
    opt.append(dict(arm=label,**entry))
    v=mem[label]=sample.metrics(r,label,n)
    rr=[z for z in rows(r/(label+'.jsonl')) if 30<=z['t']<n]
    workers=[sum(t.startswith('agentgateway-') for t in z['threads']) for z in rr]
    v['workers']=[min(workers),max(workers)]
    v['pass']=v['slope']<=.125 and v['errors']==0 and v['workers']==[4,4]
    memrows.append([label,n,v['ok'],v['errors'],f"{v['slope']:+.5f}",f"{v['lo']:.2f}–{v['peak']:.2f}",f"{v['jump']:.2f}",f"{min(workers)}–{max(workers)}",'通过' if v['pass'] else '未通过'])
sizes=[int((d/'binary.log').read_text().split()[0]) for d in (r1,r2)]+[int((d/'size.log').read_text().split()[-1]) for d in (r3,r)]
board=[[f'强审计 C{c} 成功 QPS',*[round(x[c]['qps']) for x in pressures[:4]]] for c in (16,64,256)]
board.extend([['C256 拒绝 / 1536',*[x[256]['rej'] for x in pressures[:4]]],
              ['五分钟斜率 MiB/min',*[f"{regression(d/'soak.jsonl'):+.3f}" for d in (r1,r2)],f"{regression(r3/'standard.jsonl'):+.5f}",f"{mem['standard']['slope']:+.5f}"],
              ['Broker 末批 RSS MiB',*[f"{x[-1]['rssKiB']/1024:.2f}" for x in stores]],
              ['原规则 ID / 300',*[sum(x[-1] for x in group) for group in policies]],
              ['Release MiB',*[f'{v/2**20:.2f}' for v in sizes]]])
summary=dict(strong=pressures,soaks=mem,mcp4=four,mcp6=six,normal=normal,tests=tests,options=opt,policy=policies[-1],protocols=abmetrics,timing=timing)
(r/'summary.json').write_text(json.dumps(summary,indent=2))
thermal=rows(r/'thermal.jsonl')
temps=[v/1000 for z in thermal for v in z['cpu_mC'].values() if v]
freq=[v/1000 for z in thermal for v in z['freq_kHz'].values() if v]
def range_text(arr):return f'{min(arr):.1f} / {median(arr):.1f} / {max(arr):.1f}' if arr else '未提供'
env=(r/'environment.log').read_text().splitlines()
cpu=next((z.split(':',1)[1].strip() for z in env if z.startswith('Model name:')),'见 environment.log')
strong_ok=all(pressures[idx][c]['fail']==pressures[idx][c]['warmfail']==0 for c in (16,64,256) for idx in (3,5))
def gate(ok):return '通过' if ok else '未通过'
diffs=[f"C{c} {change(pressures[3][c]['qps'],pressures[2][c]['qps'])}" for c in (16,64,256)]
report=f"""# ASP Round 4 裸 Release 终测

## 四轮核心对照

{table(['指标','R1','R2','R3','R4'],board)}

裸二进制标准长稳{gate(mem['standard']['pass'])}，额外十分钟验证{gate(mem['extended']['pass'])}。持久审计三档主测及交替复测零失败检查{gate(strong_ok)}。相对 R3 封板主测，成功吞吐变化为 {'、'.join(diffs)}。默认并行测试 5 轮通过。安全对抗项没有可签署的攻击拦截率。

{cpu}，Linux，基于本地 bench-round3 标签 {env[1]} 的未提交工作树。R1、R2、R3 为历史封板数据。R3 使用启动参数，R4 主测直接执行 cargo build --release 生成的网关。全部为本机回环和静态上游，不含模型推理。温度与每核频率每秒采样一次，含冷却时段。最小 / 中位 / 最大分别为 {range_text(temps)} °C 和 {range_text(freq)} MHz。重负载阶段间隔 15 秒，未锁频。

## 编译期参数与运行时证据

{table(opt_names,[[v[k] for k in opt_names] for v in opt])}

Linux 上 tikv-jemallocator 启用了 unprefixed_malloc_on_supported_platforms。crates/gateway/app/src/lib.rs 以指向 NUL 结尾静态字节串的单指针导出 malloc_conf，保留原有 THP、后台线程和 GNU/Linux profiling 选项。四个 opt 值由 jemalloc 控制接口读取。narenas 是配置数量，arenas.narenas 是实际枚举值。该版本 jemalloc 的 arena.c 中 arena_init_huge 为大对象保留额外索引，jemalloc.c 初始化调用成功后执行 narenas_total_inc，因此配置 4 时枚举值为 5。tcache_max 为可缓存对象大小上限（字节），回收时间单位为 ms。

bare、override 和 relaxed 为独立启动检查。standard 与 extended 在长稳进程内读取参数，并从 /proc 核对二进制路径和 MALLOC_CONF 不存在。最后一行 relaxed 来自放宽组的长稳进程。记录见 diagnostics/features.log、options.jsonl、*-process.json 与 results/* 启动日志。

{table(['组','秒','成功','失败','MiB/min','RSS MiB','最大单秒上跳 MiB','数据面线程','门禁'],memrows)}

无持久审计，LLM Enforce、4 worker、32 并发、固定合法 JWT。每组独立进程，1 秒采样，剔除前 30 秒和停机后样本。使用 [30 秒, 负载结束) 所有点和单调时钟拟合带截距最小二乘直线。数值门槛为斜率 ≤ +0.125、数据面线程保持 4、零失败。放宽组只覆盖五分钟。有限窗口不保证长期无泄漏。

## 安全证据与边界

| 真实入口对抗类别 | 攻击数 | TPR | 并发唯一消费 |
| --- | ---: | --- | --- |
| JWT 完整性、时间及授权头 | 0 | 无样本 | 未测 |
| 主体权限、受保护路径及工具 | 0 | 无样本 | 未测 |
| Capability 完整性、过期、重放及竞争 | 0 | 无样本 | 未测 |
| 端到端超额签发 | 0 | 无样本 | 未测 |

未执行上述真实攻击演练。零攻击样本不能给出攻击拦截率，以下为独立正向对照，不可作为分攻击类别的匹配对照。FPR 定义为正常样本中的 HTTP 401 或 403 比例，其他失败另列。

{table(['真实入口','正常样本','响应校验通过','误拒','FPR','其他失败'],normal)}

LLM 为正常签名请求，MCP 为本机受保护 echo，走审批及 Capability 正常流程。记录在 results/normal.jsonl，LLM 保留响应正文，MCP 保留解析后响应值，省略请求凭证。受保护对照签发 {mcpcounters['issued']}，消费 {mcpcounters['consumed']}。另按原流程正式成功 {prot_ok}/300，独立重复 HTTP 200 为 {extra_ok}/1000。历史首次 403 缺少内部日志，无法倒推成因。

{table(['静态策略','Deny 403/50','Allow 200/50','Allow 403/50','原规则与决策匹配/100'],policies[-1])}

{table(['正则内容','保留标记 403/50','普通文本 403/50'],content)}

{table(['进程内容量','合法签发','活跃','额外拒绝'],[[x[k] for k in ('capacity','accepted','live','rejected')] for x in caps])}

容量契约仅针对内置存储。40 秒每秒签发 500 次，TTL 2 秒，不消费。活跃 {last['live']}、回收 {last['reclaimed']}、拒绝 {last['rejected']}，峰值 {max(v['rssKiB'] for v in stores[-1])/1024:.2f} MiB。没有把本地容量测试记为网关攻击样本。

## MCP 吞吐归因

{table(['4 worker，C16','成功 QPS','实占核','QPS/核','P99 ms','失败','相对同期 R2'],[statsrow(tag,v,four[0 if i<2 else 2]) for i,(tag,v) in enumerate(zip(['历史 R2','历史 R3','当前 R2','当前 R4'],four))])}

{table(['6 worker，C16','成功 QPS','实占核','QPS/核','P99 ms','失败','相对同期 R2'],[statsrow(sixnames[k],v,six['r2']) for k,v in six.items()])}

4 worker 使用 R2 / 当前版本 / 当前版本 / R2，各 6 轮。6 worker 为 5 组轮换，每组在各排序位置出现一次，各 5 个进程，每进程 3 轮。每轮每客户端预热 16 次再采 192 次，合计 3,072 个正式请求。协议为 MCP echo，Enforce，无持久审计。成功 QPS、CPU、每核 QPS 与 P99 各取逐轮中位数。进程核数为 CPU tick 增量除以时钟频率和轮次用时。相同 worker 设置未约束总 CPU 配额。R2 存在替补线程扩张，不能只看总 QPS 归因于分配器。

R3 同一二进制从原始默认改为外部参数，吞吐变化 {change(six['r3env'][0],six['r3'][0])}。R4 固化对比 R3 相同外部参数为 {change(six['r4'][0],six['r3env'][0])}，其中也包含构建变化。R4 单独放宽到 16 KiB 对比固化 8 KiB 为 {change(six['relaxed'][0],six['r4'][0])}，相对同期 R2 为 {change(six['relaxed'][0],six['r2'][0])}。历史 6 worker 差距为 −4.71%。根据独立长稳结果和短轮次的不确定性，保留 8 KiB 基线。没有预设等效区间，不能宣称统计等效。

## 持久审计与回归

{table(['版本','C','成功 QPS','ΔP50 / ΔP99 ms','403','其他失败','预热失败'],pressure_rows)}

强制 modelInvoke 审计、Enforce、4 worker、真实 sync_data、默认 failClosed。预热每客户端 1 次，主测 3 轮各 512 次，ABBA 每版本 6 轮。成功请求数除以整轮时间，再取中位数。成功延迟逐轮按最近秩取分位，减配对直连分位后取中位数。主测和两次 R4 复测的停机核对结果为 {persist}，每项依次为事件条数与强制确认数。含预热，每个进程核对 5,616 个请求及连续序号。容量 8 的独立排空实验 {len(ids)} 个请求、{n_events} 条事件。仅覆盖正常 SIGTERM 与可写存储。

{table(['C256 计时','数量','P50 / P95 / P99，µs 或条'],[[k,*v] for k,v in timing.items()])}

计时组单独开日志且含预热。ns 字段统一换算为 µs。batch_sync_us 取每次提交前最后一条 sync_data。计时日志中的准入与排队拒绝为 {dict(reasons)}。

{table(['路径 模式 C','R2 QPS','R4 QPS','变化','R4 ΔP50 / P95 / P99 ms','R4 两侧失败'],protocols)}

常规协议均关闭持久化，每轮每侧采 3,072 次。下降组为 {', '.join(down) or '无'}。短时差值仅描述此轮，不能排除频率与温控波动。

{table(['主端 503','样本','本地接管','成功 P50 / P95 / P99 ms'],fault)}

{table(['并行轮次','通过','失败','忽略','退出码'],tests)}

默认线程数连续运行 cargo test --workspace --locked --no-fail-fast，忽略项不计通过。另有 19 项组件原始样本见 results/micro.jsonl。复现与校验见 [README](README.md)。本轮未修改 Policy 算法、MCP 业务链路和 Android 代码。没有验证 Android、其他 libc、生产模型、强杀、断电和更长时间的运行。
"""
(B/'report.md').write_text(report)
assert strong_ok and policies[-1]==expected
assert all(z['errors']==0 for z in b.values()) and all(z[-1]==0 for z in six.values())
assert last['live']+last['reclaimed']==20000 and last['rejected']==0
assert prot_ok==300 and extra_ok==1000 and all(x[2]==100 for x in normal)
assert mcpcounters=={'issued':100,'consumed':100}
assert mem['standard']['pass'],mem['standard']
