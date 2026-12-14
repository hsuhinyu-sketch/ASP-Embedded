"""Generate only from the frozen reference rounds, diagnostics and one completed run."""
from analysis import (worker_metrics,Path,json,re,statistics,rows,pct,med,triple,policy,strong,durability,journal,
                      e2e,regression,totals,heap,timings)
from sample import metrics
import math
b=Path('benchmarks/round3')
d=b/'diagnostics'
r=b/'results'
one,two=[Path(f'benchmarks/round{i}/results') for i in (1,2)]
def table(header,body):
    return '\n'.join('| '+' | '.join(map(str,x))+' |' for x in [header,['---']*len(header),*body])
def test(i):
    code=int((r/f'tests-{i}.exit').read_text())
    t=totals(r/f'tests-{i}.log')
    assert len(t)==3 and t[1]==code==0
    return [i,*t,code]
tests=[test(i) for i in range(1,6)]
p=policy(r)
assert p==[['audit',0,50,0,100],['shadow',0,50,0,100],['enforce',50,50,0,100]]
ab=[[r/'0-r2',r/'3-r2'],[r/'1-r3',r/'2-r3']]
s=[{c:strong(group,c) for c in (16,64,256)} for group in [[one],[two],[r],*ab]]
dur=[durability(z) for z in [r,*ab[1]]]
drain,n=journal(r,'drain')
dr=[t for w in rows(r/'drain.jsonl') for t in w['rows']]
assert len(dr)==len(drain)==1056 and all(t[3] for t in dr)
assert all(sorted(v)==['model','routing:dispatch:attempt:0'] for v in drain.values())
ts,reason=timings(r/'timing')
strong_rows=[]
for c in (16,64,256):
    for tag,v in zip(['R1','R2','R3','ABBA R2','ABBA R3'],s):
        x=v[c]
        strong_rows.append([tag,c,round(x['qps']),x['delta'],f"{x['rej']}/{x['n']}",x['fail']-x['rej'],x['warmfail']])
a=[e2e(z) for z in ab]
compare=[]
for k,left in a[0].items():
    right=a[1][k]
    compare.append([k,round(left['qps']),round(right['qps']),f"{(right['qps']/left['qps']-1)*100:+.2f}%",
                    round(right['direct']),triple(right['delta']),right['errors']])
declines=[k for k,x in a[0].items() if a[1][k]['qps']<x['qps']]
soaks=[metrics(r,k,n) for k,n in [('standard',300),('extended',600)]]
soakrows=[]
for name,v in zip(['standard','extended'],soaks):
    data=[x for x in rows(r/(name+'.jsonl')) if 30<=x['t']<(300 if name=='standard' else 600)]
    workers=[sum(z.startswith('agentgateway-') for z in x['threads']) for x in data]
    soakrows.append([name,v['ok'],v['errors'],f"{v['slope']:+.5f}",f"{v['lo']:.2f}–{v['peak']:.2f}",f"{v['jump']:.2f}",f'{min(workers)}–{max(workers)}'])
stores=[rows(z/'store-pipeline-unused.jsonl') for z in (one,two,r)]
assert all(len(x)==40 for x in stores)
last=stores[2][-1]
assert last['live']+last['reclaimed']==20000 and last['rejected']==0
caps=rows(r/'limits.jsonl')
assert len(caps)==3
def mem(v):return f"{v['rssKiB']/1024:.2f}"
board=[[f'强审计 C{c} 成功 QPS',*[round(g[c]['qps']) for g in s[:3]]] for c in [16,64,256]]
board+=[['C256 正式拒绝 / 1536',*[v[256]['rej'] for v in s[:3]]],
        ['Broker 首批 → 末批 MiB',*[mem(v[0])+' → '+mem(v[-1]) for v in stores]],
        ['原规则 ID / 300',*[sum(x[-1] for x in policy(v)) for v in [one,two,r]]],
        ['五分钟斜率 MiB/min',*[f"{regression(v/'soak.jsonl'):+.3f}" for v in (one,two)],f"{soaks[0]['slope']:+.3f}"],
        ['Release MiB',*[f"{int((v/'binary.log').read_text().split()[0])/2**20:.2f}" for v in [one,two]],f"{int((r/'size.log').read_text().split()[-1])/2**20:.2f}"]]
thermal=rows(r/'thermal.jsonl')
temp=[v/1000 for t in thermal for v in t['cpu_mC'].values() if v]
freq=[v/1000 for t in thermal for v in t['freq_kHz'].values() if v]
def sensor(vals):return f'{min(vals):.1f} / {med(vals):.1f} / {max(vals):.1f}' if vals else '系统未提供'
prot=rows(r/'protected.jsonl')
normal=rows(r/'mcp-after.jsonl')
assert len(prot)==331 and len(normal)==1000
protected_ok=sum(x['ok'] for x in prot[:-1] if x['i']>=0)
fpr=sum(v['status']==403 for v in normal)
mcpok=sum(v['status']==200 for v in normal)
content=[]
for mode in ('audit','shadow','enforce'):
    z=rows(r/f'content{mode}.jsonl')[:-1]
    content.append([mode,sum(x['text']=='BENCHMARK_RESERVED' and x['status']==403 for x in z),
                    sum(x['text']=='hello' and x['status']==403 for x in z)])
micro=rows(r/'micro.jsonl')
assert len(micro)==19
fault=[]
for group in ('fault','eviction'):
    data=rows(r/(group+'enforce.jsonl'))
    switches=[x for x in data if x.get('phase')=='503' and x['i']>=10]
    ok=[x['ms'] for x in switches if x['status']==200 and x['content']=='local']
    fault.append([group,len(switches),len(ok),triple(pct(ok)) if ok else '无成功接管'])
sessions=rows(r/'sessions.jsonl')[:-1]
split=[x for x in rows(r/'r2-split.jsonl') if x['phase']=='formal' and x['c']==256]
probe=(d/'pressure.log').read_text()
diag=[metrics(d,name,n) for name,n in [('original',300),('decay',150)]]
env=(r/'environment.log').read_text().splitlines()
cpu=next((z.split(':',1)[1].strip() for z in env if z.startswith('Model name:')),'见 environment.log')
baseline=(r/'baseline.log').read_text().splitlines()[-1]
summary=dict(strong=s,soaks=soaks,diagnostics=diag,paired=a,timings=ts,policy=p,tests=tests)
(r/'summary.json').write_text(json.dumps(summary,indent=2))
def graph():
    traces=[(two,'soak','R2',300,'#ae432b'),(r,'standard','R3 300s',300,'#08786b'),(r,'extended','R3 600s',600,'#3955b6')]
    svg=['<svg xmlns="http://www.w3.org/2000/svg" width="820" height="340" viewBox="0 0 820 340"><rect width="100%" height="100%" fill="white"/><g font-family="sans-serif" fill="#1b3543" font-size="13"><text x="45" y="24">RSS · MiB</text>']
    peak=max(x['rss']/2**20 for path,name,_,n,_ in traces for x in rows(path/(name+'.jsonl')) if 0<=x['t']<n)
    ceiling=math.ceil(peak/20)*20
    for v in range(0,ceiling+1,20):
        y=300-250*v/ceiling
        svg.append(f'<path d="M55 {y}H775" stroke="#dce4e8"/><text x="20" y="{y+4}">{v}</text>')
    for i in range(0,601,60):
        svg.append(f'<text x="{55+i*1.2}" y="324" text-anchor="middle">{i}s</text>')
    for i,(path,name,label,n,color) in enumerate(traces):
        pts=' '.join(f"{55+x['t']*1.2:.1f},{300-250*x['rss']/2**20/ceiling:.1f}" for x in rows(path/(name+'.jsonl')) if 0<=x['t']<n)
        svg.append(f'<text x="{395+i*130}" y="24" fill="{color}">● {label}</text><polyline points="{pts}" fill="none" stroke="{color}" stroke-width="1.6"/>')
    (r/'rss.svg').write_text(''.join(svg)+'</g></svg>')
graph()
def gate(ok):return '通过' if ok else '未通过'
report=f"""# ASP Round 3 专项复测

## 三轮核心对照

{table(['指标','R1','R2','R3'],board)}

标准和扩展长稳数值门禁{gate(all(x['slope']<=.125 and x['errors']==0 for x in soaks))}。强审计 C256 无拒绝门禁{gate(all(s[i][256]['fail']==0 and s[i][256]['warmfail']==0 for i in [2,4]))}。C16 / C64 成功 QPS 达到 R2 历史值的门禁{gate(all(s[2][c]['qps']>=s[1][c]['qps'] for c in (16,64)))}。真实攻击拦截率未测，不能判定完整安全门禁通过。

R2 本地标签 bench-round2 对应 {env[1]}。R3 在 {env[0]} 工作树构建。{cpu}，Linux，4 个网关 worker，回环 Mock。环境、源码、工具链和 Release 哈希见 results/environment.log、source.log、binaries.log。交替复测 R2 二进制来源为 {baseline}。未调整 Policy 或 Android。

## RSS 取证与修复

![每秒 RSS](results/rss.svg)

{table(['R3 时长','成功','失败','MiB/min','RSS 范围 MiB','最大单秒增量 MiB','数据面线程范围'],soakrows)}

独立新进程、并发 32、固定有效签名、Enforce LLM、无持久审计。每秒采样，斜率、范围和最大上跳均用 [30 秒, 负载结束) 窗口。斜率为带截距最小二乘，启动和结束后观察点不参与拟合。

### 分配器配置与未达标记录

所有正式 R3 网关均通过 gateway.sh 启动，在原二进制上应用 Linux jemalloc 参数 `MALLOC_CONF=narenas:4,tcache_max:8192,dirty_decay_ms:250,muzzy_decay_ms:0`。tcache_max 限制可进入线程缓存的单个对象大小。保留原堆采样，不改系统配置。R2、Mock、负载器与独立微基准沿用原配置。A/B 衡量代码和运行参数共同效果。裸二进制未内置这组参数。

同一 R3 二进制未加参数时，首次五分钟 / 十分钟为 {regression(d/'plot-error/standard.jsonl'):+.5f} / {regression(d/'plot-error/extended.jsonl',600):+.5f} MiB/min，但当时绘图缺少 math 导入，脚本未通过。修复绘图后，五分钟为 {regression(d/'rss-miss/standard.jsonl'):+.5f}，超限后中止该轮。数据面替补线程扩张已经消失，仍有匿名页缓慢变化。仅把 dirty / muzzy 回收时间改为 250 / 0 ms 时为 {regression(d/'tune/decay.jsonl'):+.5f}。再限制 Arena 和线程缓存对象大小的独立五分钟为 {regression(d/'compact/decay.jsonl'):+.5f}。这些单次诊断没有合并到正式门禁，无法证明每次调度和负载下都能满足阈值。

### 修复前的独立探针

{table(['组','约秒','线程','RSS','allocated','active','resident','metadata'],heap(d,'original',300)+heap(d,'decay',150))}

单位 MiB。R2 标签的独立 Release 副本每两秒刷新 jemalloc epoch，使用 stats.allocated 估算分配器在用字节，含缓存与大小分级误差。它不能给出逐对象可达性。表按采样序号近似对齐，首个堆样本在启动时，偏差约一个采样周期。R2 历史没有堆探针。两次独立实验的斜率分别为 {diag[0]['slope']:+.3f} 和 {diag[1]['slope']:+.3f} MiB/min。

原配置约第 65 至 67 秒，线程 24 → 32，RSS 78.2 → 90.2，allocated 11.7 → 13.3，resident 34.0 → 45.3。分配器驻留增量显著大于在用字节增量。限制 jemalloc 为 4 个 Arena、dirty_decay_ms=250、muzzy_decay_ms=0 的 150 秒独立对照仍出现阶梯，数据面线程从第 30 秒的 22 个升至第 149 秒的 51 个。两次时长与调度不同，不能按斜率差估计因果效应。默认分配器为 jemalloc，没有 glibc Arena 归因依据。

在 300 秒探针中，routing_security.rs 的 provider 返回向量共 214 个采样点，长度 1、容量 4。Attempt 是请求内标量。CapabilityBroker 的 Outstanding::sweep 没有触发，该路径无签发或消费。无持久化时不创建 Group Commit writer，事件投影队列仅测试构建启用。另测持久化时 events 与 acks 采到长度 32–64、容量 64。见 diagnostics/original.log、decay.log 与 pressure.log。

定位到 crates/gateway/runtime/src/security_events.rs 的 SecurityEventStore::record_checked。原逻辑对纯内存回调也进入 with_blocking_io，Tokio block_in_place 交接执行核心，引入替补线程、每线程分配与额外驻留。R3 对纯内存直接执行原校验和发布逻辑，普通托管事件仅在 try_send 满时交接阻塞等待。没有更换分配器。新增单 worker 回归测试检查线程申请次数和无持久化时的强制拒绝。实验证据支持该路径为主要诱因，未逐字节分解全部 RSS。

## 持久化与准入

{table(['版本','C','成功 QPS','ΔP50 / ΔP99 ms','403','其他失败','预热失败'],strong_rows)}

同机 Enforce、modelInvoke 必须持久确认。每客户端预热 1 次，每轮正式请求总计 512，主测各 3 轮，ABBA 每版本 6 轮。成功 QPS 取每轮成功数除以整轮时间的中位数。Δ 取每轮成功请求最近秩分位减配对直连分位再取中位数。R1 历史缺配对直连。结果是本机观察值，非生产 SLO。

R2 正式三轮按进程请求序号与预热分界对齐，worker limit 日志依次为 {[x['overload'] for x in split]} 条，等于全部正式 403，最长 403 耗时 {max(x['max403ms'] for x in split):.3f} ms，低于许可等待上限 100 ms。推断 635 次为等待位立即耗尽，等待超时 0，writer 满队或落盘超时 0。原日志将两种准入失败合并，此处为推断。另有预热 3 次 required-audit-unavailable。独立 R2 分支探针含预热直接计得 slots_full {probe.count('R3 slots_full')} 次、wait_expired {probe.count('R3 wait_expired')} 次。

remote_worker.rs 的 evaluate_with_admission 保留 32 个执行许可与 100 ms 准入等待上限，仅本地强制审计的异步等待位从 96 增到 256。最初试用 224 位，首次交替复测仍有 4/3072 个 403，最长 6.74 ms，故停止该轮。证据见 diagnostics/first-pass/1-r3/pressure.log 和对应客户端样本。Tokio 唤醒的等待任务在重新轮询前可能同时占有已分配许可和等待位，因此不能用 256 减去 32 推导等待位上限。最终给每个在途调用预留等待位，未提高实际阻塞工作线程上限。远端调用沿用原准入。group_commit.rs 的默认队列 256 → 512，给同时在途的普通与强制事件留空间。每批最多 64，聚合窗口 2 → 1 ms。默认 failClosed 在强制事件入队失败时拒绝。入队后等待真实 sync_data 确认，没有提前成功或虚构的落盘超时。磁盘持续挂起时仍可能长时间等待。

{table(['C256 独立计时组','样本','P50 / P95 / P99，µs 或条'],[[k,*v] for k,v in ts.items()])}

上表包含预热，独立开启 asp_audit_timing 日志，未并入吞吐。admission 为申请到工作许可，enqueue 为强制发送端入队调用，sync 为 StateJournal::append_encoded 的 sync_data 系统调用区间，batch_records 为每次成功提交条数。sync_ns 行含启动和控制文件同步，batch_sync_us 仅取单 writer 每次提交成功前最后一条 sync_data。表中纳秒字段统一换算为微秒。拒绝原因计数 {dict(reason)}。计时日志存在额外开销。

主测含预热正常退出后，{dur[0][0]} 条事件序号连续，覆盖 5616 个请求，其中 {dur[0][1]} 个成功请求对应等量强制确认。ABBA 中两组 R3 的事件数及确认数为 {dur[1:]}。容量 8 的独立普通回调排空实验在 SIGTERM 后验证 {len(drain)} 个请求、{n} 个事件，每个请求各有 model 和 dispatch。结论仅适用于正常停机与可写存储。

## 安全与业务回归边界

{table(['有效签名静态策略','预期拒绝组 403/50','正常 200/50','误拒/50','决策与规则匹配/100'],p)}

普通静态策略样本 FPR 为 {sum(x[3] for x in p)}/150。按预设身份、动作、决策、请求标识存在及原规则 ID 核对落盘记录。Audit 和 Shadow 允许继续，Enforce 实施拒绝。下表为独立正则内容检查，执行点不同。

{table(['模式','保留标记 403/50','普通内容误拒/50'],content)}

受保护 MCP 正常流程正式成功 {protected_ok}/300，含预热签发 {prot[-1]['issued']}、消费 {prot[-1]['consumed']}。额外 1,000 次正常调用成功 {mcpok}，403 比例 {fpr}/1000。历史首次 403 无足够证据定位。会话初始化 {sum(x['ok'] for x in sessions)}/{len(sessions)}。

{table(['本地容量','有效签发','活跃','超额拒绝'],[[z[k] for k in ['capacity','accepted','live','rejected']] for z in caps])}

40 秒每秒一批 500 次签发、TTL 两秒、不消费。末批活跃 {last['live']}，已回收 {last['reclaimed']}，峰值 RSS {max(z['rssKiB'] for z in stores[2])/1024:.2f} MiB。表中容量契约使用进程内合成值。未运行真实凭证攻击、越权、重放及竞争攻击，攻击样本为零，不能估算真实 TPR。未将静态规则和容量测试计作攻击。

## 全协议、温控及复现

{table(['路径 模式 C','R2 QPS','R3 QPS','变化','R3 配对直连 QPS','R3 ΔP50 / P95 / P99 ms','R3 两侧失败'],compare)}

非持久化，R2 / R3 / R3 / R2，各版本每格 6 轮、每轮每侧 3,072 次，预热 max(256,3×并发)。下降组 {', '.join(declines) or '无'}。顺序控制减少热偏差，未绑核、未锁频，不能证明统计等效。重负载段间冷却 15 秒。每秒读取 scaling_cur_freq 与 CPU 温度。每核频率样本最小 / 中位 / 最大 MHz 为 {sensor(freq)}，温度 °C 为 {sensor(temp)}。包含冷却，不能据此排除瞬时降频。

### MCP 和 RAG 的线程预算对照

{table(['worker','路径','R2 QPS','核','QPS/核','失败','R3 QPS','核','QPS/核','失败','吞吐变化'],worker_metrics(r))}

两版本使用相同配置的 Enforce、16 并发，各 6 轮。CPU 取网关进程 utime 与 stime 的 tick 差除以采样时长，QPS/核 逐轮计算再取中位数。短轮次有时钟量化误差。配置 worker 数不等于全进程用核上限。6 worker 为独立的线程预算敏感性实验，不能用来抵消 4 worker 的下降。

{table(['主模型 503','次数','本地接管','成功 P50 / P95 / P99 ms'],fault)}

{table(['默认并行轮次','通过','失败','忽略','退出码'],tests)}

默认线程数，cargo test --workspace --locked --no-fail-fast，连续五轮。忽略项不计通过。另有 19 项微基准原始数据见 results/micro.jsonl。

根目录运行 `./benchmarks/run_all.sh`。独立诊断复现和依赖见 [说明](README.md)。检查 `sha256sum -c benchmarks/round3/SHA256SUMS` 和 `sha256sum -c benchmarks/round3/results/SHA256SUMS`。所有结果限定本机、本次二进制、Mock 和所列采样窗口。
"""
(b/'report.md').write_text(report)
assert all(v['errors']==0 and v['slope']<=.125 for v in soaks),soaks
assert all(s[i][c]['fail']==s[i][c]['warmfail']==0 for i in (2,4) for c in (16,64,256))
assert all(v['errors']==0 for v in a[1].values())
assert protected_ok==300 and mcpok==1000
assert ts['admission_ns'][0]==ts['enqueue_ns'][0]==2304 and not reason
assert all(s[2][c]['qps']>=s[1][c]['qps'] for c in (16,64))
