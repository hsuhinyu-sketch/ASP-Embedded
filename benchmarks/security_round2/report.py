"""Reconcile HTTP outcomes with durable IDs and the writer's independent counters."""
import collections
import gzip
import json
from pathlib import Path
import random
import re
from statistics import median
import sys

B = Path(__file__).resolve().parent
R = B/'results'
S = B.parent/'security_round1/results'
sys.path.insert(0, str(B.parent/'round3'))
from analysis import rows, phase

lines = ['# Security Round 2 · 强审计存储预留']
data = {'capacity':{},'trials':{},'tests':[]}


def note(s):
    lines.extend(['',s])


def table(header):
    lines.extend(['','| '+header+' |','|'+'---|'*(header.count('|')+1)])


def row(*items):
    lines.append('| '+' | '.join(map(str,items))+' |')


def audit(label):
    previous = label == 'bounded'
    d = S if previous else R
    requests = [x for x in rows(d/('capacity.jsonl' if previous else 'requests.jsonl')) if x['label']==label]
    raw = rows(d/(label+'.audit.gz'))
    for i, r in enumerate(raw, 1):
        assert r['sequence']==r['event']['sequence']==i
    sets = collections.defaultdict(set)
    for r in raw:
        e = r['event']
        key = (e['decision'],e['policyId'])
        assert e['requestId'] not in sets[key], key
        sets[key].add(e['requestId'])
    ack = sets['allow','audit:required:model']
    routes = sets['allow','routing:dispatch:attempt:0']
    denial = sets['deny','security:required-audit-unavailable']
    route_denial = sets['deny','routing:dispatch:attempt:0']
    n = sum(x['status']==200 for x in requests)
    blocked = sum(x['status']==403 for x in requests)
    leak = sum(x['dispatch'] for x in requests if x['status']==403)
    assert n+blocked==len(requests) and n==len(ack) and not leak
    assert all(x['dispatch']==int(x['status']==200) for x in requests)
    assert not ack.intersection(denial|route_denial)
    result = dict(allowed=n,blocked=blocked,acks=len(ack),routes=len(ack & routes),
                  denied=len(denial),route_denied=len(route_denial),leaks=leak,events=len(raw))
    if not previous:
        info = next(x for x in rows(R/'layout.jsonl') if x['label']==label)
        log = gzip.open(R/(label+'.log.gz'),'rt').read()
        drain, = [line for line in log.splitlines() if 'managed audit drained' in line]
        metrics = {k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',drain)}
        warnings = log.count('audit priority capacity overflow')
        assert 'panicked at' not in log
        assert info['calls']==n and metrics['committed']==len(raw)
        assert ack==routes and ack <= sets['allow','model']
        assert metrics['reserve_bytes']==314573
        assert metrics['required_denial_overflows']==blocked-len(denial)
        assert metrics['priority_overflows']==2*blocked-len(denial)-len(route_denial)
        assert metrics['failures']==metrics['priority_overflows']+metrics['admission_blocks']
        assert sum(info['sizes'])==len(gzip.open(d/(label+'.audit.gz'),'rb').read())
        assert len(info['sizes'])==2 and max(info['sizes'])<=1048576
        if label=='standard':
            assert blocked==20 and denial==route_denial and len(denial)==20 and not warnings
        else:
            assert blocked==160 and metrics['required_denial_overflows']>0 and warnings>0
            assert metrics['writable_bytes']==0 and info['sizes']==[1048576]*2 and info['after_full']>0
        result.update(info,metrics=metrics,warnings=warnings)
    data['capacity'][label]=result
    row('SEC1' if previous else label,n,blocked,f'{len(ack)}/{n}',f'{len(ack & routes)}/{n}',
        f'{len(denial)}/{blocked}',f'{len(route_denial)}/{blocked}',f'{leak}/{blocked}',len(raw))


def performance(kind):
    trials = []
    for i in range(12):
        pair = {}
        for v in ['sec1','gateway']:
            sample = {x['side']:x for x in perf if x['rep']==i and x['kind']==kind and x['mode']==v}
            g,d = sample['asp'],sample['direct']
            assert all(x['c']==64 and len(x['rows'])==3072 and len(x['warm']['rows'])==256 for x in (g,d))
            assert not any(not t[3] for x in (g,d) for t in x['warm']['rows'])
            q,lat,err = phase(g)
            direct,base,derr = phase(d)
            assert derr==0
            pair[v] = dict(qps=q, direct=direct, failed=err, rejected=sum(t[0] in (401,403,429,503) for t in g['rows']),
                           p50=lat[0]-base[0],p99=lat[2]-base[2])
        trials.append(pair)
    data['trials'][kind] = trials
    for v in ['sec1','gateway']:
        for block in range(2):
            counts = collections.Counter()
            with gzip.open(R/f'{v}-{block}'/f'full-{kind}.audit.gz') as f:
                for line in f:
                    e=json.loads(line)['event']
                    if (e['policyId'] or '').startswith('audit:required:'):
                        counts[e['requestId']]+=1
            assert len(counts)==19968 and set(counts.values())=={2 if kind=='mcp' else 1}
    def med(v,field):
        return median(t[v][field] for t in trials)
    def delta(v):
        return f"{med(v,'p50'):.3f} / {med(v,'p99'):.3f}"
    q1,q2 = [med(v,'qps') for v in ['sec1','gateway']]
    ratios = [100*(t['gateway']['qps']/t['sec1']['qps']-1) for t in trials]
    rng=random.Random(42)
    boot=sorted(median(rng.choices(ratios,k=12)) for _ in range(10000))
    rejected=sum(t['gateway']['rejected'] for t in trials)
    failed=sum(t['gateway']['failed'] for t in trials)
    assert not any(t['sec1']['failed'] for t in trials)
    row(kind,round(q1),round(q2),f'{100*(q2/q1-1):+.2f}%',delta('sec1'),delta('gateway'),f'{rejected}/36864',failed)
    return f'{kind} 配对变化中位数 {median(ratios):+.2f}%（描述性区间 {boot[249]:+.2f}% 至 {boot[9749]:+.2f}%）。'


note('## 存储条件与判定')
note('两个 1 MiB 段、保留 3600 秒、Enforce 与 modelInvoke 强审计。默认预留 15%（314573 字节），ASP_AUDIT_RESERVE_PERCENT 可配置 1–40 的整数。按编码后整条记录与可写余量判断，包含轮转损失。普通事件触线后停止准入，拒绝、派发、续传与输出检查可继续写入。已关闭段过期回收后重新判断。')
note('模型准入决策和强确认各自占用记录。准入失败后另有主拒绝和路由拒绝两种证据。以去重 requestId 核对强确认与成功路由的交集，按 Mock 实际收到的调用数独立复核。')
table('场景 | 放行 | 拒止 | 强确认 | 放行路由 | 主拒绝 | 拒绝路由 | 漏放 | 总事件')
for name in ['bounded','standard','extreme']:
    audit(name)
for name in ['standard','extreme']:
    a=data['capacity'][name]
    m=a['metrics']
    note(f"{name} 两段分别使用 {a['sizes']} 字节，占总配额 {sum(a['sizes'])/2097152:.6%}，活动段余量 {m['writable_bytes']} 字节。普通记录被挡 {m['admission_blocks']} 条。主拒绝未落盘 {a['blocked']-a['denied']} 条，独立计数 {m['required_denial_overflows']}。全部优先事件未落盘 {2*a['blocked']-a['denied']-a['route_denied']} 条，独立计数 {m['priority_overflows']}，限频告警 {a['warnings']} 条。")
note(f"两个数据段完全写满后继续请求 {data['capacity']['extreme']['after_full']} 次，均为 403，无上游派发。两组强制确认及成功路由均覆盖全部放行请求。")
note('standard 使用与 SEC1 一致的固定测试主体。extreme 用有效签名的不同长度合成标识调整段尾，只通过网关提交请求，无文件填充或改写。硬上限指配置的两个数据段，不含独立控制日志。')
note('## 默认并行工作区测试')
table('轮次 | 通过 | 失败 | 默认忽略 | 退出码')
for i in range(1,6):
    log=(R/f'test-{i}.log').read_text()
    counts=[sum(map(int,re.findall(r'(\d+) '+k,log))) for k in ['passed','failed','ignored']]
    code=int((R/f'test-{i}.exit').read_text())
    assert not code and not counts[1]
    data['tests'].append(counts)
    row(i,*counts,code)
note('## L4 同机交替对照')
note('两侧都是完整 SEC1 本地安全配置，4 worker，C64，2 组各 6 轮反转顺序。每侧每协议每轮预热 256，正式 3072。QPS 为各轮成功吞吐中位数，Δ 为逐轮相对配对 Direct 的全响应分位差中位数，单位 ms。')
perf=rows(R/'perf.jsonl.gz')
assert len(perf)==144
table('协议 | SEC1 QPS | SEC2 QPS | 变化 | SEC1 Δ50/99 | SEC2 Δ50/99 | SEC2 拒绝 | SEC2 全部失败')
notes=[performance(k) for k in ['llm','sse','mcp']]
note('每协议按 12 对轮次有放回重采样 10000 次，种子 42，取中间 95%。用于描述本机重复波动，无法消除相关性。'+''.join(notes))
shutdown=rows(R/'shutdown.jsonl')
for v in ['sec1','gateway']:
    for block in range(2):
        shutdown.extend(rows(R/f'{v}-{block}'/'shutdown.jsonl'))
assert len(shutdown)==14 and all(x['code']==0 for x in shutdown)
note('14 个网关全部正常排空退出。L4 含预热两侧每协议各 39936 个请求均有强确认。MCP 每请求两次确认。使用本机回环短响应，不包含远程审批服务、实际模型、设备掉电或卷级 ENOSPC。计数器为进程内累计，不能代替已耗尽介质上的事件。')
(R/'summary.json').write_text(json.dumps(data,indent=2)+'\n')
(B/'report.md').write_text('\n'.join(lines)+'\n')
