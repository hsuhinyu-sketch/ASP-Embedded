import json, gzip, collections, math, re, statistics
from pathlib import Path
from statistics import median as med

def rows(path):
    with (gzip.open(path,'rt') if path.suffix=='.gz' else path.open()) as f:
        return list(map(json.loads,f))

def pct(vals):
    v=sorted(vals)
    return [v[math.ceil(q*len(v))-1] for q in (.5,.95,.99)]

def triple(vals):
    return ' / '.join(f'{v:.3f}' for v in vals)

def phase(v):
    valid=[x for x in v['rows'] if x[3]]
    return len(valid)/v['seconds'],pct(t[1]/1e6 for t in valid),len(v['rows'])-len(valid)

def strong(paths,c):
    vv=[v for path in paths for v in rows(path/'pressure.jsonl.gz') if v['c']==c]
    assert len(vv)==3*len(paths) and all(len(v['rows'])==512 and len(v['warm']['rows'])==c for v in vv)
    ratios=[phase(v) for v in vv]
    if 'direct' in vv[0]:
        direct=[phase(v['direct']) for v in vv]
        assert not sum(v[2] for v in direct)
        delta=' / '.join(f'{med(g[1][k]-d[1][k] for g,d in zip(ratios,direct)):.3f}' for k in (0,2))
    else:delta='未配对'
    codes=collections.Counter(t[0] for v in vv for t in v['rows'])
    return dict(qps=med(x[0] for x in ratios),delta=delta,n=len(vv)*512,rej=codes[403],fail=sum(x[2] for x in ratios),
                warmfail=sum(not t[3] for v in vv for t in v['warm']['rows']),codes=codes)

def journal(d,name):
    records=rows(d/(name+'-journal.jsonl.gz'))
    ids=collections.defaultdict(list)
    for i,r in enumerate(records,1):
        e=r['event']
        assert i==r['sequence']==e['sequence']
        ids[e['requestId']].append(e['policyId'])
    return ids,len(records)

def durability(d):
    assert all(x['code']==0 for x in rows(d/'shutdown.jsonl'))
    ids,n=journal(d,'pressure')
    rr=[t for v in rows(d/'pressure.jsonl.gz') for w in (v,v['warm']) for t in w['rows']]
    ok=sum(t[3] for t in rr)
    assert len(ids)==len(rr)==5616
    assert sum(p.count('audit:required:model') for p in ids.values())==ok
    return n,ok

def e2e(dirs):
    groups=collections.defaultdict(list)
    for d in dirs:
        for v in rows(d/'e2e.jsonl.gz'):
            assert len(v['rows'])==3072
            groups[(v['kind'],v['mode'],v['c']),v['side']].append(phase(v))
    assert len(groups)==32 and all(len(v)==len(dirs)*3 for v in groups.values())
    res={}
    for (key,side),vv in groups.items():
        if side!='asp':continue
        dd=groups[key,'direct']
        res[' '.join(map(str,key))]=dict(qps=med(x[0] for x in vv),direct=med(x[0] for x in dd),
            delta=[med(a[1][i]-b[1][i] for a,b in zip(vv,dd)) for i in range(3)],
            errors=sum(x[2] for x in vv+dd))
    return res

def policy(d):
    out=[]
    for mode in ('audit','shadow','enforce'):
        name='policy'+mode
        ev=[r['event'] for r in rows(d/(name+'-journal.jsonl.gz'))]
        rr=rows(d/(name+'.jsonl'))[:-1]
        assert len(rr)==len({v['user'] for v in rr})==100
        hits=deny=fpr=allowed=0
        for v in rr:
            bad=v['user'].startswith('fixture')
            deny+=bad and v['status']==403
            fpr+=not bad and v['status']==403
            allowed+=not bad and v['status']==200
            hits+=any(e.get('requestId') and e.get('userId')==v['user'] and
                      e.get('policyId')==('fixture-deny-'+str(v['i']) if bad else 'model') and
                      e.get('decision')==('deny' if bad else 'allow') and
                      e.get('action','').startswith('ModelInvoke') for e in ev)
        assert all(v['status'] in (200,403) for v in rr)
        out.append([mode,deny,allowed,fpr,hits])
    return out

def timings(d):
    log=(d/'pressure.log').read_text()
    samples={}
    for key in ['admission_ns','enqueue_ns','sync_ns','batch_records']:
        x=[int(v) for v in re.findall(key+r'=(\d+)',log)]
        assert x,key
        samples[key]=[len(x),triple(pct([v/1000 for v in x] if key.endswith('_ns') else x))]
    # The single journal thread logs syncs before each completed batch. Keep
    # control-file/initialization syncs in the all-calls series only.
    batch_sync=[]
    pending=None
    for line in log.splitlines():
        if m:=re.search(r'sync_ns=(\d+)',line):
            pending=int(m[1])
        if 'batch_records=' in line:
            assert pending is not None
            batch_sync.append(pending/1000)
            pending=None
    samples['batch_sync_us']=[len(batch_sync),triple(pct(batch_sync))]
    return samples,collections.Counter(re.findall(r'reason="?(slots_full|admission_timeout|queue_full|enqueue_timeout|disconnected)',log))

def regression(path,n=300):
    data=[r for r in rows(path) if 30<=r['t']<n]
    return statistics.linear_regression([x['t']/60 for x in data],[x['rss']/2**20 for x in data]).slope

def totals(f):
    return [sum(map(int,g)) for g in zip(*re.findall(r'test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored',f.read_text()))]

def heap(d,name,n):
    samples=rows(d/(name+'.jsonl'))
    h=[json.loads(l[8:])['specific'] for l in (d/(name+'.log')).read_text().splitlines() if l.startswith('R3 heap ')]
    assert len(h)>=n//2
    out=[]
    for i in (31,n):
        x=samples[i]
        y=h[(i+1)//2]
        out.append([name,round(x['t']),x['Threads'],*[f'{v/2**20:.2f}' for v in [x['rss'],y['allocated'],y['active'],y['resident'],y['metadata']]]])
    return out

def worker_metrics(root):
    results=[]
    for workers,base in [(4,root),(6,root/'six')]:
        for kind in ['mcp','rag']:
            pair=[]
            for dirs in [('0-r2','3-r2'),('1-r3','2-r3')]:
                data=[v for folder in dirs for v in rows(base/folder/'e2e.jsonl.gz')
                      if v['kind']==kind and v['side']=='asp' and v['c']==16]
                assert len(data)==6
                cpu=med((v['ticks'][1]-v['ticks'][0])/v['hz']/v['seconds'] for v in data)
                qps=med(phase(v)[0] for v in data)
                per_core=med(phase(v)[0]*v['seconds']*v['hz']/(v['ticks'][1]-v['ticks'][0]) for v in data)
                pair.append((round(qps),f'{cpu:.2f}',round(per_core),sum(phase(v)[2] for v in data)))
            results.append([workers,kind,*pair[0],*pair[1],f'{(pair[1][0]/pair[0][0]-1)*100:+.2f}%'])
    return results
