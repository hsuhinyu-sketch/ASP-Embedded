"""Offline review. Trace positions 0..15 are documented in README.md."""
from pathlib import Path
from statistics import median, fmean
from collections import Counter, defaultdict
from itertools import groupby, chain
import bisect,gzip,json,math,sys
assert __debug__
root=Path(sys.argv[1]) if __name__=="__main__" else None
names=['Begin','Start','Finish','Deliver']
events=['intent','sendStarted','end','delivery']
steps=['enter','queue','stage','collectRest','encodeCheck','write','sync','postCheck','ackDispatch','ackToRecv','leave']
def lines(p):
    with (gzip.open if p.endswith('.gz') else open)(root/p,'rt') as f:
        yield from map(json.loads,f)

def percent(xs):
    xs=sorted(xs)
    assert xs
    return [xs[math.ceil(len(xs)*q/100)-1] for q in [50,95,99]]
def stats(ns):
    x=[v/1000 for v in ns]
    return dict(mean=fmean(x),p=percent(x))
def paired(a,b):
    assert a>0
    return 100*(b-a)/a

def http(label,kind,c,rep,arm,n):
    direct,asp=lines(label+'.http.gz')
    for entry,side in [(direct,'direct'),(asp,'asp')]:
        assert [entry[k] for k in ('kind','c','rep','arm','side')]==[kind,c,rep,arm,side]
        assert entry['seconds']>0 and len(entry['rows'])==n and len(entry['warm']['rows'])==256
        for code,elapsed,first,ok in entry['warm']['rows']+entry['rows']:
            assert code==200 and ok and elapsed>0 and 0<=first<=elapsed
            assert (first>0)==(kind=='sse')
    lat=percent(x[1]/1000 for x in asp['rows'])
    base=percent(x[1]/1000 for x in direct['rows'])
    return asp['rows'],dict(qps=n/asp['seconds'],http=lat,direct=base,
                            added=[x-y for x,y in zip(lat,base)])

def verify(label,kind,n,trace):
    stamps=sorted(lines(label+'.stamps.gz')) if trace else []
    assert len(stamps)==(4*n if trace else 0)
    ids={}
    flow=defaultdict(dict)
    stages=Counter()
    physical=lines(label+'.attempts.gz')
    assert next(physical)==dict(kind='executionJournal',version=3)
    for row,e in enumerate(physical,1):
        phase=events.index(e['kind'])
        if phase==0:
            assert e['trackDelivery'] and e['id']==len(ids)+1 and e['requestId'] not in ids
            ids[e['requestId']]=e['id']
        i=ids[e['requestId']] if phase==3 else e['id']
        assert 1<=i<=len(ids) and phase not in flow[i]
        if phase in (1,2):
            assert phase-1 in flow[i]
        if phase==2:
            expected='bodyComplete' if kind!='mcp' else ('adapterReturned' if i==2 else 'rpcResult')
            assert e['evidence']==expected
        if phase==3:
            assert e['deliveryState']==e['state']=='complete' and e['terminationReason']=='normal'
        stages[phase]+=1
        t=stamps[row-1] if trace else None
        if trace:
            assert len(t)==16 and t[0]==row and t[2]==phase+1
            # A successful channel send can return after the receiver got the command.
            ts=t[3:5]+t[6:]
            assert ts[0]>0 and ts==sorted(ts) and t[4]<=t[5]<=t[14] and t[10]<t[11]
            if phase in (1,2):
                assert t[3]>=flow[i][phase-1][15]
        flow[i][phase]=t
    assert len(ids)==len(flow)==n and stages==Counter({k:n for k in range(4)})
    return flow,stamps

def batches(stamps):
    syncs=[]
    sizes=[]
    for b,grp in groupby(stamps,key=lambda t:t[1]):
        rows=list(grp)
        assert b==len(sizes)+1 and 1<=len(rows)<=64
        assert len({tuple(t[8:13]) for t in rows})==1
        assert all(a[7]<=z[6] and a[13]<=z[13] for a,z in zip(rows,rows[1:]))
        if sizes:
            assert last_ack<=rows[0][6]
        last_ack=rows[-1][13]
        sizes.append(len(rows))
        syncs.append(rows[0][10:12])
    return syncs,sizes

def components(t):
    timeline=t[3:5]+t[6:]
    return [b-a for a,b in zip(timeline,timeline[1:])]

def breakdown(rows):
    vals=[components(t) for t in rows]
    totals=[sum(v) for v in vals]
    data={k:stats(x) for k,x in zip(steps,zip(*vals))}
    data.update(total=stats(totals),sendCall=stats(t[5]-t[4] for t in rows))
    return data

def trace_run(flow,stamps,skip,n,c,client):
    syncs,sizes=batches(stamps)
    ends=[t[1] for t in syncs]
    requests=[[flow[i][k] for k in range(4)] for i in range(skip+1,skip+1+n)]
    rows=list(chain.from_iterable(requests))
    costs=[components(t) for t in rows]
    total=sum(map(sum,costs))
    shares={k:100*sum(v)/total for k,v in zip(steps,zip(*costs))}
    overlap=0
    for t in rows:
        j=bisect.bisect_right(ends,t[4])
        while j<len(syncs) and syncs[j][0]<t[6]:
            lo,hi=syncs[j]
            assert j+1<t[1]
            overlap+=min(t[6],hi)-max(t[4],lo)
            j+=1
    queue=sum(v[1] for v in costs)
    assert 0<=overlap<=queue
    detail=dict(batchCount=len(sizes),batchMean=fmean(sizes),batchPercentiles=percent(sizes),
                syncPerPhysicalGroup=stats(b-a for a,b in syncs),share=shares,
                queueOverSync=100*overlap/queue,stages={k:breakdown(z) for k,z in zip(names,zip(*requests))},
                summedWait=stats(sum(t[15]-t[3] for t in req) for req in requests),
                beginThroughStart=stats(req[1][15]-req[0][3] for req in requests),
                beginThroughLast=stats(max(t[15] for t in req)-req[0][3] for req in requests),
                finishDeliverOverlap=sum(min(req[2][15],req[3][15])>max(req[2][3],req[3][3]) for req in requests))
    if c==1:
        detail['serial']={}
        for k,col in [('body',1),('firstHello',2)]:
            if not client[0][col]:
                continue
            # No absolute clock alignment. Client started before Begin. An overrun
            # of its entire observed duration proves the local event was later.
            detail['serial'][k]={stage:sum(req[j][15]-req[0][3]>rec[col] for req,rec in zip(requests,client))
                                 for j,stage in enumerate(names)}
    return detail

def aggregate(series):
    first=series[0]
    if isinstance(first,dict):
        return {k:aggregate([v[k] for v in series]) for k in first}
    if isinstance(first,list):
        return [aggregate(xs) for xs in zip(*series)]
    return median(series)

def main():
    order=[x['label'] for x in lines('order.jsonl')]
    shut=list(lines('shutdown.jsonl'))
    assert [x['label'] for x in shut]==order and all(x['code']==0 for x in shut)
    summary=dict(cells={},alerts=[],formalPerArm=0,eventsPerArm=0)
    expected=[]
    for c in (16,64,1):
        for kind in ('llm','mcp','sse'):
            runs=[]
            n=512 if c==1 else 3072
            skip=256+2*(kind=='mcp')
            key=f'{kind}-{c}'
            for rep in range(2 if c==1 else 4):
                perf={}
                for arm in ['stock','trace'][::1 if rep%2==0 else -1]:
                    label=f'{key}-{rep}-{arm}'
                    expected.append(label)
                    log=(root/(label+'.log')).read_text()
                    assert 'panicked at' not in log and 'unconfirmed' not in log and 'quarantined' not in log
                    client,perf[arm]=http(label,kind,c,rep,arm,n)
                    flow,rows=verify(label,kind,n+skip,arm=='trace')
                    if arm=='trace':
                        phases=trace_run(flow,rows,skip,n,c,client)
                a,b=perf['stock'],perf['trace']
                change=[paired(a['qps'],b['qps']),paired(a['added'][2],b['added'][2])]
                runs.append(dict(perf=perf,change=change,phases=phases))
                summary['formalPerArm']+=n
                summary['eventsPerArm']+=4*(n+skip)
            mid=aggregate(runs)
            if abs(mid['change'][0])>3 or abs(mid['change'][1])>5:
                summary['alerts'].append(key)
            summary['cells'][key]=dict(median=mid,runs=runs)
    assert order==expected and len(order)==60
    print(json.dumps(summary,indent=2,allow_nan=False))
if __name__=='__main__':
    main()
