"""Secondary analysis, kept separate from the prespecified diagnostic checks."""
from pathlib import Path
import json,sys
import review as rv
assert __debug__
rv.root=Path(sys.argv[1])
j=json.loads((rv.root/'summary.json').read_text())
data={}
for key,cell in j['cells'].items():
    kind,c=key.split('-')
    c=int(c)
    n=512 if c==1 else 3072
    skip=256+2*(kind=='mcp')
    points=[]
    for rep,run in enumerate(cell['runs']):
        label=f'{key}-{rep}-trace'
        flow,stamps=rv.verify(label,kind,n+skip,True)
        reqs=[[flow[i][k] for k in range(4)] for i in range(skip+1,skip+n+1)]
        p=run['phases']
        q=run['perf']['trace']['qps']
        # Concurrency-seconds spent between entering Begin and returning Start.
        # The calls before upstream dispatch are nested in this interval.
        pre=p['beginThroughStart']['mean']
        sync=sum(p['stages'][s]['sync']['mean'] for s in ['Begin','Start'])
        assert 0<sync<=pre and pre*q/(1e6*c)<=1
        # Use the top 1% of local waits, not the top 1% of HTTP times.
        waits=[r for req in reqs for r in req]
        threshold=rv.percent(r[15]-r[3] for r in waits)[2]
        tail=[r for r in waits if r[15]-r[3]>=threshold]
        denominator=sum(r[15]-r[3] for r in tail)
        pct={k:100*sum(parts)/denominator for k,parts in zip(rv.steps,zip(*(rv.components(r) for r in tail)))}
        assert abs(sum(pct.values())-100)<1e-7
        points.append(dict(preUs=pre,preSyncUs=sync,
            preSlotPercent=100*pre*q/(1e6*c),
            syncOrQueuedDuringSync=p['share']['sync']+p['queueOverSync']*p['share']['queue']/100,
            tailN=len(tail),tailShare=pct,
            tailStages={name:sum(r[2]==k for r in tail) for k,name in enumerate(rv.names,1)}))
    data[key]=dict(runs=points,median=rv.aggregate(points))
print(json.dumps(data,indent=2))
