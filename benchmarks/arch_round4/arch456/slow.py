"""Exploratory long sync overlap. 10 ms is a descriptive cutoff, not an SLO."""
import sys,json
from pathlib import Path
from collections import Counter
import review as rv
rv.root=Path(sys.argv[1])
j=json.loads((rv.root/'summary.json').read_text())
summary={}
total=Counter()
for key,v in j['cells'].items():
    kind,c=key.split('-')
    n=512 if int(c)==1 else 3072
    skip=256+2*(kind=='mcp')
    data=[]
    for i,run in enumerate(v['runs']):
        flow,t=rv.verify(f'{key}-{i}-trace',kind,n+skip,True)
        syncs,_=rv.batches(t)
        long=[(k,a,b) for k,(a,b) in enumerate(syncs,1) if b-a>=10**7]
        assert len(syncs)==run['phases']['batchCount']
        stats=Counter(allGroups=len(syncs),longGroups=len(long),formal=n)
        for ix in range(skip+1,skip+n+1):
            req=flow[ix]
            used={s[1] for s in req.values()}
            own=any(k in used for k,_,_ in long)
            queued=any(s[4]<b and a<s[6] for s in req.values() for _,a,b in long)
            stats['fourOrdered']+=int(req[2][15]<=req[3][3])
            stats['own']+=int(own)
            stats['queuedOnly']+=int(queued and not own)
            stats['either']+=int(queued or own)
        total.update(stats)
        data.append(dict(stats=stats,longGroupsNs=[(k,b-a) for k,a,b in long]))
    summary[key]=data
print(json.dumps(dict(total=total,cells=summary),indent=2))
