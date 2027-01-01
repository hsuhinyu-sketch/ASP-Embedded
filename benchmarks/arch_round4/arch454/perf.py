"""Independent nearest-rank deltas, in ms. Each ASP arm uses its own direct."""
import gzip, json, sys, statistics
from pathlib import Path
from collections import defaultdict

p=Path(sys.argv[1])
modes=[]
groups=defaultdict(dict)
order=defaultdict(list)
with gzip.open(p/'pairs.jsonl.gz','rt') as f:
    for r in map(json.loads,f):
        mode=r['mode']
        if mode not in modes:
            modes.append(mode)
        k=(r['kind'], r['c'],r['rep'])
        q=(mode,r['side'])
        assert q not in groups[k] and len(r['warm']['rows'])==256 and len(r['rows'])==3072
        assert all(x[3] and x[0]==200 for x in r['warm']['rows']+r['rows'])
        elapsed=sorted(x[1] for x in r['rows'])
        groups[k][q]=[3072/r['seconds'],elapsed[1535]/1e6,elapsed[3041]/1e6]
        order[k].append(q)
assert len(groups)==24 and len(modes)==2
threshold=(-25,40) if modes==['candidate-off','candidate-on'] else (-3,5)
def mid(values):
    return list(map(statistics.median,zip(*values)))
results={}
for kind,c in [('mcp',16),('mcp',64),('sse',64)]:
    trials=[]
    for i in range(8):
        key=(kind,c,i)
        assert order[key]==[(m,s) for m in modes[::1 if i%2==0 else -1] for s in ['direct','asp']]
        samples=[]
        for mode in modes:
            q,m,t=groups[key][mode,'asp']
            _,dm,dt=groups[key][mode,'direct']
            assert m>dm and t>dt
            samples.append([q,m-dm,t-dt])
        trials.append(dict(a=samples[0],b=samples[1],diff=[100*(b-a)/a for a,b in zip(*samples)]))
    diff=mid(r['diff'] for r in trials)
    results[kind+str(c)]=dict(modes=modes,threshold=threshold,a=mid(t['a'] for t in trials),
        b=mid(t['b'] for t in trials),change=diff,passed=diff[0]>=threshold[0] and diff[2]<=threshold[1],trials=trials)
print(json.dumps(results,indent=2))
sys.exit(0 if all(r['passed'] for r in results.values()) else 2)
