import gzip,json,math,statistics as st,sys
from pathlib import Path
p=Path(sys.argv[1])
with gzip.open(p/'pairs.jsonl.gz','rt') as f:
    rows=list(map(json.loads,f))
assert len(rows)==96
def phase(r):
    assert len(r['rows'])==3072 and len(r['warm']['rows'])==256
    assert all(x[3] for x in r['warm']['rows']+r['rows'])
    us=sorted(x[1]/1000 for x in r['rows'])
    return [len(us)/r['seconds'],us[1535],us[math.ceil(.99*len(us))-1],max(x[1]['rss'] for x in r['resources'])/2**20]
out=[]
names=list(dict.fromkeys(r['mode'] for r in rows))
for k,c in [('mcp',16),('mcp',64),('sse',64)]:
    data=[]
    for mode in names:
        pairs=[]
        for i in range(8):
            a,b=[r for r in rows if (r['kind'],r['c'],r['rep'],r['mode'])==(k,c,i,mode)]
            assert a['side']=='direct' and b['side']=='asp'
            d,g=phase(a),phase(b)
            pairs.append([g[0],g[1]-d[1],g[2]-d[2],g[3]])
        data.append(pairs)
    summary=[list(map(st.median,zip(*t))) for t in data]
    diff=[st.median(100*(b[i]/a[i]-1) for a,b in zip(*data)) for i in range(3)]
    print(k,c,names,*[[round(x,2) for x in r] for r in summary+[diff]])
    out.append(dict(kind=k,c=c,names=names,trials=data,median=summary,change=diff))
(p/'summary.json').write_text(json.dumps(out,indent=2)+'\n')
