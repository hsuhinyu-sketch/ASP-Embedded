from pathlib import Path
import json, sys, gzip, statistics
from collections import defaultdict


def calc(p):
    groups = defaultdict(dict)
    modes = []
    with gzip.open(p/'pairs.jsonl.gz','rt') as f:
        for r in map(json.loads,f):
            if r['mode'] not in modes:
                modes.append(r['mode'])
            k = (r['kind'],r['c'],r['rep'])
            pair = (r['mode'], r['side'])
            assert pair not in groups[k]
            assert len(r['warm']['rows'])==256 and len(r['rows'])==3072
            for row in r['warm']['rows']+r['rows']:
                assert row[3] and row[0]==200
            elapsed = sorted(row[1] for row in r['rows'])
            groups[k][pair] = (3072/r['seconds'],elapsed[1535]/1000,elapsed[3041]/1000)
    assert len(groups)==24 and len(modes)==2
    result = {}
    for k,c in [('mcp',16),('mcp',64),('sse',64)]:
        trials = []
        for i in range(8):
            rows = groups[k,c,i]
            assert len(rows)==4
            sample=[]
            for mode in modes:
                q,m,t=rows[mode,'asp']
                _,dm,dt=rows[mode,'direct']
                assert t>dt and m>dm
                sample.append([q,m-dm,t-dt])
            trials.append([100*(b-a)/a for a,b in zip(*sample)])
        diff = list(map(statistics.median,zip(*trials)))
        enabled = modes[1].endswith('-on')
        result[k+str(c)] = dict(change=diff, passed=diff[0]>=(-25 if enabled else -3) and diff[2]<=(40 if enabled else 5))
    if (p/'summary.json').exists():
        for record in json.loads((p/'summary.json').read_text()):
            key=record['kind']+str(record['c'])
            assert all(abs(a-b)<1e-8 for a,b in zip(result[key]['change'],record['change']))
    return result


if __name__=='__main__':
    results=calc(Path(sys.argv[1]))
    print(json.dumps(results,indent=2))
    sys.exit(0 if all(x['passed'] for x in results.values()) else 2)
