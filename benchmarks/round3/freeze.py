"""Recover phase boundaries from R2's closed-loop, sequential process-wide request numbers."""
import gzip,json,re
from pathlib import Path
d=Path('benchmarks/round2/results')
ids=list(map(int,re.findall(r'request\.id=(\d+).*?remote security worker limit reached',(d/'pressure.log').read_text())))
assert len(ids)==len(set(ids))
start=0
for v in map(json.loads,gzip.open(d/'pressure.jsonl.gz')):
    for phase,data in [('warm',v['warm']),('formal',v)]:
        stop=start+len(data['rows'])
        waits=[r[1]/1e6 for r in data['rows'] if r[0]==403]
        slots=sum(start<i<=stop for i in ids)
        assert slots<=len(waits) and max(waits,default=0)<100
        print(json.dumps(dict(c=v['c'],rep=v['rep'],phase=phase,first=start+1,last=stop,
                              forbidden=len(waits),overload=slots,max403ms=max(waits,default=None))))
        start=stop
assert start==5616 and max(ids)<=start
