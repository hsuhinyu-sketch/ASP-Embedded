"""Recheck the pre-existing ARCH-2 stable projections against the original frozen oracle."""
from pathlib import Path
import json, os, sys
assert __debug__
folder = Path(sys.argv[1]).resolve()
ref = Path('benchmarks/arch_round1/results')
if len(sys.argv)==2:
    folder.mkdir(parents=True)
    os.environ['ASP_BENCH_OUT']=str(folder)
    sys.path.insert(0,'benchmarks/security')
    import evaluate as ev
    ev.run.BIN=ev.s.agent.BINARY=ev.s.wire.BINARY=ev.s.rag.BINARY=ev.flow.BINARY=Path('target/arch4d/gateway').resolve()
    assert ev.run.OUT.resolve()==folder
    for suite in [ev.pii,ev.streams,ev.rag,ev.mcp]:
        suite()

def project(row,name):
    fields={'direct':'i source label status dispatch changed',
            'stream':'case n window status blocked done masked residual prefix',
            'tool':'i label status arg_mask return_mask blocked arg_same return_same'}
    if name=='rag':
        return (row['i'],row['label'],row['status'],len(row['removed']),row['visible'])
    if name in fields:
        return tuple(row[k] for k in fields[name].split())
    return row

result={}
for name in 'pii joint direct stream rag flow tool grants'.split():
    old,new=([project(x,name) for x in map(json.loads,(p/(name+'.jsonl')).read_text().splitlines())] for p in (ref,folder))
    assert len(old)==len(new)>0
    result[name]=dict(n=len(old),differences=[i for i,x in enumerate(new) if x!=old[i]])
print(json.dumps(result))
