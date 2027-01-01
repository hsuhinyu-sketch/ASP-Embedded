"""Extend the locked AB/BA workload to three binaries and verify every physical journal."""
import os, sys, gzip, json, time, tempfile, contextlib
from pathlib import Path
out = Path(sys.argv[1]).resolve()
out.mkdir(parents=True,exist_ok=False)
os.environ['ASP_BENCH_OUT']=str(out)
sys.path.insert(0,'benchmarks')
import run
run.LOAD=Path('target/arch1/load/release/asp-load').resolve()
versions={'base':'arch3','prior':'arch45','candidate':'arch453'}
names=sys.argv[2:]
assert __debug__ and len(names)==2

def journal(path, name, kind, c):
    counts={}
    active, started, pending=set(),set(),set()
    sends=name=='candidate-on'
    with path.open() as source:
        assert json.loads(next(source)) == dict(kind='executionJournal',version=3)
        for line in source:
            v=json.loads(line)
            tag=v['kind']
            counts[tag]=counts.get(tag,0)+1
            if tag=='intent':
                assert v['id']==counts[tag] and v['trackDelivery']
                assert v['requestId'] not in pending
                active.add(v['id'])
                pending.add(v['requestId'])
            elif tag=='sendStarted':
                assert sends and v['id'] in active and v['id'] not in started
                started.add(v['id'])
            elif tag=='end':
                active.remove(v['id'])
                if sends:
                    started.remove(v['id'])
                counts[v['evidence']]=counts.get(v['evidence'],0)+1
            else:
                assert tag=='delivery' and v['deliveryState']==v['state']=='complete'
                assert v['terminationReason']=='normal'
                pending.remove(v['requestId'])
    assert not active and not started and not pending
    assert counts['intent']==counts['end']==counts['delivery']>=8*3328
    if sends:
        assert counts['sendStarted']==counts['intent']
    with (out/'journal.jsonl').open('a') as dest:
        print(json.dumps(dict(mode=name,kind=kind,c=c,bytes=path.stat().st_size,counts=counts)),file=dest)
    with gzip.open(out/f'{name}-{kind}-{c}.v3.gz','wb',compresslevel=1) as dst:
        with path.open('rb') as src:
            import shutil
            shutil.copyfileobj(src,dst)

with gzip.open(out/'pairs.jsonl.gz','wt') as f:
    for kind in ('mcp','sse'):
        for c in ([16,64] if kind=='mcp' else [64]):
            with contextlib.ExitStack() as stack:
                peers={}
                files={}
                for name in names:
                    ver,state=name.split('-')
                    run.BIN=Path('target',versions[ver],'gateway').resolve()
                    os.environ.pop('ASP_EXECUTION_JOURNAL_V3',None)
                    if state=='on':
                        tmp=stack.enter_context(tempfile.TemporaryDirectory())
                        os.environ['ASP_EXECUTION_JOURNAL_V3']=tmp+'/attempts'
                        files[name]=Path(tmp)/'attempts'
                    peers[name]=stack.enter_context(run.setup(f'{name}-{kind}-{c}',kind=kind,workers=4))
                for rep in range(8):
                    for name in names[::1 if rep%2==0 else -1]:
                        for side in ('direct','asp'):
                            run.measure(f,*peers[name],kind,name,c,rep,side,False)
                        time.sleep(.35)
                for name,(g,*_) in peers.items():
                    run.stop(g,name)
                    if name in files:
                        journal(files[name],name,kind,c)
            time.sleep(15)
