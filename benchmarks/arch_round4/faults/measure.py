import os, sys, gzip, json, time, tempfile, contextlib
from pathlib import Path
out = Path(sys.argv[1]).resolve()
out.mkdir(parents=True,exist_ok=False)
os.environ['ASP_BENCH_OUT']=str(out)
sys.path.insert(0,'benchmarks')
import run
run.LOAD=Path('target/arch1/load/release/asp-load').resolve()
versions={'old': 'arch4c','new':'arch4d'}
names=sys.argv[2:]
assert __debug__ and len(names)==2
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
                        counts={}
                        active=set()
                        pending=set()
                        with files[name].open() as source:
                            for line in source:
                                v=json.loads(line)
                                tag=v['kind']
                                counts[tag]=counts.get(tag,0)+1
                                if tag=='intent':
                                    active.add(v['id'])
                                    if v.get('trackDelivery'):pending.add(v['requestId'])
                                elif tag=='end':
                                    active.remove(v['id'])
                                    counts[v['evidence']]=counts.get(v['evidence'],0)+1
                                elif tag=='delivery':
                                    pending.remove(v['requestId'])
                                    counts[v['state']]=counts.get(v['state'],0)+1
                        with (out/'journal.jsonl').open('a') as dest:
                            print(json.dumps(dict(mode=name,kind=kind,c=c,bytes=files[name].stat().st_size,
                                  unclosed=len(active),undelivered=len(pending),counts=counts)),file=dest)
                        assert not active and not pending
                        assert counts['intent']==counts['end']>=8*3328
                        if name=='new-on':assert counts['complete']>=8*3328
            time.sleep(15)
