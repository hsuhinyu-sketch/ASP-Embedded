"""Loopback probes. No client token, payload or config is added to the trace."""
import gzip, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path
assert __debug__
out=Path(sys.argv[1]).resolve()
assert Path(tempfile.gettempdir())==out/'work'
os.environ.update(ASP_BENCH_OUT=str(out), ASP_BENCH_LOG='error', NO_COLOR='1')
sys.path.insert(0,'benchmarks')
import run
run.LOAD=Path('target/arch1/load/release/asp-load').resolve()
arms={'stock':'arch453','trace':'arch456'}

def sample(peer,kind,c,rep,arm,side):
    gateway, mock, spec, direct=peer
    pid=(mock if side=='direct' else gateway.process).pid
    args=dict(spec,c=c,pid=pid,warm=256//c,samples=(512 if c==1 else 3072)//c)
    if side=='direct':
        args['url']=direct
    raw=subprocess.check_output([run.LOAD],input=json.dumps(args),text=True,timeout=90)
    warm,formal=map(json.loads,raw.splitlines())
    return dict(kind=kind,c=c,rep=rep,arm=arm,side=side,warm=warm,**formal)

def archive(src,dest):
    with src.open('rb') as f, gzip.open(dest,'xb',compresslevel=1) as g:
        shutil.copyfileobj(f,g)

def observe(kind,c,rep,arm):
    label=f'{kind}-{c}-{rep}-{arm}'
    print(time.strftime('%FT%T%z'),label,flush=True)
    run.BIN=Path('target',arms[arm],'gateway').resolve()
    with tempfile.TemporaryDirectory() as tmp:
        ledger=Path(tmp)/'attempts'
        trace=Path(tmp)/'stamps'
        os.environ['ASP_EXECUTION_JOURNAL_V3']=str(ledger)
        os.environ.pop('ARCH456_TRACE',None)
        if arm=='trace':
            os.environ['ARCH456_TRACE']=str(trace)
        try:
            with run.setup(label,kind=kind,workers=4) as peer:
                direct,asp=(sample(peer,kind,c,rep,arm,s) for s in ['direct','asp'])
                time.sleep(.15)
                run.stop(peer[0],label)
            with gzip.open(out/(label+'.http.gz'),'xt',compresslevel=1) as f:
                for side in [direct,asp]:
                    print(json.dumps(side,separators=(',',':')),file=f)
            assert trace.exists()==(arm=='trace')
            for side in [direct,asp]:
                assert all(x[0]==200 and x[3] for x in side['warm']['rows']+side['rows'])
            with (out/'order.jsonl').open('a') as seq:
                print(json.dumps(dict(label=label,seconds=asp['seconds'])),file=seq)
        finally:
            for p in (ledger,trace):
                if p.exists():
                    archive(p,out/(label+'.'+p.name+'.gz'))

for i,(kind,c) in enumerate([(k,c) for c in (16,64,1) for k in ('llm','mcp','sse')]):
    if i:
        time.sleep(15)
    for rep in range(2 if c==1 else 4):
        for arm in list(arms)[::1 if rep%2==0 else -1]:
            observe(kind,c,rep,arm)
