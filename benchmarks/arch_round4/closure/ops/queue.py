"""Separate instrumented diagnostic. Do not mix its timings with normal load results."""
import gzip,json,math,os,re,sys,tempfile
from pathlib import Path
out=Path(sys.argv[1]).resolve()
out.mkdir(parents=True,exist_ok=False)
os.environ['ASP_BENCH_OUT']=str(out)
os.environ['ASP_BENCH_LOG']='error,execution_journal=debug'
sys.path.insert(0,'benchmarks')
import run
run.LOAD=Path('target/arch1/load/release/asp-load').resolve()
run.BIN=Path('target/arch4b/gateway').resolve()

def pct(xs):
    return [sorted(xs)[math.ceil(q*len(xs))-1] for q in (.5,.95,.99)]

with tempfile.TemporaryDirectory() as tmp:
    path=Path(tmp)/'attempts'
    os.environ['ASP_EXECUTION_JOURNAL']=str(path)
    with run.setup('diagnostic',kind='sse',workers=4) as (g,m,spec,direct),gzip.open(out/'load.jsonl.gz','wt') as log:
        run.measure(log,g,m,spec,direct,'sse','new-on',64,0,'asp',False)
        run.stop(g,'diagnostic')
    batches=[]
    src=out/'diagnostic.log'
    for line in src.read_text().splitlines():
        text=re.sub(r'\x1b\[[0-9;]*m','',line)
        row=dict((k,int(v)) for k,v in re.findall(r'(write_us|rows|wait_us)=(\d+)',text))
        if row:batches.append(row)
    with gzip.open(out/'batches.jsonl.gz','wt') as log:
        for b in batches:print(json.dumps(b),file=log)
    with path.open() as journal:
        assert sum(1 for line in journal)==1+sum(b['rows'] for b in batches)
    assert sum(b['rows'] for b in batches)==3*3328
    assert max(b['rows'] for b in batches)<=64
    results=dict(rows=3*3328,groups=len(batches),average=3*3328/len(batches),
                 **{name:pct([b[name] for b in batches]) for name in ('write_us','wait_us')})
    print(results)
    (out/'summary.json').write_text(json.dumps(results,indent=2)+'\n')
