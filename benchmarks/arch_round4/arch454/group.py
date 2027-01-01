"""Diagnostic only. The logging overhead is outside the AB/BA gates."""
import sys, json, os, tempfile, re, gzip, shutil, math, statistics
from pathlib import Path

assert __debug__
out=Path(sys.argv[1]).resolve()
out.mkdir(parents=True)
os.environ.update(ASP_BENCH_OUT=str(out),NO_COLOR='1',ASP_BENCH_LOG='error,execution_journal=debug,asp_audit_timing=debug')
sys.path.insert(0,'benchmarks')
import run
run.LOAD=Path('target/arch1/load/release/asp-load').resolve()


def pct(xs):
    s=sorted(xs)
    return [s[math.ceil(q*len(s))-1] for q in (.5,.95,.99)]


def observe(label,c,version,f):
    run.BIN=Path('target',version,'gateway').resolve()
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/'ledger'
        os.environ['ASP_EXECUTION_JOURNAL_V3']=str(path)
        with run.setup(label,kind='llm',workers=4) as peer:
            run.measure(f,*peer,'llm',version,c,0,'asp',False)
            run.stop(peer[0],label)
        with path.open() as src:
            header=json.loads(next(src))
            assert header==dict(kind='executionJournal',version=3)
            events=list(map(json.loads,src))
        n=3328
        assert len(events)==n*(4 if version=='arch453' else 3)
        assert sum(x['kind']=='delivery' and x['deliveryState']=='complete' for x in events)==n
        raw=out/(label+'.log')
        log=raw.read_text()
        batches=[list(map(int,m)) for m in re.findall(r'write_us=(\d+)\s+rows=(\d+)\s+wait_us=(\d+)',log)]
        sync=[int(x)/1000 for x in re.findall(r'sync_ns=(\d+) ok=true',log)]
        assert 'panicked at' not in log and 'ok=false' not in log
        for src,suf in ((path,'.v3.gz'),(raw,'.log.gz')):
            with src.open('rb') as inp, gzip.open(out/(label+suf),'wb',compresslevel=1) as dst:
                shutil.copyfileobj(inp,dst)
        assert sum(m[1] for m in batches)==len(events), (label,len(events),len(batches),log[-250:])
        assert len(sync)==len(batches)+1, (len(sync),len(batches))
        writes,counts,waits=zip(*batches)
        return dict(version=version,c=c,n=n,size=path.stat().st_size,events=len(events),groups=len(batches),
                    meanBatch=statistics.mean(counts),rows=pct(counts),writeUs=pct(writes),
                    maxWaitUs=pct(waits),syncUs=pct(sync[1:]))


with gzip.open(out/'runs.jsonl.gz','wt') as f, (out/'groups.jsonl').open('x') as g:
    for c in (16,64):
        for rep in range(4):
            for ver in ['arch45','arch453'][::1 if rep%2==0 else -1]:
                label=f'{ver}-{c}-{rep}'
                result=observe(label,c,ver,f)
                print(json.dumps(dict(rep=rep,**result)),file=g,flush=True)
