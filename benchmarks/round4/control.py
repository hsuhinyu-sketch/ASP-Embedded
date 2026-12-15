"""Run comparisons on actual executables. No allocator variables on the primary arm."""
from pathlib import Path
import gzip
import contextlib
import json
import os
import subprocess
import sys
import time

B=Path('benchmarks/round4')
ROOT=Path(os.getenv('ASP_BENCH_OUT',B/'results'))
DIAG=B/'diagnostics'
sys.path.insert(0,'benchmarks/round3')
os.environ.setdefault('ASP_BENCH_OUT',str(ROOT))
import sample
from sample import run


# R3 raw had the original 5 s decay. R3 deployed used the R3 gateway.sh values.
settings={'r2':None,'r3':None,'r3env':'narenas:4,tcache_max:8192,dirty_decay_ms:250,muzzy_decay_ms:0',
          'r4':None,'relaxed':'tcache_max:16384'}
def select(arm,folder):
    run.OUT=ROOT/folder
    run.OUT.mkdir(parents=True,exist_ok=True)
    run.BIN=(B/'bin'/dict(r3env='r3',relaxed='r4').get(arm,arm)).resolve()
    os.environ.pop('MALLOC_CONF',None)
    if settings[arm]:
        os.environ['MALLOC_CONF']=settings[arm]

def options(path):
    return [json.loads(s.split(' ',1)[1]) for s in path.read_text().splitlines() if s.startswith('ASP_JEMALLOC ')]

def verify(record,expected):
    names=('opt.narenas','opt.tcache_max','opt.dirty_decay_ms','opt.muzzy_decay_ms','env_present')
    assert [record[k] for k in names]==expected,record
    assert record['arenas.narenas']>=record['opt.narenas']

def probe():
    DIAG.mkdir(parents=True,exist_ok=True)
    with (DIAG/'options.jsonl').open('w') as out:
        for label,conf,expected in [
            ('bare',None,[4,8192,250,0,False]),
            ('override','narenas:6,tcache_max:16384,dirty_decay_ms:750,muzzy_decay_ms:500',[6,16384,750,500,True]),
            ('relaxed',settings['relaxed'],[4,16384,250,0,True])]:
            env=dict(os.environ,ASP_JEMALLOC_DIAGNOSTICS='1')
            env.pop('MALLOC_CONF',None)
            if conf:env['MALLOC_CONF']=conf
            log=DIAG/(label+'.log')
            with log.open('w') as f:
                subprocess.run([B/'bin/r4','-V'],env=env,stdout=f,stderr=f,check=True)
            record,=options(log)
            verify(record,expected)
            run.emit(out,arm=label,**record)

def soak(label):
    arm='relaxed' if label=='relaxed' else 'r4'
    select(arm,'.')
    original=run.setup
    @contextlib.contextmanager
    def checked(*args,**kwargs):
        with original(*args,**kwargs) as handles:
            proc=Path('/proc')/str(handles[0].process.pid)
            binary=(proc/'exe').resolve()
            present=any(x.startswith(b'MALLOC_CONF=') for x in (proc/'environ').read_bytes().split(b'\0'))
            assert binary==run.BIN and present==(arm=='relaxed')
            (DIAG/(label+'-process.json')).write_text(json.dumps(dict(
                binary=str(binary),pid=int(proc.name),env_present=present)))
            yield handles
    run.setup=checked
    try:sample.memory(label,600 if label=='extended' else 300)
    finally:run.setup=original
    entry,=options(ROOT/(label+'.log'))
    verify(entry,[4,16384 if arm=='relaxed' else 8192,250,0,arm=='relaxed'])

def protocols():
    for i,arm in enumerate(('r2','r4','r4','r2')):
        if i:time.sleep(15)
        select(arm,f'{i}-{arm}')
        with (ROOT/'order.jsonl').open('a') as f:
            run.emit(f,arm=arm,index=i,start=time.time())
        run.pressure()
        time.sleep(15)
        run.e2e()
        with (ROOT/'order.jsonl').open('a') as f:
            run.emit(f,arm=arm,index=i,end=time.time())

def mcp():
    # Every variant occupies each position once. Six workers and 16 clients on all arms.
    arms=list(settings)
    with gzip.open(ROOT/'six.jsonl.gz','wt') as f:
        for block in range(5):
            if block:time.sleep(15)
            for pos,offset in enumerate((0,1,4,2,3)):
                arm=arms[(block+offset)%5]
                select(arm,'six')
                label=f'{block}-{arm}'
                with run.setup(label,'enforce','mcp',workers=6) as (g,m,spec,direct):
                    for rep in range(3):
                        v=dict(spec,c=16,pid=g.process.pid,warm=16,samples=192)
                        raw=subprocess.check_output([run.LOAD],input=json.dumps(v),text=True,timeout=60)
                        warm,data=map(json.loads,raw.splitlines())
                        run.emit(f,arm=arm,rep=rep,block=block,pos=pos,utc=time.time(),hz=run.CLOCK,warm=warm,**data)
                if arm in ('r4','relaxed'):
                    record,=options(run.OUT/(label+'.log'))
                    verify(record,[4,8192 if arm=='r4' else 16384,250,0,arm=='relaxed'])

if __name__=='__main__':
    os.environ['ASP_JEMALLOC_DIAGNOSTICS']='1'
    step=sys.argv[1]
    if step in ('standard','extended','relaxed'):soak(step)
    else:{'probe':probe,'protocols':protocols,'mcp':mcp}[step]()
