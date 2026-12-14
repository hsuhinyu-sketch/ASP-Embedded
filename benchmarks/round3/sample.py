"""Linux loopback sampler. Requires the repository root as cwd."""
from pathlib import Path
import os, sys, time, json, subprocess, statistics, re
B=Path('benchmarks/round3')
sys.path.insert(0,'benchmarks')
os.environ.setdefault('ASP_BENCH_OUT',str(B/'diagnostics'))
import run

def thermal():
    paths=list(Path('/sys/devices/system/cpu').glob('cpu*/cpufreq/scaling_cur_freq'))
    temps={p.parent.name:p for p in Path('/sys/class/hwmon').glob('*/temp1_input') if (p.parent/'name').read_text().strip() in ('k10temp','coretemp')}
    def val(p):
        try:return int(p.read_text())
        except (OSError,ValueError):return None
    while True:
        print(json.dumps(dict(utc=time.time(),freq_kHz={p.parents[1].name:val(p) for p in paths},
                              cpu_mC={k:val(p) for k,p in temps.items()})),flush=True)
        time.sleep(1)

def memory(name,n):
    with run.setup(name) as (g,m,spec,_), (run.OUT/(name+'.jsonl')).open('w') as f, (run.OUT/(name+'-counts.jsonl')).open('w') as counts:
        p=g.process
        root=Path('/proc')/str(p.pid)
        def record(t):
            status=(root/'status').read_text()
            extra={k:int(v) for k,v in re.findall(r'^(RssAnon|RssFile|VmSize|Threads|VmData):\s+(\d+)',status,re.M)}
            names=[]
            for file in (root/'task').glob('*/comm'):
                try:names.append(file.read_text().strip())
                except FileNotFoundError:pass
            run.emit(f,threads=sorted(names),t=t,utc=time.time(),**run.stat(p),**extra)
        record(-1)
        start=time.monotonic()
        with subprocess.Popen([run.LOAD],stdin=subprocess.PIPE,stdout=counts,text=True) as client:
            client.stdin.write(json.dumps(dict(spec,c=32,duration=n)))
            client.stdin.close()
            while client.poll() is None:
                record(time.monotonic()-start)
                time.sleep(1)
            assert client.returncode==0
        time.sleep(3)
        record(time.monotonic()-start)
        run.stop(g,name)
    print(name,metrics(run.OUT,name,n),flush=True)

def metrics(d,name,n):
    rows=list(map(json.loads,open(d/(name+'.jsonl'))))
    x,y=zip(*[(r['t'],r['rss']/2**20) for r in rows if 30<=r['t']<n])
    counts=list(map(json.loads,open(d/(name+'-counts.jsonl'))))
    assert len(counts)==32 and all(len(v)==n for v in counts)
    errors,ok=[sum(z[i] for row in counts for z in row) for i in (0,1)]
    return dict(ok=ok,errors=errors,slope=statistics.linear_regression(x,y).slope*60,peak=max(y),lo=min(y),
                jump=max(b-a for a,b in zip(y,y[1:])),start=y[0],end=y[-1])
if __name__=='__main__':
    if sys.argv[1]=='thermal':thermal()
    else:memory(sys.argv[1],int(sys.argv[2]))
