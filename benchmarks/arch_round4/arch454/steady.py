from pathlib import Path
import os,sys,json
out=Path(sys.argv[1]).resolve()
out.mkdir(exist_ok=True,parents=True)
os.environ['ASP_BENCH_OUT']=str(out)
sys.path.insert(0,'benchmarks/round3')
import sample
sample.run.LOAD=Path('target/arch1/load/release/asp-load').resolve()
sample.run.BIN=Path('target/arch453/gateway').resolve()
assert 'ASP_EXECUTION_JOURNAL_V3' not in os.environ and 'ASP_EXECUTION_JOURNAL' not in os.environ
n=int(sys.argv[2])
name='steady'+str(n)
sample.memory(name,n)
summary=sample.metrics(out,name,n)
rows=[v for v in map(json.loads,(out/(name+'.jsonl')).read_text().splitlines()) if 30<=v['t']<n]
summary['samples']=len(rows)
summary['workers']=sorted(set(sum(t.startswith('agentgateway-') for t in r['threads']) for r in rows))
(out/(name+'.json')).write_text(json.dumps(summary,indent=2)+'\n')
assert len(rows)>=n-40 and summary['workers']==[4] and not summary['errors']
