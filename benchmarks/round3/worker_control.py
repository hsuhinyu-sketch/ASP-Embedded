"""Separate equal-worker sensitivity comparison. The main matrix stays at four."""
import gzip
import time
from sample import B, run

root=run.OUT/'six'
for index,version in enumerate(('r2','r3','r3','r2')):
    if index: time.sleep(15)
    run.OUT=root/f'{index}-{version}'
    run.OUT.mkdir(parents=True)
    run.BIN=(B/'gateway.sh' if version=='r3' else B/'bin'/version).resolve()
    with gzip.open(run.OUT/'e2e.jsonl.gz','wt') as out:
        for kind in ('mcp','rag'):
            with run.setup(kind,'enforce',kind,workers=6) as (g,m,spec,direct):
                for rep in range(3):
                    for side in (['direct','asp'] if rep%2==0 else ['asp','direct']):
                        run.measure(out,g,m,spec,direct,kind,'enforce',16,rep,side,False)
