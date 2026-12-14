"""ABBA comparisons using the original R2 client and per-cell warmup."""
import os, time, sys, json
from sample import run, B
root=run.OUT
for index,version in enumerate(('r2','r3','r3','r2')):
    if index: time.sleep(15)
    run.OUT=root/f'{index}-{version}'
    run.OUT.mkdir()
    run.BIN=(B/'gateway.sh' if version=='r3' else B/'bin'/version).resolve()
    with (root/'order.jsonl').open('a') as f:
        run.emit(f,index=index,version=version,start=time.time())
    run.pressure()
    time.sleep(15)
    run.e2e()
    with (root/'order.jsonl').open('a') as f:
        run.emit(f,index=index,version=version,stop=time.time())
