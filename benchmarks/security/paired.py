"""Contemporaneous comparison with the frozen binary. Identical load generator and payload."""
import contextlib
import gzip
import importlib.util
import time
import cost
import evaluate as current

run=current.run
B=current.B
out=current.OUT/'paired'
out.mkdir()
spec=importlib.util.spec_from_file_location('frozen_evaluator', B/'baseline_r1/evaluate.py')
frozen=importlib.util.module_from_spec(spec)
spec.loader.exec_module(frozen)
levels=['L1','L2','PII','L3']
with gzip.open(out/'samples.jsonl.gz','wt') as f:
    for k in levels:
        with contextlib.ExitStack() as stack:
            peers={}
            for label,ev,binary in [('R1',frozen,B/'baseline_r1/gateway'),('R2',current,B/'bin/gateway')]:
                cost.OUT=out/label
                cost.OUT.mkdir(exist_ok=True)
                cost.add,cost.NATIVE,run.BIN=ev.add,ev.NATIVE,binary
                peers[label]=stack.enter_context(cost.serve(k))
            for rep in range(8):
                for label in (['R1','R2'] if rep%2==0 else ['R2','R1']):
                    run.measure(f,*peers[label],'sse',label+'-'+k,64,rep,'asp',False)
                    time.sleep(.35)
