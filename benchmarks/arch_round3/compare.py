"""Read the frozen tool fixtures. Keep executable, output and client paths explicit."""
from contextlib import ExitStack
import gzip
import os
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
OUT = Path(os.environ['ASP_BENCH_OUT']).resolve()
assert OUT == HERE / 'results/release'
sys.path.insert(0, str(HERE.parent / 'security'))
import evaluate as ev

run = ev.run
assert run.OUT.resolve() == OUT
run.BIN = ev.s.agent.BINARY = ev.s.wire.BINARY = ev.s.rag.BINARY = Path('target/arch3/gateway').resolve()
run.LOAD = Path('target/arch1/load/release/asp-load').resolve()
ev.mcp()
time.sleep(15)
with gzip.open(OUT/'pairs.jsonl.gz', 'wt') as f, ExitStack() as stack:
    peers = {}
    for name in ('arch2', 'arch3'):
        run.BIN = Path('target', name, 'gateway').resolve()
        peers[name] = stack.enter_context(run.setup(name, kind='mcp', workers=4))
    for concurrency in (16, 64):
        for rep in range(8):
            order = list(peers)
            if rep % 2:
                order.reverse()
            for name in order:
                for side in ('direct', 'asp'):
                    run.measure(f, *peers[name], 'mcp', name, concurrency, rep, side, False)
                time.sleep(.35)
    for name, (gateway, *_) in peers.items():
        run.stop(gateway, name)
