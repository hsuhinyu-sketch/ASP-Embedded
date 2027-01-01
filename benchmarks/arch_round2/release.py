"""Replay ARCH-1 against an isolated build. Run from the repository root via release.sh."""
import contextlib
import gzip
import os
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
SEC = HERE.parent / 'security'
OUT = Path(os.environ['ASP_BENCH_OUT']).resolve()
OLD = Path('target/arch1/gateway').resolve()
BIN = Path('target/arch2/gateway').resolve()
sys.path[:0] = [str(SEC), 'benchmarks/security_round2', 'benchmarks/round3']
import evaluate as ev
import cost
import bench as capacity
import sample

run = ev.run
assert run is capacity.run is sample.run
assert run.OUT.resolve() == OUT and OUT != SEC / 'results_r2'
run.BIN = ev.s.agent.BINARY = ev.s.wire.BINARY = ev.s.rag.BINARY = BIN
run.LOAD = Path('target/arch1/load/release/asp-load').resolve()


def contracts():
    ev.pii()
    ev.streams()
    ev.rag()
    ev.mcp()
    capacity.pressure('standard', 20)
    capacity.pressure('extreme', 160)


def compare():
    # Same SEC-R2 configuration, executable is the only factor varied.
    with gzip.open(OUT / 'pairs.jsonl.gz', 'wt') as f:
        for level in ('PII', 'L3'):
            peers = {}
            with contextlib.ExitStack() as stack:
                for name, binary in [('arch1', OLD), ('arch2', BIN)]:
                    cost.OUT = OUT / name
                    cost.OUT.mkdir(exist_ok=True)
                    run.BIN = binary
                    peers[name] = stack.enter_context(cost.serve(level))
                for rep in range(8):
                    order = ['arch1', 'arch2']
                    if rep % 2:
                        order.reverse()
                    for name in order:
                        for side in ('direct', 'asp'):
                            run.measure(f, *peers[name], 'sse', name + '-' + level,
                                        64, rep, side, False)
                        time.sleep(.35)
    run.BIN = BIN


if __name__ == '__main__':
    assert OUT == HERE / 'results/release'
    contracts()
    time.sleep(15)
    compare()
    for name, binary in [('arch1-steady', OLD), ('arch2-steady', BIN)]:
        time.sleep(15)
        run.BIN = binary
        sample.memory(name, 300)
