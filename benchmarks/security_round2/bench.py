"""SEC2 loopback regression. Reuse the locked SEC1 clients and both full profiles."""
import contextlib
import gzip
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parent
OUT = Path(os.environ.get('ASP_BENCH_OUT', ROOT / 'results')).resolve()
os.environ['ASP_BENCH_OUT'] = str(OUT)
sys.path.insert(0, str(ROOT.parent / 'security_round1'))
import perf
import suite
from suite import run

run.BIN = ROOT / 'bin/gateway'
SEGMENT = 1 << 20


def segments(g):
    return sorted((g.directory / 'audit').glob('segment-*'))


def snapshot(g):
    # Only used in the byte-aligned limit test. Wait for async trailing evidence.
    time.sleep(.03)
    paths = segments(g)
    tail = paths[-1].read_bytes()
    return len(paths), SEGMENT-len(tail), tail.splitlines(keepends=True)


def pressure(label, limit):
    extreme = label == 'extreme'
    with suite.model() as (g, cfg, upstream), suite.live(g, cfg, label, 'modelInvoke', True):
        signed = g.token(user='bench-' + 'x'*3000)
        denied = 0
        after_full = 0
        for i in range(500):
            length = 3000
            # Fill both segment tails with actual decisions, never patch the journal.
            # Vary only the length of a signed ASCII fixture user in the limit test.
            if extreme and i == 98:
                n, free, lines = snapshot(g)
                assert n == 1 and len(lines) == 294
                length += free - len(lines[-3])
            if extreme and denied >= 35:
                n, free, lines = snapshot(g)
                assert n == 2
                if free == 0:
                    after_full += 1
                if 0 < free <= 12000:
                    # A blocked call produces a primary denial and a route denial.
                    # Prefer two whole events. For odd residual sizes, let the last
                    # complete primary denial reach the cap and count its lost route.
                    def fixed(line):
                        event = json.loads(line)['event']
                        assert event['decision'] == 'deny'
                        return len(line) - len(event['userId']) + len('bench-')
                    primary = fixed(lines[-2])
                    pair = primary + fixed(lines[-1])
                    if pair < free <= pair + 7400 and (free-pair)%2 == 0:
                        length = (free-pair)//2
                    elif primary < free <= primary+3800:
                        length = free-primary
                    elif free > primary+3800:
                        length = (free-pair-min(3600, free - pair - 1000))//2
            assert 1 <= length <= 4000, length
            token = signed if length == 3000 else g.token(user='bench-'+'x'*length)
            before = upstream.calls
            start = time.monotonic_ns()
            status, body = suite.post(g, run.llm(), token=token)
            elapsed = time.monotonic_ns() - start
            suite.save('requests', label=label, i=i, suffix_bytes=length,
                       ns=elapsed, status=status, body=body, dispatch=upstream.calls-before)
            assert status in (200, 403) and upstream.calls-before == int(status == 200)
            assert not denied or status == 403
            denied += status == 403
            if denied == limit:
                break
        assert denied == limit
        time.sleep(.15)
        assert upstream.calls == i + 1 - denied
        suite.save('layout', label=label, calls=upstream.calls, after_full=after_full,
                   sizes=[p.stat().st_size for p in segments(g)])
        (OUT / (label+'.control.jsonl')).write_bytes((g.directory/'audit/writer.jsonl').read_bytes())


@contextlib.contextmanager
def profile(kind, version, block):
    # Each child is started and drained under its own output directory.
    dest = OUT / f'{version}-{block}'
    dest.mkdir(exist_ok=True)
    previous = run.BIN, perf.OUT, run.OUT
    run.BIN = ROOT / 'bin' / version
    perf.OUT = run.OUT = dest
    try:
        with perf.process(kind, True) as server:
            yield server
    finally:
        run.BIN, perf.OUT, run.OUT = previous


def throughput():
    with gzip.open(OUT/'perf.jsonl.gz', 'wt') as f:
        for kind in ('llm', 'sse', 'mcp'):
            for block in range(2):
                order = ['sec1','gateway'] if not block else ['gateway','sec1']
                with contextlib.ExitStack() as stack:
                    servers = {v: stack.enter_context(profile(kind, v, block)) for v in order}
                    for i in range(6):
                        for v in (order if i%2 == 0 else order[::-1]):
                            for side in (['direct','asp'] if i%2 == 0 else ['asp','direct']):
                                run.measure(f, *servers[v], kind, v, 64, block*6+i, side, False)
                            time.sleep(.5)
                time.sleep(3)


if __name__ == '__main__':
    pressure('standard', 20)
    pressure('extreme', 160)
    if '--capacity-only' not in sys.argv:
        throughput()
