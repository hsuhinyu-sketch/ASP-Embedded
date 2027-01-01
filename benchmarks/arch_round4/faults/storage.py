"""Local V3 and mandatory audit accounting. Reuse the frozen, byte-aligned SEC2 fixtures."""
import collections
import concurrent.futures
import contextlib
import gzip
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

assert __debug__
binary, out = map(Path, sys.argv[1:3])
out = out.resolve()
out.mkdir(parents=True)
os.environ['ASP_BENCH_OUT'] = str(out)
sys.path[:0] = ['benchmarks/security_round2', 'benchmarks/round3']
import bench
from bench import run, suite
from analysis import rows, pct, phase
run.BIN = binary.resolve()
run.LOAD = Path('target/arch1/load/release/asp-load').resolve()
assert run.OUT == out
os.environ['ASP_BENCH_LOG'] = 'error,ai_security_platform_runtime::security_events::group_commit=info,asp_audit_timing=debug'
os.environ['NO_COLOR'] = '1'
summary = {}


@contextlib.contextmanager
def journal(label):
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / 'ledger'
        os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(path)
        try:
            yield path
        finally:
            if path.exists():
                with gzip.open(out / (label + '.v3.gz'), 'wb', compresslevel=2) as f, path.open('rb') as src:
                    shutil.copyfileobj(src, f)
            os.environ.pop('ASP_EXECUTION_JOURNAL_V3')


def verify(label, count):
    pending = {}
    requests = set()
    delivered = set()
    end = 0
    with gzip.open(out / (label + '.v3.gz'), 'rt') as f:
        assert json.loads(next(f)) == dict(kind='executionJournal', version=3)
        for r in map(json.loads, f):
            if r['kind'] == 'intent':
                assert r['id'] == len(requests)+1 and r['requestId'] not in requests
                assert r['binding']['decision']['effect'] == 'allow' and r['trackDelivery']
                requests.add(r['requestId'])
                pending[r['id']] = r['requestId']
            elif r['kind'] == 'end':
                assert r['evidence'] == 'bodyComplete' and r['status'] == 200
                pending.pop(r['id'])
                end += 1
            else:
                assert r['kind'] == 'delivery' and r['requestId'] not in delivered
                assert r['state'] == 'complete' and r['status'] == 200
                delivered.add(r['requestId'])
    assert count == len(requests) == end and delivered == requests and not pending
    return requests


def audit(label, path, log, n):
    raw = rows(out / path)
    groups = collections.defaultdict(set)
    for i, row in enumerate(raw, 1):
        e = row['event']
        assert i == row['sequence'] == e['sequence']
        ids = groups[e['decision'], e['policyId']]
        assert e['requestId'] not in ids
        ids.add(e['requestId'])
    ack = groups['allow','audit:required:model']
    denied = groups['deny','security:required-audit-unavailable']
    routes = groups['deny','routing:dispatch:attempt:0']
    assert ack == groups['allow','routing:dispatch:attempt:0'] == verify(label, n)
    assert not ack.intersection(denied | routes)
    assert 'panicked at' not in log
    drain, = [x for x in log.splitlines() if 'managed audit drained' in x]
    stats = {k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',drain)}
    assert stats['committed'] == len(raw)
    summary[label] = dict(allowed=n, events=len(raw), ack=len(ack), denied=len(denied),
                          routeDenied=len(routes), drain=stats)
    return stats, denied, routes


def pressure():
    with journal('pressure'):
        run.pressure()
    data = rows(out/'pressure.jsonl.gz')
    assert len(data) == 9
    ok = sum(len(v['rows']) + len(v['warm']['rows']) for v in data)
    for v in data:
        for side in (v, v['direct']):
            assert len(side['rows']) == 512 and len(side['warm']['rows']) == v['c']
            assert all(x[3] for x in side['warm']['rows']+side['rows'])
    log = (out/'pressure.log').read_text()
    stats, denied, routes = audit('pressure','pressure-journal.jsonl.gz',log,ok)
    assert not denied and not routes and not stats['failures']
    for field in ['enqueue_ns', 'sync_ns']:
        xs = list(map(int,re.findall(field + r'=(\d+)',log)))
        summary['pressure'][field] = dict(samples=len(xs), percentiles=pct(xs))
    summary['pressure']['trials'] = [[v['c'], *phase(v)] for v in data]


def capacity(label, limit):
    with journal(label):
        bench.pressure(label, limit)
    calls = [r for r in rows(out/'requests.jsonl') if r['label'] == label]
    info, = [r for r in rows(out/'layout.jsonl') if r['label'] == label]
    n = sum(r['status'] == 200 for r in calls)
    assert n == info['calls'] == len(calls)-limit
    assert all(r['dispatch'] == int(r['status']==200) for r in calls)
    log = gzip.open(out/(label+'.log.gz'),'rt').read()
    stats, denied, routes = audit(label,label+'.audit.gz',log,n)
    summary[label].update(info,blocked=limit,warnings=log.count('audit priority capacity overflow'))
    assert stats['reserve_bytes'] == 314573
    assert stats['required_denial_overflows'] == limit-len(denied)
    assert stats['priority_overflows'] == 2*limit-len(denied)-len(routes)
    assert stats['failures'] == stats['priority_overflows']+stats['admission_blocks']
    if label == 'standard':
        assert len(denied) == 20 and denied == routes and not summary[label]['warnings']
    else:
        assert info['sizes'] == [1048576]*2 and stats['writable_bytes'] == 0
        assert info['after_full'] and summary[label]['warnings'] and stats['required_denial_overflows']


def queue():
    os.environ.update(ASP_AUDIT_QUEUE='1', ASP_AUDIT_BACKPRESSURE='failClosed')
    with journal('queue'), suite.model() as (g, cfg, upstream), suite.live(g,cfg,'queue','modelInvoke'):
        token = g.token()
        def one(i):
            return suite.post(g, run.llm(), token=token)[0]
        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            codes = list(pool.map(one, range(256)))
        time.sleep(.25)
        accepted = codes.count(200)
        blocked = codes.count(403)
        assert accepted + blocked == 256 and blocked and upstream.calls == accepted
        suite.save('queue', codes=codes, upstream=upstream.calls)
    del os.environ['ASP_AUDIT_QUEUE'], os.environ['ASP_AUDIT_BACKPRESSURE']
    log = gzip.open(out/'queue.log.gz','rt').read()
    stats, denied, routes = audit('queue','queue.audit.gz',log,accepted)
    summary['queue'].update(blocked=blocked, full=log.count('queue_full'))
    assert len(denied) == blocked == log.count('queue_full') and denied == routes


def ledger_full():
    with journal('ledger') as path:
        with run.setup('ledger',kind='llm') as (g, mock, spec, direct):
            marker = dict(spec, c=64, samples=16, warm=1, pid=g.process.pid)
            accepted = 0
            blocked = 0
            with gzip.open(out/'fill.jsonl.gz','wt') as raw:
                for iteration in range(90):
                    proc = subprocess.check_output([run.LOAD],input=json.dumps(marker), text=True,timeout=60)
                    raw.write(proc)
                    for v in map(json.loads, proc.splitlines()):
                        for status, _, _, ok in v['rows']:
                            assert (status, ok) in ((200, True), (403, False)), status
                            accepted += int(ok)
                            blocked += int(not ok)
                    if blocked and path.stat().st_size > 63*1024*1024:
                        break
            assert blocked and path.stat().st_size <= 64*1024*1024
            run.stop(g,'ledger')
        # A fresh independently counted mock exposes any accidental send after restart.
        size = path.stat().st_size
        with (out/'ledger.log').open() as log:
            overflow = sum('execution journal admission exhausted' in line for line in log)
        assert overflow == blocked, (overflow, blocked)
        with (out/'ledger.log').open('rb') as src, gzip.open(out/'ledger.log.gz', 'wb') as dst:
            shutil.copyfileobj(src, dst)
        (out/'ledger.log').unlink()
        with suite.model() as (g,cfg,upstream):
            g.start()
            codes = [suite.post(g, run.llm())[0] for _ in range(20)]
            run.stop(g,'restart')
            assert codes == [403]*20 and not upstream.calls and size == path.stat().st_size
            restart_log = (g.directory / 'gateway.log').read_text()
            assert restart_log.count('execution journal admission exhausted') == len(codes)
            with gzip.open(out/'restart.log.gz','wt') as f:
                f.write(restart_log)
            summary['ledger'] = dict(overflow=overflow, accepted=accepted, blocked=blocked, size=size,
                remaining=64*1024*1024-size, after_restart=codes, upstream=upstream.calls)
    verify('ledger',accepted)


for test in (sys.argv[3:] or ['pressure','queue','standard','extreme','ledger']):
    print(test, flush=True)
    if test in ('extreme','standard'):
        capacity(test, 160 if test == 'extreme' else 20)
    else:
        {'pressure':pressure,'queue':queue,'ledger':ledger_full}[test]()
    (out/'results.json').write_text(json.dumps(summary, indent=2)+'\n')
    print(test, summary[test], flush=True)
