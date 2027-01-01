"""Reconcile archived intent/end pairs independently of the live probe."""
import json
import math
from pathlib import Path
import sys

root = Path(sys.argv[1])
if not __debug__:
    raise RuntimeError("Assertions required")
cases = [json.loads(line) for line in (root/'cases.jsonl').read_text().splitlines()]
assert [case['name'] for case in cases] == [
    'single','filtered','lost','model','retry','fanout','fanout-partial']
total = 0
for kind in ('single','multi'):
    rows = [json.loads(line) for line in (root/(kind+'.jsonl')).read_text().splitlines()]
    assert rows.pop(0) == {'kind':'executionJournal', 'version':1}
    active = set()
    seq = 0
    for row in rows:
        ident = row['id']
        if row['kind'] == 'intent':
            seq += 1
            assert ident == seq
            active.add(ident)
        else:
            assert row['kind'] == 'end' and ident in active
            active.remove(ident)
    assert not active
    total += seq
    selected = [c for c in cases if c['name'].startswith('fanout') == (kind == 'multi')]
    seen = set()
    for case in selected:
        ids = {r['id'] for r in case['rows']}
        assert not ids.intersection(seen) and len(ids) == case['received']
        assert [row for row in rows if row['id'] in ids] == case['rows']
        seen.update(ids)
    print(kind, 'closed', seq, 'business attempts', len(seen))

recovery = json.loads((root/"recovery.json").read_text())
assert len(recovery)==2 and recovery[0]["rows"]==recovery[1]["rows"]
assert all(r["received"]==1 for r in recovery)
intent, end = recovery[0]["rows"]
assert intent["id"]==end["id"] and end["evidence"]=="recoveredUnknown"
summary = json.loads((root/'summary.json').read_text())
times = sorted(summary['write_us'])
assert len(times) == 2*total and times[math.ceil(.99*len(times))-1] == summary['p99_us']
assert summary['effects'] == {'echo':2, 'commit':1}
assert summary['calls']['chat'] == 3
print('pairs',total,'writes',len(times),'p99_us',summary['p99_us'])
if summary['p99_us'] > 20000:
    raise SystemExit("Trial write budget exceeded")
