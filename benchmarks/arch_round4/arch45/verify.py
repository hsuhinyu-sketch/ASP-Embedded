"""Extra assertions over unmodified ARCH-4 Release probes. Run from repository root."""
from collections import Counter
import json
from pathlib import Path
import sys

assert __debug__
root = Path(sys.argv[1])


def lines(path):
    return list(map(json.loads, (root / path).read_text().splitlines()))


def delivery(records):
    row, = [r for r in records if r['kind'] == 'delivery']
    assert 'clientReceipt' not in row
    if row['state'] == 'unknown':
        assert row['bodyBytes'] is None and 'businessBodyBytes' not in row
    else:
        if row['terminationReason'] == 'errorResponse':
            assert row['state'] == 'complete' and row['deliveryState'] == 'notObserved'
        else:
            assert row['deliveryState'] == row['state']
        assert 0 <= row['businessBodyBytes'] == row['bodyBytes'] <= row['responseBodyBytes']
        assert (row['terminationReason'] == 'normal') == (row['deliveryState'] == 'complete')
    return row


cases = lines('v2/cases.jsonl')
assert len(cases) == 7
for case in cases:
    row = delivery(case['rows'])
    if case['name'] == 'filtered':
        assert case['error'] and not case['marker']
        assert row['state'] == 'filtered' and row['terminationReason'] == 'blocked'
        assert row['businessBodyBytes'] == 0 < row['responseBodyBytes']
        filtered = row
    elif case['name'] == 'lost':
        assert row['status'] == 500 and row['terminationReason'] == 'errorResponse'
        assert row['businessBodyBytes'] == 0 < row['responseBodyBytes']
        error_page = row
    else:
        assert row['state'] == 'complete'

recovery = {}
for name in ('deadline', 'drain', 'disconnect'):
    row = delivery(json.loads((root / 'recovery' / (name + '.json')).read_text())['rows'])
    if name == 'deadline':
        assert row['state'] in ('notObserved', 'unknown')
        if row['state'] != 'unknown':
            assert row['terminationReason'] == 'timeout'
    elif name == 'drain':
        assert row['state'] == 'complete'
    else:
        assert row['state'] == 'partial' and row['terminationReason'] in ('cancelled', 'transportError')
    recovery[name] = row

trials = lines('deadline.jsonl')
assert len(trials) == 40 and sum(t['normal'] for t in trials) == 8
counts = Counter()
for t in trials:
    d = delivery(t['records'])
    assert t['code'] == 0 and t['received'] == 1 and not t['panic']
    assert t['success'] == t['normal'] and t['normal'] != t['timeout']
    if t['normal']:
        assert t['status'] == 200 and t['evidence'] == 'bodyComplete' and d['state'] == 'complete'
        assert t['size'] == d['businessBodyBytes'] == d['responseBodyBytes']
    else:
        assert d['state'] in ('notObserved', 'unknown')
        if d['state'] != 'unknown':
            assert d['terminationReason'] == 'timeout' and d['businessBodyBytes'] == 0
    counts[d.get('terminationReason', 'unknown')] += 1
print(json.dumps(dict(filtered=filtered, errorPage=error_page, recovery=recovery, deadline=counts), indent=2))
