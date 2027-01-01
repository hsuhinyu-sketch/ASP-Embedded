"""Check the physical stream in addition to the original projection assertions."""
from collections import Counter
import json
from pathlib import Path
import re
import sys

assert __debug__
root = Path(sys.argv[1])


def read(path):
    return list(map(json.loads, path.read_text().splitlines()))


def check(rows, partial=False):
    plans, started, ends, late = {}, set(), {}, set()
    counts = Counter()
    for row in rows:
        kind = row['kind']
        i = row.get('id')
        if kind == 'intent':
            assert i == len(plans) + 1
            plans[i] = row
            p = row['protocol']
            digest = row['inputDigest']
            if p in ('mcpGet', 'mcpDelete'):
                assert row['inputKind'] == 'noBody' and digest is None
            elif p in ('ragEmbedding', 'ragQuery'):
                assert row['inputKind'] == 'retrievalQuery' and re.fullmatch('[a-f0-9]{64}', digest)
            else:
                assert row['inputKind'] == 'body' and re.fullmatch('[a-zA-Z0-9_-]{43}', digest)
            counts[row['inputKind']] += 1
        elif kind == 'sendStarted':
            assert i in plans and i not in started and i not in ends
            started.add(i)
        elif kind == 'end':
            assert i in started and i not in ends
            ends[i] = row['evidence']
        elif kind == 'reconciled':
            assert row['initialEndId'] == i and ends[i] == 'taskAccepted'
            assert plans[i]['protocol'] == 'mcpTask' and i not in late
            assert row['outcome'] == 'completed' and re.fullmatch('[a-f0-9]{64}', row['receiptDigest'])
            late.add(i)
        else:
            assert kind == 'delivery'
            if row['state'] != 'unknown':
                assert row['bodyBytes'] == row['businessBodyBytes'] <= row['responseBodyBytes']
                if row['terminationReason'] == 'errorResponse':
                    assert (row['state'], row['deliveryState']) == ('complete', 'notObserved')
                else:
                    assert row['state'] == row['deliveryState']
                assert (row['deliveryState'] == 'complete') == (row['terminationReason'] == 'normal')
    if not partial:
        assert plans.keys() == started == ends.keys()
    counts.update(dict(intent=len(plans), sendStarted=len(started), end=len(ends), reconciled=len(late)))
    return counts


summary = {}
for mode in ('v2', 'v3', 'recovery'):
    for path in (root / mode / 'snapshots').glob('*.json'):
        check(json.loads(path.read_text()), partial=True)
    if mode == 'recovery':
        continue
    for path in sorted((root / mode).glob('*.jsonl')):
        if path.name == 'cases.jsonl':
            continue
        header, *rows = read(path)
        assert header['version'] == int(mode[1])
        counts = check(rows)
        assert counts['reconciled'] == int(path.stem == 'Sampling')
        summary[path.stem] = counts
assert set(summary) == {'single', 'multi', 'Lifecycle', 'Sampling', 'Agent', 'Retrieval'}
assert sum(summary[k]['intent'] for k in ('Agent', 'Lifecycle', 'Sampling', 'Retrieval')) == 16
for t in read(root / 'deadline.jsonl'):
    assert check(t['records'][1:])['sendStarted'] == 1
    if not t['normal']:
        assert t['status'] != 200 and t['evidence'] in ('unknown', 'transportError', 'recoveredUnknown')
print(json.dumps(summary, indent=2))
