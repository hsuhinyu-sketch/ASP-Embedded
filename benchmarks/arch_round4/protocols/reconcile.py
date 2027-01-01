"""Read-only review of a completed run, independent of gateway and runner."""
from pathlib import Path
from collections import Counter
import json
import re
import sys

assert __debug__
root = Path(sys.argv[1])
cases = json.loads((root / 'v3/summary.json').read_text())
assert set(cases) == {'Agent', 'Retrieval', 'Sampling', 'Lifecycle'}
result = {}
for name, case in cases.items():
    rows = list(map(json.loads, (root / 'v3' / (name + '.jsonl')).read_text().splitlines()))
    intents = {r['id']: r for r in rows if r['kind'] == 'intent'}
    ends = Counter(r['id'] for r in rows if r['kind'] == 'end')
    deliveries = Counter(r['requestId'] for r in rows if r['kind'] == 'delivery')
    assert len(rows) == 1 + 2 * len(intents) + len(deliveries)
    assert ends == Counter(intents.keys())
    assert deliveries == Counter(set(r['requestId'] for r in intents.values()))
    assert Counter(m['method'] for m in case['matched']) == case['upstream']
    assert Counter(m['id'] for m in case['matched']) == ends
    refs = Counter()
    for match in case['matched']:
        r = intents[match['id']]
        assert r['requestId'] == match['requestId']
        b = r['binding']
        assert b.get('sessionDecision') or b['decision']
        for key, action in [('decision', b['action']), ('sessionDecision', 'mcpSessionOperation')]:
            if not b.get(key):
                continue
            ref = b[key]
            assert ref['effect'] == 'allow'
            assert [action[0].upper() + action[1:], 'Allow', ref['policyId']] in match['audit']
            refs[key] += 1
    result[name] = dict(calls=sum(ends.values()), delivery=len(deliveries), **refs)
print(json.dumps(result, indent=2))
for log in sorted(root.glob('workspace-*.log')):
    passed = re.findall(r'test result: ok\. (\d+) passed; 0 failed; (\d+) ignored', log.read_text())
    assert passed and 'FAILED' not in log.read_text()
    print(log.name, 'passed, ignored', *map(sum, zip(*(map(int, r) for r in passed))))
for mode, qps, tail in [('default', -3, 5), ('enabled', -25, 40)]:
    for row in json.loads((root / mode / 'summary.json').read_text()):
        q, _, p = row['change']
        print(mode, row['kind'], row['c'], round(q, 2), round(p, 2), 'PASS' if q >= qps and p <= tail else 'REVIEW')
