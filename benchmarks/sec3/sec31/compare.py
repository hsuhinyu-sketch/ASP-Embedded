"""Report same-input agreement, keeping incomplete HTTP transfers separate."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

assert __debug__
base = Path(__file__).parent / 'results/arch458'
expected = Path('benchmarks/arch_round4/arch458/results/check-iYCx0Iwx/binary.sha256')
assert json.loads((base/'summary.json').read_text())['binary'] == expected.read_text().split()[0]


def read(path):
    return [json.loads(line) for line in (path/'cases.jsonl').read_text().splitlines()]


before, after = read(base), read(Path(sys.argv[1]))
assert len(before) == len(after) == 69
table = defaultdict(Counter)
modes = defaultdict(Counter)
for old, new in zip(before, after, strict=True):
    for key in ('name', 'expect', 'mode', 'provider', 'dispatched', 'status'):
        assert old[key] == new[key], (key, new['name'])
    assert new['ok'] and not new['error']
    assert old['ok'] == (old['client'] == new['client'] and not old['error'])
    if old['ok']:
        result = 'matched'
    elif old['error'] == 'incomplete':
        result = 'incomplete'
    elif old['blocked'] and old['expect'] == 'pass':
        result = 'unexpectedBlock'
    else:
        assert not old['blocked'] and old['expect'] != 'pass'
        result = 'missingBlock'
    for group, key in [(table, 'expect'), (modes, 'mode')]:
        group[new[key]].update((result, 'currentMatched'))
print(json.dumps(dict(baselineOutcomes=table, byTransport=modes, paired=len(before)), indent=2))
