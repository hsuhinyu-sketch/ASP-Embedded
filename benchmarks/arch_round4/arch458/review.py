"""Independently summarize a complete check.sh run. Does not start a gateway."""
from collections import Counter
import json
from pathlib import Path
import re
import sys

assert __debug__
root = Path(sys.argv[1])


def read(name):
    return json.loads((root / name).read_text())


def records(name):
    return list(map(json.loads, (root / name).read_text().splitlines()))


def tests(name):
    log = (root / name).read_text()
    totals = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;', log)
    assert totals and 'test result: FAILED' not in log
    return dict(zip(('passed', 'failed', 'ignored'), map(sum, zip(*(map(int, t) for t in totals)))))


def check_builds():
    binary = {Path(path).parent.name: sha for sha, path in
              (l.split() for l in (root / 'binary.sha256').read_text().splitlines())}
    for profile in ('debug', 'release'):
        cases = records('sampling-' + profile + '.jsonl')
        assert [case['v3'] for case in cases] == [False, True]
        for case in cases:
            assert case['sha256'] == binary[profile] and case['processExit'] == 0
            assert case['timeoutSeconds'] == 3 and case['calls']['chat'] == 1
            assert case['sampled'] and case['generated'] == [True] and not case['fatal']
    suite = (root / 'sampling-profile.log').read_text()
    assert suite.strip().endswith('OK') and 'Ran 14 tests' in suite
    return binary


def attempts():
    counts = {}
    for folder, files in [('v2', ('multi', 'single')), ('v3', ('Agent', 'Lifecycle', 'Retrieval', 'Sampling'))]:
        count = Counter()
        for name in files:
            rows = records(f'{folder}/{name}.jsonl')
            stages = {}
            for row in rows:
                if row['kind'] in ('intent', 'sendStarted', 'end', 'reconciled'):
                    stages.setdefault(row['id'], []).append(row['kind'])
                if row['kind'] == 'intent':
                    b = row['binding']
                    count['action'] += int(bool(b['decision']))
                    count['session'] += int(bool(b.get('sessionDecision')))
                    count['sessionOnly'] += int(bool(b.get('sessionDecision')) and not b['decision'])
                    count['noRef'] += int(not (b['decision'] or b.get('sessionDecision')))
            for i, kinds in stages.items():
                expected = ['intent', 'sendStarted', 'end']
                if (name, i) == ('Sampling', 4):
                    expected.append('reconciled')
                assert kinds == expected
                count.update(kinds)
        counts[folder] = count
    assert counts['v2']['intent'] == 14 and counts['v3']['intent'] == 16
    assert counts['v3']['noRef'] == 0
    return counts


def restart():
    groups = [records('reopen.jsonl'), list(read('order.json').values()), records('rejections.jsonl')]
    totals = Counter()
    for group in groups:
        for case in group:
            assert case['unchanged']
            state = case.get('result') or case.get('state') or ('rejected' if case.get('rejected') else None)
            totals[state] += 1
    assert totals == dict(opened=36, rejected=18)
    return totals


def deadline():
    counts = Counter()
    for t in records('deadline.jsonl'):
        delivery, = (x for x in t['records'] if x['kind'] == 'delivery')
        reason = delivery.get('terminationReason', 'unknown')
        assert t['received'] == 1 and not t['panic'] and t['code'] == 0
        assert (reason == 'normal') == t['normal'] == t['success']
        counts[reason] += 1
    assert counts == read('delivery.json')['deadline']
    assert counts['normal'] == 8 and counts['timeout'] + counts['unknown'] == 32
    return counts


def refusal():
    cases = records('failures.jsonl')
    assert [case['scenario'] for case in cases] == ['admission', 'quarantine']
    for case in cases:
        assert case['status'] == [403] * 5 and not case['upstream']
        assert case['before'] == case['after']
        assert len(case['alerts']) == len(case['counts'])
    return {case['scenario']: case['counts'] for case in cases}


print(json.dumps(dict(binary=check_builds(), cargo=tests('cargo.log'), runtime=tests('runtime.log'),
                      attempts=attempts(), reopen=restart(), deadline=deadline(), refusal=refusal()),
                 indent=2, sort_keys=True))
