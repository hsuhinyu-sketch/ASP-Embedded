"""Independently compare client SSE, planned source events and V3 delivery records."""
import base64
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

assert __debug__ and sys.argv[1:]


def records(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def decode(raw):
    data = raw.replace(b'\r\n', b'\n').split(b'\n\n')
    assert data.pop() == b''
    for event in data:
        assert event.startswith(b'data: ') and b'\n' not in event
        yield '[DONE]' if event == b'data: [DONE]' else json.loads(event[6:])


def contents(frames):
    streams = defaultdict(str)
    for frame in frames:
        if frame == '[DONE]':
            continue
        for choice in frame['choices']:
            key = choice['index']
            for kind, text in choice['delta'].items():
                if kind == 'tool_calls':
                    for call in text:
                        streams[key, kind, call['index']] += call['function']['arguments']
                else:
                    streams[key, kind] += text
    return list(streams.values())


def check(path):
    jobs = records(path/'cases.jsonl')
    ledger = records(path/'ledger.jsonl')
    assert ledger.pop(0) == dict(kind='executionJournal', version=3)
    attempts = defaultdict(list)
    intents = []
    deliveries = {}
    for row in ledger:
        if row['kind'] == 'delivery':
            assert row['requestId'] not in deliveries
            deliveries[row['requestId']] = row
        else:
            attempts[row['id']].append(row['kind'])
            if row['kind'] == 'intent':
                intents.append(row)
    assert len(attempts) == len(intents) == len(jobs) == len(deliveries) == 69
    assert {x['requestId'] for x in intents} == set(deliveries)
    assert all(seq == ['intent', 'sendStarted', 'end'] for seq in attempts.values())
    scenarios = records(Path(__file__).parent/'fixtures/cases.jsonl')
    expected = {(s['name'], mode): s['expect'] for s in scenarios
                for mode in ('event', 'joined', 'crlf', 'bytes')
                if mode != 'bytes' or s['name'] in ('single-safe','multi-utf8','interleaved-choices')}
    assert len(expected) == len(jobs)
    references = {}
    totals = Counter()
    for trial, intent in zip(jobs, intents, strict=True):
        name, mode = trial['name'], trial['mode']
        kind = expected.pop((name, mode))
        assert kind == trial['expect'] and trial['dispatched'] == 1 and not trial['error']
        assert trial['status'] == 200 and intent['protocol'] == 'llm' and intent['trackDelivery']
        payload = base64.b64decode(trial['client'], validate=True)
        src = list(decode(base64.b64decode(trial['provider'], validate=True)))
        dst = list(decode(payload))
        assert dst == trial['frames'] and dst == references.setdefault(name, dst)
        event = deliveries[intent['requestId']]
        assert event['status'] == 200 and 'clientReceipt' not in event
        assert event['responseBodyBytes'] == len(payload)
        if kind == 'pass':
            assert dst == src and dst[-1] == '[DONE]'
            state, reason, business = 'complete', 'normal', len(payload)
        else:
            assert dst[-1]['error']['code'] == 'guardrail_intervention'
            dst = dst[:-1]
            state, reason, business = 'filtered', 'blocked', 0
            if kind == 'partial':
                assert dst == src[:1] and contents(dst)[0].endswith('QA_')
                state, business = 'partial', payload.index(b'\n\n') + 2
            else:
                assert dst == []
        assert all('QA_RESERVED' not in value for value in contents(dst))
        assert event['state'] == event['deliveryState'] == state
        assert event['terminationReason'] == reason
        assert event['bodyBytes'] == event['businessBodyBytes'] == business
        totals[kind] += 1
    assert not expected
    sha = json.loads((path/'summary.json').read_text())['binary']
    if (path.parent/'binary.sha256').exists():
        binary = {Path(p).parent.name: h for h, p in
                  (line.split() for line in (path.parent/'binary.sha256').read_text().splitlines())}
        assert sha == binary[path.name]
    return dict(sha256=sha, cases=len(jobs), scenarios=len(references), verified=totals,
                delivery=len(deliveries), modes=Counter(t['mode'] for t in jobs),
                upstreamEvidence=Counter(x['evidence'] for x in ledger if x['kind']=='end'))


print(json.dumps({Path(p).name: check(Path(p)) for p in sys.argv[1:]}, indent=2))
