"""Compare stable Host behavior against ARCH-1. No timing claims or data downloads."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
import os
from pathlib import Path
import sys
import tempfile

BENCH = Path(__file__).resolve().parents[1]
REF = BENCH / 'arch_round1/results'
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--binary', required=True, type=Path)
args = parser.parse_args()
binary = args.binary.resolve(strict=True)
base = BENCH.parent / 'target/arch2'
base.mkdir(exist_ok=True, parents=True)
out = Path(tempfile.mkdtemp(dir=base, prefix='replay-'))
print(out, flush=True)
os.environ['ASP_BENCH_OUT'] = str(out)
sys.path.insert(0, str(BENCH / 'security'))
import evaluate as ev

ev.run.BIN = ev.s.agent.BINARY = ev.s.wire.BINARY = ev.s.rag.BINARY = binary


def compare(name, rows):
    expected = [json.loads(line) for line in (REF / (name + '.jsonl')).read_text().splitlines()]
    actual = [json.loads(line) for line in (out / (name + '.jsonl')).read_text().splitlines()]
    for record in expected + actual:
        record.pop('ns', None)
    if len(actual) != rows or actual != expected:
        raise RuntimeError(f'{name} mismatched, see {out}')
    print(name, rows, 'matched', flush=True)


with ev.model('instructions') as (gateway, model, token):
    for source in ['direct', 'context']:
        for i, item in enumerate(ev.rows(source)):
            if source == 'context' and item['label']:
                continue
            before = model.calls
            status, body = ev.call(gateway, item['text'], token)
            ev.s.save('direct', source=source, i=i, label=item['label'], status=status,
                      dispatch=model.calls-before, changed=model.calls != before and model.last != item['text'],
                      digest=ev.sha(body))
compare('direct', 416)

def traces(folder):
    requests = defaultdict(list)
    with gzip.open(folder / 'instructions.audit.gz') as audit:
        for line in audit:
            event = json.loads(line)['event']
            requests[event['requestId']].append((event['kind'], event.get('decision'), event.get('policyId')))
    if len(requests) != 416 or not all(sum(kind == 'piiInspection' for kind, *_ in events) == 1
                                      for events in requests.values()):
        raise RuntimeError('incomplete request correlation')
    return Counter(tuple(events) for events in requests.values())


if traces(REF) != traces(out):
    raise RuntimeError('authorization and inspection traces changed')
print('416 correlated audit sequences matched', flush=True)
ev.mcp()
compare('tool', 520)
compare('grants', 1)
