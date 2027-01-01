"""Offline ledger compatibility tests on private temporary copies only."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, 'tests/protocol')
from gateway_faults import Gateway

assert __debug__
binary, root = map(Path, sys.argv[1:])
old = Path('benchmarks/arch_round4/arch45/results/replay-EBFAMOtc')
results = {}


def reopen(label, version, data, valid):
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        path = directory / 'ledger'
        path.write_bytes(data)
        path.chmod(0o600)
        env = 'ASP_EXECUTION_JOURNAL_V3' if version == 3 else 'ASP_EXECUTION_JOURNAL'
        os.environ[env] = str(path)
        gw = Gateway(binary.resolve(), directory, 1, llm_only=True)
        try:
            try:
                gw.start()
            except RuntimeError as error:
                assert not valid, error
                assert gw.process.poll() not in (0, None)
                assert 'panicked at' not in str(error)
                assert any(k in str(error) for k in ('duplicate', 'missing send evidence')), error
                state = 'rejected'
            else:
                assert valid, label
                gw.process.terminate()
                assert gw.process.wait(timeout=10) == 0
                state = 'opened'
            assert path.read_bytes() == data
            results[label] = dict(state=state, unchanged=True, sha256=hashlib.sha256(data).hexdigest())
        finally:
            del os.environ[env]
            gw.stop()
            gw.signer.close()


for source, folder in [('legacy', old), ('current', root)]:
    for name in ('v2/single.jsonl', 'v2/multi.jsonl', 'v3/Agent.jsonl', 'v3/Lifecycle.jsonl',
                 'v3/Retrieval.jsonl', 'v3/Sampling.jsonl'):
        reopen(source + '/' + name, int(name[1]), (folder / name).read_bytes(), True)
lines = (root / 'v3/Sampling.jsonl').read_bytes().splitlines(keepends=True)
for kind in ('sendStarted', 'reconciled'):
    i = next(i for i, row in enumerate(lines) if json.loads(row)['kind'] == kind)
    reopen('duplicate-' + kind, 3, b''.join(lines[:i + 1] + lines[i:]), False)
    if kind == 'sendStarted':
        reopen('missing-send', 3, b''.join(lines[:i] + lines[i + 1:]), False)
print(json.dumps(results, indent=2))
