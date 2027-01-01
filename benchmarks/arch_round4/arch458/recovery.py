"""Reject conflicting terminal evidence on copies, without modifying live or archived journals."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, 'tests/protocol')
from gateway_faults import Gateway

assert __debug__
binary = Path(sys.argv[1]).resolve()
root = Path(sys.argv[2]) / 'v3'


def rejected(name, lines, error):
    data = b''.join(lines)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        path = directory / 'ledger'
        path.write_bytes(data)
        path.chmod(0o600)
        os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(path)
        gateway = Gateway(binary, directory, 1, llm_only=True)
        try:
            try:
                gateway.start()
            except RuntimeError as exc:
                assert error in str(exc) and 'panicked at' not in str(exc), exc
                assert gateway.process.poll() not in (None, 0)
            else:
                raise AssertionError(name)
            assert path.read_bytes() == data
            print(json.dumps(dict(name=name, rejected=True, unchanged=True,
                                  sha256=hashlib.sha256(data).hexdigest())), flush=True)
        finally:
            gateway.stop()
            gateway.signer.close()


def change(row, **kw):
    return (json.dumps(dict(json.loads(row), **kw)) + '\n').encode()


agent = (root / 'Agent.jsonl').read_bytes().splitlines(keepends=True)
i = next(i for i, r in enumerate(agent) if json.loads(r)['kind'] == 'end')
rejected('duplicate-end', agent[:i+1] + agent[i:], 'invalid execution journal sequence')
rejected('non-mcp-acceptance', agent[:i] + [change(agent[i], evidence='taskAccepted')] + agent[i+1:],
         'acceptance for non-task attempt')
sample = (root / 'Sampling.jsonl').read_bytes().splitlines(keepends=True)
i = next(i for i, r in enumerate(sample) if json.loads(r)['kind'] == 'reconciled')
for name, fields in [('wrong-initial-end', dict(initialEndId=5)),
                     ('without-acceptance', dict(initialEndId=3, id=3)),
                     ('invalid-digest', dict(receiptDigest='bad'))]:
    rejected(name, sample[:i] + [change(sample[i], **fields)] + sample[i+1:], 'invalid or duplicate task reconciliation')
