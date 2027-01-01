"""Exercise refusal, metrics and recovery using only disposable local V3 files."""
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, 'tests/protocol')
import a2a_profile as a

assert __debug__
a.BINARY = str(Path(sys.argv[1]).resolve())
fixture = Path(__file__).resolve().parents[1] / 'arch455/results/run-xl3gxngq/arch455-stable/ledger.v3.gz'


def metrics(gateway):
    conn = http.client.HTTPConnection('127.0.0.1', gateway.role_ports.ports['stats'], timeout=5)
    try:
        conn.request('GET', '/metrics')
        response = conn.getresponse()
        assert response.status == 200
        body = response.read().decode()
        return {reason: int(n) for reason, n in re.findall(
            r'execution_journal_failures_total\{reason="([a-z_]+)"\} (\d+)', body)}
    finally:
        conn.close()


def check(mode):
    case = a.A2A()
    case.setUp()
    try:
        active = case.directory / 'ledger'
        os.environ.pop('ASP_EXECUTION_JOURNAL', None)
        os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(active)
        if mode == 'admission':
            with gzip.open(fixture, 'rb') as f:
                active.write_bytes(f.read())
            active.chmod(0o600)
        case.start()
        if mode == 'quarantine':
            case.create()
            # The writer must not continue under a displaced private pathname.
            backup = active.with_suffix('.backup')
            active.rename(backup)
        else:
            backup = active
        before = hashlib.sha256(backup.read_bytes()).hexdigest()
        case.server.calls.clear()
        statuses = [case.rpc('message/send', {'message': case.message()})[0] for _ in range(5)]
        counts = metrics(case.gateway)
        case.gateway.process.terminate()
        assert case.gateway.process.wait(timeout=10) == 0
        log = (case.directory / 'gateway.log').read_text()
        alerts = [s for s in log.splitlines() if 'EXECUTION_JOURNAL_FAILURE' in s]
        after = hashlib.sha256(backup.read_bytes()).hexdigest()
        print(json.dumps(dict(scenario=mode, status=statuses, upstream=dict(case.server.calls),
                              counts=counts, alerts=alerts, before=before, after=after)), flush=True)
        expected = (dict(admission_exhausted=5) if mode == 'admission' else
                    dict(writer_quarantined=1, unavailable=5))
        assert counts == expected, counts
        assert len(alerts) == len(expected) and all(any(r in line for line in alerts) for r in expected)
        assert statuses == [403] * 5 and not case.server.calls and before == after
        assert 'panicked' not in log
    finally:
        case.tearDown()


for scenario in ('admission', 'quarantine'):
    check(scenario)
