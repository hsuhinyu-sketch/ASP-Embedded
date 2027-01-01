"""Isolate build profile and journal opt-in without changing the Sampling fixture's deadlines."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, 'tests/protocol')
import sampling_profile as sp

assert __debug__
binary = Path(sys.argv[1]).resolve()
sp.BINARY = str(binary)
with binary.open('rb') as f:
    sha = hashlib.file_digest(f, 'sha256').hexdigest()


def check(enabled):
    case = sp.Sampling()
    case.setUp()
    try:
        directory = Path(case.temp.name)
        ledger = directory / 'events'
        os.environ.pop('ASP_EXECUTION_JOURNAL', None)
        os.environ.pop('ASP_EXECUTION_JOURNAL_V3', None)
        if enabled:
            os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(ledger)
        case.start()
        task = case.task(capabilities={})
        status, _, replies = case.result(task)
        sampled = any(v.get('result', {}).get('content', [{}])[0].get('text') == 'sampled' for v in replies)
        generated = [x.get('result', {}).get('content', {}).get('text') == 'generated' for x in case.server.answers]
        case.gateway.process.terminate()
        code = case.gateway.process.wait(timeout=15)
        log = (directory / 'gateway.log').read_text()
        deny = re.findall(r'decision=Deny policy_id=Some\("([a-zA-Z0-9_-]+)', log)
        intents = None
        if enabled:
            intents = [x['protocol'] for x in map(json.loads, ledger.read_text().splitlines()) if x['kind'] == 'intent']
        result = dict(sha256=sha, v3=enabled, status=status, generated=generated, sampled=sampled,
                      intents=intents, calls=dict(case.server.calls), denialTypes=deny,
                      timeoutSeconds=case.config['aiSystems'][0]['security']['mcpSessions']['reverse']['timeoutSeconds'],
                      processExit=code, fatal=[line[:240] for line in log.splitlines()
                          if any(k in line for k in ('overflowed its stack','fatal runtime error', 'panicked at'))])
        print(json.dumps(result), flush=True)
        return (status == 200 and sampled and generated == [True] and case.server.calls['chat'] == 1
                and code == 0 and 'panicked at' not in log)
    finally:
        case.doCleanups()


checks = [check(v3) for v3 in (False, True)]
assert all(checks), checks
