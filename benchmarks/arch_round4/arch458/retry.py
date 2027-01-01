"""A2A mock commits a task before returning HTTP 500 or losing the reply."""
import collections
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, 'tests/protocol')
import a2a_profile as a

assert __debug__
a.BINARY = str(Path(sys.argv[1]).resolve())


def check(v3, mode):
    case = a.A2A()
    case.setUp()
    try:
        path = case.directory / 'ledger'
        os.environ.pop('ASP_EXECUTION_JOURNAL', None)
        os.environ.pop('ASP_EXECUTION_JOURNAL_V3', None)
        if v3:
            os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(path)
        case.config['policies'].append(dict(
            name=dict(name='retry', namespace='internal'),
            target=case.config['policies'][0]['target'],
            policy=dict(retry=dict(attempts=2, codes=[500, 503]))))
        case.start()
        task = case.create()['id']
        case.server.calls.clear()
        case.server.mode = mode
        status = {}
        methods = ('message/send', 'message/stream', 'tasks/cancel', 'tasks/get') if mode == 'error' else ('message/send',)
        for method in methods:
            params = {'message': case.message()} if method.startswith('message/') else {'id': task}
            status[method], _ = case.rpc(method, params)
        case.gateway.process.terminate()
        assert case.gateway.process.wait(timeout=10) == 0
        data = dict(v3=v3, mode=mode, calls=dict(case.server.calls), tasks=case.server.next_task, status=status)
        if v3:
            entries = list(map(json.loads, path.read_text().splitlines()))
            data['events'] = dict(collections.Counter(x['kind'] for x in entries))
            data['ends'] = {x['id']: x['evidence'] for x in entries if x['kind'] == 'end'}
            data['attempts'] = [x['attempt'] for x in entries if x['kind'] == 'intent']
        print(json.dumps(data), flush=True)
        if mode == 'error':
            assert data['calls'] == {'message/send': 1, 'message/stream': 1, 'tasks/cancel': 1, 'tasks/get': 3}
            assert data['tasks'] == 3
            assert status == {'message/send': 500, 'message/stream': 403, 'tasks/cancel': 500, 'tasks/get': 500}
        else:
            assert data['calls'] == {'message/send': 1} and data['tasks'] == 2
            assert 500 <= status['message/send'] < 600
        if v3:
            n = 7 if mode == 'error' else 2
            assert data['events'] == dict(executionJournal=1, intent=n, sendStarted=n, end=n, delivery=len(methods)+1)
            assert data['attempts'] == ([0, 0, 0, 0, 0, 1, 2] if mode == 'error' else [0, 0])
            assert set(data['ends']) == set(range(1, n+1))
            if mode == 'lost':
                assert data['ends'][2] == 'transportError'
    finally:
        case.tearDown()


for version in (False, True):
    for fault in ('error', 'lost'):
        check(version, fault)
