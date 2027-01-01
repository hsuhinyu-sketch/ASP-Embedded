"""Compare journal bindings with the independent per-request security timeline."""
import json
from pathlib import Path
import sys

assert __debug__
root = Path(sys.argv[1])
expected = {
    'message/send': ('agentInvoke', 'agentInvoke'),
    'tasks/get': ('agentInvoke', 'agentInvoke'),
    'tasks/cancel': ('agentInvoke', 'agentInvoke'),
    'embedding': ('knowledgeRetrieve', 'knowledgeRetrieve'),
    'query': ('knowledgeRetrieve', 'knowledgeRetrieve'),
    'tools/list': ('toolList', 'discovery'),
    'tools/call': ('toolInvoke', 'echo'),
    'tasks/result': ('mcpOperation', 'source'),
    'answers': ('mcpOperation', 'source'),
    'chat': ('modelInvoke', 'model'),
}
session_only = {'initialize', 'notifications/initialized', 'GET', 'DELETE'}
summary = json.loads((root / 'v3/summary.json').read_text())
assert set(summary) == {'Agent', 'Retrieval', 'Sampling', 'Lifecycle'}
checked = []
for name, case in summary.items():
    rows = list(map(json.loads, (root / 'v3' / (name + '.jsonl')).read_text().splitlines()))
    attempts = {r['id']: r for r in rows if r['kind'] == 'intent'}
    assert len(attempts) == len(case['matched']) == sum(case['upstream'].values())
    for ref in case['matched']:
        i, method = ref['id'], ref['method']
        row = attempts[i]
        b = row['binding']
        assert row['requestId'] == ref['requestId']
        assert row['targetDigest'] and b['subjectDigest'] and b['resourceDigest']
        assert b['config']['mode'] == 'Enforce' and b['config']['configDigest'] and b['config']['policyDigest']
        assert [r['kind'] for r in rows if r.get('id') == i and r['kind'] != 'reconciled'] == [
            'intent', 'sendStarted', 'end']
        decision = b['decision']
        session = b.get('sessionDecision')
        if row['protocol'].startswith('mcp'):
            assert session['effect'] == 'allow' and session['policyId'] == 'sessions'
            assert ['McpSessionOperation', 'Allow', 'sessions'] in ref['audit']
        else:
            assert session is None
        if method in session_only:
            assert session and decision is None and b['action'] == 'mcpOperation'
        else:
            action, policy = expected[method]
            assert b['action'] == action and decision['effect'] == 'allow'
            assert decision['policyId'] == policy, (method, decision['policyId'])
            assert [action[0].upper() + action[1:], 'Allow', policy] in ref['audit']
        if method == 'tools/call':
            assert b['budgetDigest'] and any(p.startswith('execution-invocation:claim:allow:') for _, _, p in ref['audit'])
        checked.append(dict(case=name, id=i, method=method, action=decision and decision['policyId'],
                            session=session and session['policyId']))
    if name == 'Sampling':
        late, = (row for row in rows if row['kind'] == 'reconciled')
        assert late['initialEndId'] == late['id'] == 4 and late['outcome'] == 'completed'
        assert case['ends']['4'] == 'taskAccepted' and case['ends']['5'] == 'rpcResult'
        assert attempts[5]['parentOperationId'] == attempts[6]['parentOperationId'] == attempts[7]['parentOperationId']
        assert attempts[6]['requestId'] != attempts[5]['requestId']
assert len(checked) == 16
assert sum(bool(r['session']) for r in checked) == 10
assert sum(bool(r['action']) for r in checked) == 10
assert sum(not r['action'] for r in checked) == 6
print(json.dumps(checked, indent=2))
