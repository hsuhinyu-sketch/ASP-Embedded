"""Compare V3 records with independent local HTTP server counts."""
import collections
import http.server
import http.client
import re
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, 'tests/protocol')
import gateway_faults as gf
import rag_profile as rag
import sampling_profile as sampling
import a2a_profile as agent

binary, out = map(Path, sys.argv[1:])
assert __debug__
out.mkdir(parents=True)
for module in (gf, rag, sampling, agent):
    module.BINARY = str(binary.resolve())


def finish(g):
    g.process.terminate()
    assert g.process.wait(timeout=15) == 0
    log = re.sub(r'\x1b\[[0-9;]*m', '', (g.directory / 'gateway.log').read_text())
    assert 'panicked at' not in log
    return re.findall(r'request_id=([a-f0-9-]+) .*?action=(\w+) .*?decision=(\w+) policy_id=Some\("([^"]+)"\)', log)


class Agent(agent.A2A):
    def runTest(self):
        self.start()
        task = self.create()['id']
        for method in ['tasks/get', 'tasks/cancel']:
            self.assertEqual(self.rpc(method, {'id': task})[0], 200)
        self.calls = self.server.calls.copy()
        self.audit = finish(self.gateway)


class Retrieval(rag.RagFixture):
    def runTest(self):
        self.start()
        self.seed()
        before = self.backend.calls.copy()
        self.assertEqual(self.query()[0], 200)
        self.calls = self.backend.calls - before
        self.audit = finish(self.gateway)


class Sampling(sampling.Sampling):
    def runTest(self):
        self.start()
        task = self.task(capabilities={})
        status, _, values = self.result(task)
        self.assertEqual(status, 200, values)
        self.assertEqual(self.server.answers[0]['result']['content']['text'], 'generated')
        self.calls = self.server.calls.copy()
        self.audit = finish(self.gateway)
        self.calls['answers'] = len(self.server.answers)


class Transport(gf.Upstream):
    def end_headers(self):
        if self.command == 'POST':
            self.send_header('Mcp-Session-Id', 'local-session')
        super().end_headers()

    def do_GET(self):
        self.server.calls['GET'] += 1
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.end_headers()
        self.wfile.write(b': ready\n\n')

    def do_DELETE(self):
        self.server.calls['DELETE'] += 1
        self.reply(200)


class Lifecycle(unittest.TestCase):
    def runTest(self):
        with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Transport) as srv:
            srv.calls = collections.Counter()
            srv.lock = threading.Lock()
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            with tempfile.TemporaryDirectory() as d:
                g = gf.Gateway(gf.BINARY, Path(d), srv.server_port, mcp_only=True)
                try:
                    g.start()
                    session = g.initialize()
                    conn = http.client.HTTPConnection('127.0.0.1', g.port, timeout=5)
                    conn.request('GET', '/mcp', headers={
                        'Authorization': 'Bearer ' + g.token(), 'Accept': 'text/event-stream',
                        'Mcp-Session-Id': session, 'MCP-Protocol-Version': '2025-11-25'})
                    with conn.getresponse() as response:
                        self.assertEqual(response.status, 200)
                    conn.close()
                    self.assertIn(g.request(None, session, method='DELETE')[0], [200, 202, 204])
                    self.audit = finish(g)
                    self.calls = srv.calls.copy()
                finally:
                    g.stop()
                    g.signer.close()
                    srv.shutdown()


expected = {
    Agent: [('message/send', 'a2a', 'bodyComplete'), ('tasks/get', 'a2a', 'bodyComplete'),
            ('tasks/cancel', 'a2a', 'bodyComplete')],
    Retrieval: [('embedding', 'ragEmbedding', 'retrieved'), ('query', 'ragQuery', 'retrieved')],
    Sampling: [('initialize', 'mcp', 'rpcResult'), ('notifications/initialized', 'mcpNotification', 'adapterReturned'),
               ('tools/list', 'mcp', 'rpcResult'), ('tools/call', 'mcpTask', 'taskAccepted'),
               ('tasks/result', 'mcpTask', 'rpcResult'), ('chat', 'sampling', 'bodyComplete'),
               ('answers', 'mcpReverse', 'adapterReturned')],
    Lifecycle: [('initialize', 'mcp', 'rpcResult'), ('notifications/initialized', 'mcpNotification', 'adapterReturned'),
                ('GET', 'mcpGet', 'streamOpened'), ('DELETE', 'mcpDelete', 'adapterReturned')],
}


def verify(cls, case, journal):
    raw = journal.read_text()
    (out / (cls.__name__ + '.jsonl')).write_text(raw)
    assert not any(t in raw for t in ['visible knowledge', 'Bearer ', 'generated', 'local-session'])
    header, *rows = map(json.loads, raw.splitlines())
    assert header == {'kind': 'executionJournal', 'version': 3}
    assert case.calls == collections.Counter(k for k, _, _ in expected[cls])
    attempts = {}
    deliveries = {}
    ends = {}
    for row in rows:
        if row['kind'] == 'intent':
            assert row['id'] == len(attempts) + 1
            attempts[row['id']] = row
        elif row['kind'] == 'end':
            assert row['id'] in attempts and row['id'] not in ends
            ends[row['id']] = row['evidence']
        else:
            assert row['kind'] == 'delivery' and row['requestId'] not in deliveries
            deliveries[row['requestId']] = row['state']
    assert attempts.keys() == ends.keys()
    assert deliveries.keys() == {i['requestId'] for i in attempts.values()}
    if cls is Sampling:
        assert attempts[5]['parentOperationId'] == attempts[6]['parentOperationId'] == attempts[7]['parentOperationId']
        assert attempts[5]['requestId'] != attempts[6]['requestId']
    if cls is Retrieval:
        assert attempts[1]['parentOperationId'] == attempts[2]['parentOperationId']
        assert attempts[1]['targetDigest'] != attempts[2]['targetDigest']
    match = []
    for i, (method, protocol, evidence) in enumerate(expected[cls], 1):
        row = attempts[i]
        assert row['protocol'] == protocol and ends[i] == evidence
        req = row['requestId']
        assert row['trackDelivery'] and row['targetDigest'] and row['binding']['config']
        assert deliveries[req] in (['notObserved', 'partial', 'complete'] if method == 'GET' else ['complete'])
        ref = row['binding']['decision']
        audit = sorted(set((a, e, p) for r, a, e, p in case.audit if r == req))
        session = row['binding'].get('sessionDecision')
        if protocol.startswith('mcp'):
            assert session['effect'] == 'allow' and session['policyId'] == 'sessions'
        assert ref or session
        if ref:
            assert ref['effect'] == 'allow'
        match.append(dict(method=method, id=i, requestId=req, decision=bool(ref), session=bool(session), audit=audit))
    assert len(attempts) == len(match)
    return dict(upstream=case.calls, matched=match, deliveries=deliveries, ends=ends)


summary = {}
for cls in expected:
    with tempfile.TemporaryDirectory() as d:
        journal = Path(d) / 'attempts'
        os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(journal)
        case = cls()
        result = unittest.TextTestRunner().run(case)
        assert result.wasSuccessful() and not result.skipped
        summary[cls.__name__] = verify(cls, case, journal)
        (out / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
