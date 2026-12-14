#!/usr/bin/env python3
"""Compare real upstream calls, client results and the managed audit journal."""
import argparse
import collections
import contextlib
import http.client
import http.server
import json
from pathlib import Path
import tempfile
import threading
import unittest
import uuid

import gateway_faults
import mcp_wire_profile
import model_routing


class Consistency(unittest.TestCase):
    evidence = {}
    request = mcp_wire_profile.Wire.request

    def peer(self, handler):
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
        server.daemon_threads = True
        server.lock = threading.Lock()
        server.calls = collections.Counter()
        server.routing = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def start(self, attempts, *, model):
        handler = model_routing.Models if model else mcp_wire_profile.WireUpstream
        self.peers = [self.peer(handler), self.peer(handler)]
        directory = Path(self.enterContext(tempfile.TemporaryDirectory(prefix='aisp-consistency-')))
        self.audit = directory / 'audit'
        self.audit.mkdir(mode=0o700)
        self.gateway = gateway_faults.Gateway(BINARY, directory, self.peers[0].server_port,
                                              llm_only=model, mcp_only=not model)
        self.addCleanup(self.gateway.signer.close)
        self.addCleanup(self.gateway.stop)
        config = json.loads(self.gateway.config.read_text())
        config['config']['securityAudit'] = {'directory': str(self.audit)}
        system = config['aiSystems'][0]
        security = system['security']
        security['executionBudget'] = {'namespace': str(uuid.uuid4()), 'maxModelCalls': 1,
            'maxToolCalls': 1, 'maxAttempts': attempts, 'maxConcurrent': min(2, attempts)}
        security['policies'].append({'id': 'execution', 'enabled': True, 'effect': 'allow',
            'tenantId': 'tenant-a', 'actionType': 'executionOperation'})
        if model:
            llm = system['llm']
            llm['models'] = [{'name': name, 'provider': 'openAI',
                              'params': {'baseUrl': f'http://127.0.0.1:{peer.server_port}/v1'}}
                             for name, peer in zip(('flaky', 'backup'), self.peers)]
            llm['models'][0]['health'] = {'eviction': {'duration': '10s'}}
            llm['virtualModels'] = [{'name': 'pool', 'routing': {'failover': {'targets': [
                {'model': 'flaky', 'priority': 0}, {'model': 'backup', 'priority': 1}]}}}]
            config['policies'] = [{'name': {'name': 'pool-retry', 'namespace': 'internal'},
                'target': {'route': {'name': 'ai-system:fault-acceptance:llm:request', 'namespace': 'internal'}},
                'policy': {'retry': {'attempts': 1, 'codes': [503], 'backoff': '250ms'}}}]
        else:
            del security['mcpSessions']['tasks']
            system['mcp']['targets'].append({'name': 'other',
                'mcp': {'host': f'http://127.0.0.1:{self.peers[1].server_port}/mcp'}})
            security['policies'].append({'id': 'other-source', 'enabled': True, 'effect': 'allow',
                'tenantId': 'tenant-a', 'actionType': 'mcpOperation', 'resourceType': 'mcpServer',
                'resourceId': 'other'})
        self.gateway.config.write_text(json.dumps(config))
        self.gateway.start()
        self.port = self.gateway.model_port if model else self.gateway.port
        status, result = self.post('/v1/executions', {})
        self.assertEqual(status, 201, result)
        self.headers = {'x-aisp-execution-id': result['executionId']}

    def post(self, path, payload, headers=None):
        with contextlib.closing(http.client.HTTPConnection('127.0.0.1', self.port, timeout=8)) as client:
            client.request('POST', path, json.dumps(payload), {'Content-Type': 'application/json',
                'Authorization': 'Bearer ' + self.gateway.token(), **(headers or {})})
            response = client.getresponse()
            data = response.read()
            return response.status, json.loads(data) if data.startswith(b'{') else {}

    def check_audit(self, allowed, denied, *, model, previous=0):
        events = [json.loads(line)['event'] for path in sorted(self.audit.glob('segment-*.jsonl'))
                  for line in path.read_text().splitlines()]
        budgets = [e for e in events if (e.get('policyId') or '').startswith('execution-budget:')
                   and 'execution' in e.get('details', {})]
        if previous:
            self.assertEqual(len(budgets), previous + allowed + denied)
            self.assertTrue(all(e['policyId'].startswith('execution-budget:allow:') for e in budgets[:previous]))
            self.assertNotEqual(budgets[0]['requestId'], budgets[previous]['requestId'])
            budgets = budgets[previous:]
        counts = collections.Counter(e['policyId'].split(':')[1] for e in budgets)
        self.assertEqual(counts, collections.Counter(allow=allowed, attempts=denied))
        for event in budgets:
            self.assertIsNone(event['details']['execution']['parentOperationId'])
        operations = {e['details']['execution']['operationId'] for e in budgets}
        self.assertEqual(len(operations), 1)
        self.assertEqual(len({e['requestId'] for e in budgets}), 1)
        if model:
            routes = [e['details']['routing'] for e in events
                      if (e.get('policyId') or '').startswith('routing:dispatch:')
                      and e['details'].get('execution', {}).get('operationId') in operations]
            self.assertEqual([r['attempt'] for r in routes], [0, 1])
            self.assertEqual(len({r['targetDigest'] for r in routes}), 2)
        peers = [sum(p.calls.values()) if model else p.calls['tools/list'] for p in self.peers]
        self.assertEqual(sum(peers), counts['allow'])
        self.evidence[self.id()] = {'peerCalls': peers, 'operation': 'failover' if model else 'fanout',
                                    'budgetDecisions': dict(counts), 'logicalOperations': len(operations)}

    def failover(self, attempts):
        self.start(attempts, model=True)
        status, result = self.post('/v1/chat/completions', {'model': 'pool',
            'messages': [{'role': 'user', 'content': 'hello'}]}, self.headers)
        self.assertEqual(status, 200 if attempts == 2 else 429, result)
        if attempts == 2:
            self.assertEqual(result['choices'][0]['message']['content'], 'backup')
        self.assertEqual(self.peers[0].calls, {'flaky': 1})
        self.assertEqual(self.peers[1].calls, {'backup': 1} if attempts == 2 else {})
        self.check_audit(attempts, 2 - attempts, model=True)

    def test_failover_reaches_second_peer(self):
        self.failover(2)

    def test_failover_stops_at_attempt_limit(self):
        self.failover(1)

    def fanout(self, attempts):
        self.start(3 if attempts == 2 else 2, model=False)
        if attempts == 1:
            # Consume one attempt before fanout, leaving both concurrency slots available.
            status, _, values = self.request(
                mcp_wire_profile.message('resources/read', uri='local+file:///guide'), overrides=self.headers)
            self.assertEqual(status, 200, values)
            self.assertTrue(any('result' in v for v in values), values)
            self.assertEqual(self.peers[0].calls['resources/read'], 1)
        status, _, values = self.request(
            mcp_wire_profile.message('tools/list'), overrides=self.headers)
        if attempts == 2:
            self.assertEqual(status, 200, values)
            tools = next(v['result']['tools'] for v in values if 'result' in v)
            self.assertEqual({t['name'] for t in tools}, {'local_echo', 'local_commit', 'other_echo', 'other_commit'})
        else:
            self.assertTrue(status >= 400 or any('error' in v for v in values), (status, values))
            self.assertFalse(any('result' in v for v in values), values)
        self.assertEqual(sorted(p.calls['tools/list'] for p in self.peers), [attempts - 1, 1])
        self.check_audit(attempts, 2 - attempts, model=False, previous=2 - attempts)
        if attempts == 2:
            # A later operation may spend the remaining attempt, but cannot reuse the first two.
            for expected_success in [True, False]:
                status, _, values = self.request(
                    mcp_wire_profile.message('resources/read', uri='other+file:///guide'), overrides=self.headers)
                if expected_success:
                    self.assertEqual(status, 200, values)
                    self.assertTrue(any('result' in v for v in values), values)
                else:
                    self.assertTrue(status >= 400 or any('error' in v for v in values), (status, values))
            self.assertEqual(self.peers[1].calls['resources/read'], 1)
            self.evidence[self.id()]['remainingReads'] = self.peers[1].calls['resources/read']

    def test_list_fanout_merges_two_peers(self):
        self.fanout(2)

    def test_list_fanout_shares_attempt_limit(self):
        self.fanout(1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', required=True, type=lambda p: str(Path(p).resolve()))
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    BINARY = args.binary
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Consistency))
    if args.report:
        cases = list(Consistency.evidence.values())
        metrics = {
            'failoverCalls': sum(sum(c['peerCalls']) for c in cases if c['operation'] == 'failover'),
            'fanoutCalls': sum(sum(c['peerCalls']) for c in cases if c['operation'] == 'fanout'),
            'budgetAllows': sum(c['budgetDecisions'].get('allow', 0) for c in cases),
            'attemptDenials': sum(c['budgetDecisions'].get('attempts', 0) for c in cases),
            'logicalOperations': sum(c['logicalOperations'] for c in cases),
            'remainingReads': sum(c.get('remainingReads', 0) for c in cases),
        }
        args.report.write_text(json.dumps({'successful': result.wasSuccessful(), 'testsRun': result.testsRun,
            'errors': [str(t) for t, _ in result.errors], 'failures': [str(t) for t, _ in result.failures],
            'skipped': [str(t) for t, _ in result.skipped], 'executionMetrics': metrics, 'evidence': Consistency.evidence}, indent=2) + '\n')
    raise SystemExit(0 if result.wasSuccessful() else 1)
