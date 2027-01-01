"""Only local synthetic protocol fixtures. Keep the evidence after each process stops."""
import collections
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, 'tests/protocol')
import gateway_faults as gf
import a2a_profile as agent
import sampling_profile as sampling
import rag_profile as rag
import mcp_security_profile as mcp
import mcp_remote_security as remote

assert __debug__
binary, out = map(Path, sys.argv[1:3])
out.mkdir(parents=True)
for module in (gf, agent, sampling, rag, remote.wire):
    module.BINARY = str(binary.resolve())


class Capture:
    def tearDown(self):
        try:
            gateway = self.gateway
            self.assertIsNone(gateway.process.poll())
            gateway.process.terminate()
            self.assertEqual(gateway.process.wait(timeout=20), 0)
            log = (gateway.directory / 'gateway.log').read_text()
            self.assertNotIn('panicked at', log)
            self.assertNotIn('execution outcome unconfirmed', log)
            server = self.backend if hasattr(self, 'backend') else self.server
            self.observed = dict(server.calls)
            self.answers = len(getattr(server, 'answers', []))
        finally:
            super().tearDown()


class Session(Capture, gf.Acceptance):
    mcp_only = True

    def tearDown(self):
        # Acceptance releases its live sessions before shutdown.
        gf.Acceptance.tearDown(self)
        self.gateway.process.terminate()
        self.assertEqual(self.gateway.process.wait(timeout=20), 0)
        self.observed = dict(self.server.calls)
        self.answers = 0


class Sampling(Capture, sampling.Sampling):
    pass


class Agent(Capture, agent.A2A):
    pass


class Rag(Capture, rag.Rag):
    pass


class Idle(Capture, mcp.IdleSessions):
    pass


class Task(Capture, mcp.TaskAdmissions):
    def test_expiration(self):
        status, _, result = self.gateway.request(gf.rpc('tools/call', name='echo',
            arguments={}, task={'ttl': 1200}), self.session)
        self.assertEqual(status, 200)
        task, = [r['result']['task'] for r in result if 'task' in r.get('result', {})]
        check = gf.rpc('tasks/get', taskId=task['taskId'])
        self.assertEqual(self.gateway.request(check, self.session)[0], 200)
        time.sleep(1.4)
        self.assertEqual(self.gateway.request(check, self.session)[0], 403)
        self.assertEqual(self.server.calls['tasks/get'], 1)
        self.accepted()


class Approval(Capture, remote.RemoteSecurity):
    pass


class Document(Capture, rag.RemoteRag):
    pass


cases = [
    (Task, 'expiration'),
    (Approval, 'short_approval_is_preserved_in_issued_and_consumed_context'),
    (Approval, 'approval_expiring_while_issuance_waits_never_reaches_tool'),
    (Document, 'document_revoked_during_context_authorization_is_not_disclosed'),
    (Agent, 'terminal_cancel_blocks_later_continuation'),
    (Agent, 'uncertain_upstream_response_is_not_automatically_replayed'),
    (Agent, 'configuration_revocation_stops_pending_stream'),
    (Sampling, 'timeout_drops_model_without_reply'),
    (Sampling, 'configuration_revocation_stops_pending_model'),
    (Sampling, 'cancelled_execution_stops_pending_model_and_parallel_result'),
    (Rag, 'pending_vector_response_cannot_disclose_after_commit'),
    (Rag, 'required_audit_journal_failure_is_fail_closed'),
    (Session, 'graceful_shutdown_drains_and_restart_rejects_old_session'),
    (Session, 'session_capacity_is_bounded_and_delete_releases_slot'),
    (Idle, 'reauthorization_and_unrelated_messages_do_not_prevent_idle_expiry'),
]


def check(rows):
    header, *events = rows
    assert header == dict(kind='executionJournal', version=3)
    intents, ends, delivered = {}, {}, {}
    for r in events:
        if r['kind'] == 'intent':
            assert r['id'] == len(intents) + 1 and r['targetDigest']
            assert r['binding']['decision'] or r['binding'].get('sessionDecision')
            intents[r['id']] = r
        elif r['kind'] == 'end':
            assert r['id'] in intents and r['id'] not in ends
            ends[r['id']] = r['evidence']
        else:
            assert r['kind'] == 'delivery' and r['requestId'] not in delivered
            delivered[r['requestId']] = r['state']
    assert intents.keys() == ends.keys()
    assert delivered.keys() == {r['requestId'] for r in intents.values() if r['trackDelivery']}
    return [(r['protocol'], ends[i], delivered.get(r['requestId'])) for i, r in intents.items()]


fail = []
for cls, name in cases:
    if len(sys.argv) > 3 and cls.__name__ not in sys.argv[3:]:
        continue
    with tempfile.TemporaryDirectory() as tmp:
        ledger = Path(tmp) / 'ledger'
        os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(ledger)
        case = cls('test_' + name)
        started = time.monotonic()
        result = unittest.TextTestRunner().run(unittest.TestSuite([case]))
        if ledger.exists():
            (out / (name + '.jsonl')).write_bytes(ledger.read_bytes())
        if not result.wasSuccessful() or result.skipped:
            fail.append(name)
            continue
        events = check(list(map(json.loads, ledger.read_text().splitlines())))
        calls = sum(case.observed.values())
        if cls in (Document, Rag):
            # Ingestion accounts for one embedding and one upsert before retrieval.
            calls -= 2 * case.observed.get('upsert', 0)
        if cls is Approval:
            calls = case.observed.get('tools/call', 0)
        assert calls == len(events), (case.observed, events)
        unknown = collections.Counter(p for p, e, _ in events if e == 'unknown')
        expected = {}
        if cls is Task:
            assert [e for p, e, _ in events if p == 'mcpTask'] == ['taskAccepted', 'rpcResult', 'taskAccepted']
        if cls is Sampling:
            expected = {'sampling': 1, 'mcpTask': 1}
            assert not case.answers
        elif cls is Idle:
            expected = {'mcp': 1}
        elif name.startswith('pending_vector'):
            expected = {'ragQuery': 1}
        elif name.endswith('pending_stream'):
            expected = {'a2a': 1}
        assert unknown == expected, events
        assert sum(e == 'transportError' for _, e, _ in events) == int(name.startswith('uncertain'))
        entry = dict(external=calls, name=name, elapsed=time.monotonic()-started, calls=case.observed,
                     answers=case.answers, events=events)
        print(json.dumps(entry), flush=True)
        with (out / 'summary.jsonl').open('a') as f:
            print(json.dumps(entry), file=f)
assert not fail, fail
