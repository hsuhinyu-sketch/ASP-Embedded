"""Hold a synthetic request past TERM or KILL. Verify durable records and independent call counts."""
import collections
import http.client
import http.server
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time

sys.path.insert(0, 'tests/protocol')
from gateway_faults import Gateway, Upstream

binary, out = map(Path, sys.argv[1:])
assert __debug__
out.mkdir(parents=True)


class Mock(Upstream):
    def chat(self, request):
        if self.server.hold:
            self.server.arrived.set()
            assert self.server.release.wait(10)
            if self.server.drop:
                self.close_connection = True
                return
        try:
            super().chat(request)
        except (BrokenPipeError, ConnectionResetError):
            self.server.closed = True


def records(path):
    header, *rows = map(json.loads, path.read_text().splitlines())
    assert header == dict(kind='executionJournal', version=3)
    return rows


def stop(g):
    g.process.terminate()
    assert g.process.wait(timeout=20) == 0
    g.stop()


def post(g, stream=False):
    c = http.client.HTTPConnection('127.0.0.1', g.model_port, timeout=10)
    body = dict(model='local', stream=stream, messages=[dict(role='user', content='hello')])
    c.request('POST', '/v1/chat/completions', json.dumps(body),
              {'Authorization': 'Bearer ' + g.token(), 'Content-Type': 'application/json'})
    return c


def scenario(name):
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Mock) as s:
        s.daemon_threads = True
        s.calls = collections.Counter()
        s.lock = threading.Lock()
        s.model_release, s.arrived, s.release = (threading.Event() for _ in range(3))
        s.hold = name in ('kill', 'drain', 'deadline')
        s.drop = name in ('kill', 'deadline')
        threading.Thread(target=s.serve_forever, daemon=True).start()
        root = Path(tmp)
        ledger = root / 'ledger'
        os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(ledger)
        g = Gateway(binary.resolve(), root, s.server_port, llm_only=True)
        info = dict(case=name)
        try:
            if name == 'deadline':
                os.environ['CONNECTION_TERMINATION_DEADLINE'] = '500ms'
            g.start()
            os.environ.pop('CONNECTION_TERMINATION_DEADLINE', None)
            c = post(g, name == 'disconnect')
            if s.hold:
                assert s.arrived.wait(5)
                initial, = records(ledger)
                assert initial['kind'] == 'intent'
                info['before'] = initial
            if name == 'kill':
                g.process.kill()
                assert g.process.wait(timeout=10) == -9
                c.close()
                s.release.set()
                g.stop()
                info['restarts'] = []
                s.hold = False
                for _ in range(2):
                    start = time.monotonic()
                    g.start()
                    elapsed = time.monotonic() - start
                    time.sleep(.25)
                    rows = records(ledger)
                    assert rows[0] == initial and len(rows) == 3
                    assert rows[1]['id'] == initial['id'] and rows[1]['evidence'] == 'recoveredUnknown'
                    assert rows[2]['state'] == 'unknown' and rows[2]['requestId'] == initial['requestId']
                    assert not s.calls['chat']
                    info['restarts'].append(dict(ready_ms=elapsed*1000, rows=rows))
                    stop(g)
                assert info['restarts'][0]['rows'] == info['restarts'][1]['rows']
                g.start()
                c = post(g)
                resp = c.getresponse()
                assert resp.status == 200 and resp.read()
                c.close()
                stop(g)
                assert records(ledger)[3]['id'] == 2
            elif name == 'deadline':
                start = time.monotonic()
                g.process.terminate()
                info['exit'] = g.process.wait(timeout=5)
                info['duration'] = time.monotonic() - start
                c.close()
                s.release.set()
                info['beforeRecovery'] = records(ledger)
                assert info['exit'] == 0 and .45 <= info['duration'] < 4
                assert 'drain duration expired' in (root / 'gateway.log').read_text()
                g.stop()
                g.start()
                stop(g)
                rows = records(ledger)
                info['rows'] = rows
                (out / (name + '.json')).write_text(json.dumps(info, indent=2))
                assert len(rows) == 3 and rows[0] == initial
                end, = [r for r in rows if r['kind'] == 'end']
                delivery, = [r for r in rows if r['kind'] == 'delivery']
                assert end['evidence'] in ('unknown', 'recoveredUnknown', 'transportError')
                assert delivery['state'] in ('notObserved', 'unknown')
                print(name, info['duration'], end['evidence'], delivery['state'])
                return
            elif name == 'drain':
                g.process.terminate()
                time.sleep(.1)
                s.release.set()
                try:
                    resp = c.getresponse()
                except http.client.RemoteDisconnected:
                    info['status'] = 'RemoteDisconnected'
                    info['exit'] = g.process.wait(timeout=10)
                    info['rows'] = records(ledger)
                    (out / (name + '.json')).write_text(json.dumps(info, indent=2))
                    raise
                assert resp.status == 200 and b'choices' in resp.read()
                c.close()
                assert g.process.wait(timeout=20) == 0
                g.stop()
            elif name == 'disconnect':
                resp = c.getresponse()
                prefix = resp.read1(4096)
                assert resp.status == 200 and prefix
                info['prefix'] = len(prefix)
                resp.close()
                c.close()
                for _ in range(200):
                    if len(records(ledger)) == 3:
                        break
                    time.sleep(.02)
                s.model_release.set()
                stop(g)
            else:
                assert name == 'quarantine'
                resp = c.getresponse()
                assert resp.status == 200 and resp.read()
                c.close()
                for _ in range(200):
                    if len(records(ledger)) == 3:
                        break
                    time.sleep(.02)
                saved = root / 'isolated'
                ledger.rename(saved)
                info['reject'] = []
                for i in range(3):
                    c = post(g)
                    resp = c.getresponse()
                    info['reject'].append(resp.status)
                    resp.read()
                    c.close()
                    if i == 0:
                        saved.rename(ledger)
                stop(g)
                assert all(code == 403 for code in info['reject'])
                assert 'execution writer quarantined' in (root / 'gateway.log').read_text()
            info['rows'] = records(ledger)
            info['completed_mock_calls'] = s.calls['chat']
            (out / (name + '.json')).write_text(json.dumps(info, indent=2))
            assert len(info['rows']) == (6 if name == 'kill' else 3)
            last = info['rows'][-3:]
            end, = [r for r in last if r['kind'] == 'end']
            delivery, = [r for r in last if r['kind'] == 'delivery']
            assert end['id'] == last[0]['id'] and delivery['requestId'] == last[0]['requestId']
            assert s.calls['chat'] == 1
            if name == 'disconnect':
                assert delivery['state'] == 'partial' and delivery['bodyBytes'] >= len(prefix)
                assert end['evidence'] in ('unknown', 'bodyError')
            else:
                assert end['evidence'] == 'bodyComplete' and delivery['state'] == 'complete'
            print(name, end['evidence'], delivery['state'], flush=True)
        finally:
            s.model_release.set()
            s.release.set()
            g.stop()
            g.signer.close()
            s.shutdown()


for name in ('disconnect', 'drain', 'kill', 'quarantine', 'deadline'):
    scenario(name)
