"""Check V2 compatibility and that a lost tool reply does not duplicate side effects."""
import collections
import http.server
import json
import os
from pathlib import Path
import sys
import tempfile
import threading

sys.path.insert(0, 'tests/protocol')
from gateway_faults import Gateway, Upstream, rpc

assert __debug__


def check(version):
    with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream) as server:
        server.lock = threading.Lock()
        server.calls = collections.Counter()
        server.effects = collections.Counter()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        root = Path(tmp)
        ledger = root / 'events'
        g = Gateway(Path(sys.argv[1]).resolve(), root, server.server_port, mcp_only=True)
        try:
            for v in ('ASP_EXECUTION_JOURNAL', 'ASP_EXECUTION_JOURNAL_V3'):
                os.environ.pop(v, None)
            os.environ['ASP_EXECUTION_JOURNAL' if version == 2 else 'ASP_EXECUTION_JOURNAL_V3'] = str(ledger)
            cfg = json.loads(g.config.read_text())
            cfg['aiSystems'][0]['mcp']['policies']['retry'] = dict(attempts=2, codes=[500,502,503])
            g.config.write_text(json.dumps(cfg))
            g.start()
            session = g.initialize()
            assert g.request(rpc('tools/list'), session)[0] == 200
            status, _, replies = g.request(rpc('tools/call', name='echo', arguments={}, task={'ttl':60000}), session)
            assert status == 200 and any('task' in x.get('result', {}) for x in replies)
            status, _, replies = g.request(rpc('tools/call', name='commit', arguments={}), session)
            assert status != 200 or any('error' in x for x in replies)
            g.process.terminate()
            assert g.process.wait(timeout=10) == 0
            rows = list(map(json.loads, ledger.read_text().splitlines()))
            selected = {r['id']: r['protocol'] for r in rows if r['kind'] == 'intent' and r['binding']['action'] == 'toolInvoke'}
            ends = {r['id']: r['evidence'] for r in rows if r['kind'] == 'end' and r['id'] in selected}
            print(json.dumps(dict(version=version, effects=dict(server.effects), selected=selected, ends=ends)), flush=True)
            assert server.effects == dict(echo=1, commit=1)
            assert list(selected.values()) == ['mcpTask' if version == 3 else 'mcp', 'mcp']
            assert list(ends.values()) == ['taskAccepted', 'transportError'], ends
            assert not any(r['kind'] == 'reconciled' for r in rows)
            assert 'execution outcome unconfirmed' not in (root / 'gateway.log').read_text()
        finally:
            g.stop()
            g.signer.close()
            server.shutdown()
            thread.join(5)


for v in (2, 3):
    check(v)
