"""Local synthetic loopback. No credentials or raw responses in the output."""
import collections
import http.client
import http.server
import json
import math
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, 'tests/protocol')
from gateway_faults import Gateway, Upstream, rpc

binary, out = map(Path, sys.argv[1:])
assert __debug__
out.mkdir(parents=True, exist_ok=False)


class Mock(Upstream):
    def chat(self, request):
        if self.server.hold:
            self.server.calls['interrupted'] += 1
            self.server.arrived.set()
            self.server.release.wait(timeout=10)
            self.close_connection = True
            return
        if self.server.retry:
            self.server.retry = False
            self.server.calls['chat'] += 1
            self.reply(503, {'error': {'message': 'busy', 'type': 'busy'}})
            return
        super().chat(request)

    def reply(self, status, value=None):
        if value and 'result' in value:
            result = value['result']
            if 'tools' in result and self.path == '/other' and self.server.partial:
                value = dict(jsonrpc='2.0', id=value['id'], error=dict(code=-32603, message='fixture'))
            if 'content' in result and self.server.filtered:
                result['content'][0]['text'] = 'PRIVATE_RECORD'
        super().reply(status, value)


def chat(g, model):
    c = http.client.HTTPConnection('127.0.0.1', g.model_port, timeout=10)
    try:
        body = dict(model=model, stream=False, messages=[dict(role='user', content='hello')])
        c.request('POST', '/v1/chat/completions', json.dumps(body),
                  {'Authorization': 'Bearer ' + g.token(), 'Content-Type': 'application/json'})
        resp = c.getresponse()
        data = resp.read()
        assert resp.status == 200 and b'choices' in data, resp.status
        server.body_size=len(data)
        return resp.status
    finally:
        c.close()


def start(g, ledger):
    g.role_ports.close()
    g.log = (g.directory / 'gateway.log').open('wb')
    env = dict(os.environ, ASP_EXECUTION_JOURNAL=str(ledger),
               RUST_LOG='error,execution_journal=debug', NO_COLOR='1')
    for key in ('ADMIN_ADDR', 'STATS_ADDR', 'READINESS_ADDR'):
        env.pop(key, None)
    g.process = subprocess.Popen([binary, '--file', g.config], env=env, stdout=g.log, stderr=g.log)
    for _ in range(400):
        if g.process.poll() is not None:
            raise RuntimeError((g.directory / 'gateway.log').read_text()[-750:])
        try:
            for port in g.listener_ports:
                with socket.create_connection(('127.0.0.1', port), timeout=.2):
                    pass
            return
        except OSError:
            time.sleep(.05)
    raise TimeoutError('gateway startup')


def configure(g, fanout):
    cfg = json.loads(g.config.read_text())
    system = cfg['aiSystems'][0]
    sec = system['security']
    sec['outputControl'] = dict(toolResult=dict(defaultClassification='public',
        maxClassification='internal', rules=[dict(pattern='PRIVATE_RECORD', classification='restricted')]))
    if fanout:
        del sec['mcpSessions']['tasks']
        system['mcp']['targets'].append(dict(name='other',
            mcp=dict(host=f'http://127.0.0.1:{server.server_port}/other')))
        sec['policies'].append(dict(id='other', actionType='mcpOperation', effect='allow',
            enabled=True, tenantId='tenant-a', resourceType='mcpServer', resourceId='other'))
    else:
        models = system['llm']
        models['models'].append(dict(models['models'][0], name='cloud'))
        models['virtualModels'] = [dict(name='pool', routing=dict(failover=dict(
            targets=[dict(model=m, priority=i) for i, m in enumerate(['cloud', 'local'])])))]
        cfg['policies'] = [dict(name=dict(name='retry', namespace='internal'),
            target=dict(route=dict(name='ai-system:fault-acceptance:llm:request', namespace='internal')),
            policy=dict(retry=dict(attempts=2, codes=[503])))]
    g.config.write_text(json.dumps(cfg))


def read(ledger):
    rows = [json.loads(line) for line in ledger.read_text().splitlines()]
    assert rows[0] == dict(kind='executionJournal', version=2)
    return rows[1:]


def check(name, ledger, call, method, count, expected):
    before = len(read(ledger))
    hits = server.calls[method]
    response = call()
    for _ in range(100):
        rows = read(ledger)[before:]
        if len(rows) >= count * 2 + 1:
            break
        time.sleep(.01)
    intents = [r for r in rows if r['kind'] == 'intent']
    ends = [r for r in rows if r['kind'] == 'end']
    actual = server.calls[method] - hits
    result = dict(name=name, received=actual, rows=rows,
                  status=response if isinstance(response, int) else response[0])
    if not isinstance(response, int):
        result['error'] = any('error' in item for item in response[2])
        result['marker'] = 'PRIVATE_RECORD' in json.dumps(response[2])
    with (out/'cases.jsonl').open('a') as log:
        print(json.dumps(result), file=log)
    print(name, actual, [r['evidence'] for r in ends], result['status'], flush=True)
    delivery, = [r for r in rows if r['kind']=='delivery']
    assert delivery['requestId']==intents[0]['requestId']
    assert delivery['state']==('filtered' if name=='filtered' else 'complete')
    if method=='chat':
        assert delivery['bodyBytes']==server.body_size
    rule = dict(single="echo",filtered="echo",lost="commit",model="model",retry="model").get(name,"discovery")
    for i in intents:
        b=i['binding']
        assert b['decision']['policyId']==rule and b['decision']['effect']=='allow'
        assert b['config']['mode']=='Enforce' and b['config']['configDigest'] and b['config']['policyDigest']
        assert b['subjectDigest'] and b['resourceDigest'] and i['inputDigest'] and i['targetDigest']
    assert actual == count == len(intents) == len(ends)
    assert len({i['id'] for i in intents}) == count
    assert sorted(i['id'] for i in intents) == sorted(e['id'] for e in ends)
    assert sorted(r['evidence'] for r in ends) == sorted(expected)
    assert len({r['requestId'] for r in intents}) == 1
    if name.startswith('fanout'):
        assert len({r['targetDigest'] for r in intents}) == len({r['operationId'] for r in intents}) == 2
        assert len({r['parentOperationId'] for r in intents}) == 1 and intents[0]['parentOperationId']
    if name == 'retry':
        assert [i['attempt'] for i in intents] == [0, 1]
        assert len({i['operationId'] for i in intents}) == 1
        assert [e['status'] for e in ends] == [503, 200]
    if name == 'filtered':
        assert result['error'] and not result['marker']
    if name in ('single', 'fanout'):
        assert result['status'] == 200 and any('result' in v for v in response[2])


def run(fanout):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ledger = root/'events.jsonl'
        g = Gateway(binary, root, server.server_port, mcp_only=fanout)
        try:
            configure(g, fanout)
            start(g, ledger)
            session = g.initialize()
            listing = lambda: g.request(rpc('tools/list'), session)
            if fanout:
                check('fanout', ledger, listing, 'tools/list', 2, ['rpcResult']*2)
                server.partial = True
                check('fanout-partial', ledger, listing, 'tools/list', 2, ['rpcError','rpcResult'])
            else:
                listing()
                def tool(name):
                    return g.request(rpc('tools/call', name=name, arguments={}), session)
                for name in ('single','filtered','lost'):
                    server.filtered = name == 'filtered'
                    key = 'commit' if name == 'lost' else 'echo'
                    effects = server.effects[key]
                    check(name, ledger, lambda: tool(key), 'tools/call', 1,
                          ['transportError' if name == 'lost' else 'rpcResult'])
                    assert server.effects[key] == effects + 1
                check('model', ledger, lambda: chat(g,'local'), 'chat', 1, ['bodyComplete'])
                server.retry = True
                check('retry', ledger, lambda: chat(g,'pool'), 'chat', 2, ['bodyComplete']*2)
            g.process.terminate()
            assert g.process.wait(timeout=20) == 0
            raw = ledger.read_text()
            assert 'PRIVATE_RECORD' not in raw and 'hello' not in raw
            rows = read(ledger)
            assert len(rows) - sum(r['kind']=='delivery' for r in rows) == 2*sum(r['kind']=='intent' for r in rows)
            (out/('multi.jsonl' if fanout else 'single.jsonl')).write_text(raw)
            log = re.sub(r'\x1b\[[0-9;]*m','',(root/'gateway.log').read_text())
            times = list(map(int,re.findall(r'write_us=(\d+)',log)))
            batches = list(map(int,re.findall(r'rows=(\d+)',log)))
            assert len(times) == len(batches) and sum(batches) == len(rows), (len(times),len(rows))
            writes.extend(times)
        finally:
            g.stop()
            g.signer.close()


def disconnect():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ledger = root/'attempts.jsonl'
        g = Gateway(binary,root,server.server_port,llm_only=True)
        try:
            start(g,ledger)
            c=http.client.HTTPConnection('127.0.0.1',g.model_port,timeout=8)
            body=dict(model='local',stream=True,messages=[dict(role='user',content='hello')])
            c.request('POST','/v1/chat/completions',json.dumps(body),
                      {'Authorization':'Bearer '+g.token(),'Content-Type':'application/json'})
            resp=c.getresponse()
            assert resp.status==200
            prefix=resp.read1(4096)
            assert prefix
            resp.close()
            c.close()
            for _ in range(200):
                rows=read(ledger)
                if len(rows)>=3:break
                time.sleep(.02)
            (out/'disconnect.json').write_text(json.dumps(dict(clientBytes=len(prefix),rows=rows),indent=2))
            assert len(rows)==3 and rows[0]['kind']=='intent'
            delivery,=[r for r in rows if r['kind']=='delivery']
            assert delivery['state']=='partial' and delivery['bodyBytes']>=len(prefix)
            end,=[r for r in rows if r['kind']=='end']
            assert end['evidence'] in ('unknown','bodyError')
            server.model_release.set()
            g.process.terminate()
            assert g.process.wait(timeout=20)==0
        finally:
            server.model_release.set()
            g.stop()
            g.signer.close()


def recovery():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        ledger = root/'attempts.jsonl'
        g = Gateway(binary, root, server.server_port, llm_only=True)
        try:
            start(g, ledger)
            server.hold = True
            c = http.client.HTTPConnection('127.0.0.1', g.model_port, timeout=8)
            body = dict(model='local', messages=[dict(role='user',content='hello')])
            c.request('POST','/v1/chat/completions',json.dumps(body),
                      {'Authorization':'Bearer '+g.token(),'Content-Type':'application/json'})
            assert server.arrived.wait(timeout=5)
            before = read(ledger)
            assert len(before) == 1 and before[0]['kind'] == 'intent'
            g.process.kill()
            assert g.process.wait(timeout=10) == -9
            c.close()
            server.release.set()
            g.stop()
            observations = []
            for _ in range(2):
                begin = time.monotonic()
                start(g, ledger)
                elapsed = time.monotonic()-begin
                time.sleep(.3)
                rows = read(ledger)
                assert len(rows) == 3 and rows[2]["state"]=="unknown" and rows[0] == before[0]
                assert rows[1]['id'] == before[0]['id'] and rows[1]['evidence'] == 'recoveredUnknown'
                assert server.calls['interrupted'] == 1
                observations.append(dict(ready_ms=elapsed*1000, received=server.calls['interrupted'],rows=rows))
                g.process.terminate()
                assert g.process.wait(timeout=20) == 0
                g.stop()
            assert observations[0]['rows'] == observations[1]['rows']
            (out/'recovery.json').write_text(json.dumps(observations,indent=2)+'\n')
        finally:
            server.release.set()
            g.stop()
            g.signer.close()


writes = []
with http.server.ThreadingHTTPServer(('127.0.0.1',0),Mock) as server:
    server.calls = collections.Counter()
    server.effects = collections.Counter()
    server.retry = server.partial = server.filtered = False
    server.lock = threading.Lock()
    server.model_release = threading.Event()
    server.hold = False
    server.arrived = threading.Event()
    server.release = threading.Event()
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        run(False)
        run(True)
        disconnect()
        recovery()
    finally:
        server.shutdown()
summary = dict(write_us=writes, p99_us=sorted(writes)[math.ceil(.99*len(writes))-1],
               calls=server.calls, effects=server.effects)
(out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print(summary)
