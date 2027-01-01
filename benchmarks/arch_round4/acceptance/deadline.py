"""Independent dual observation of the gateway's shutdown and the HTTP client."""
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
from gateway_faults import Gateway

assert __debug__
binary, output = map(Path, sys.argv[1:])
os.environ['CONNECTION_TERMINATION_DEADLINE'] = '500ms'


class Model(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers['Content-Length']))
        self.server.received += 1
        self.server.arrived.set()
        if self.server.release.wait(8) and self.server.normal:
            body = json.dumps(dict(id='local', object='chat.completion', model='local', created=1,
                choices=[dict(index=0, finish_reason='stop', message=dict(role='assistant',content='LOCAL_SUCCESS'))])).encode()
            self.send_response(200)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers()
            self.wfile.write(body)


def trial(s, i, normal):
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        journal = directory/'ledger'
        os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(journal)
        s.arrived, s.release, s.normal, s.received = threading.Event(), threading.Event(), normal, 0
        g = Gateway(binary.resolve(), directory, s.server_port, llm_only=True)
        c = http.client.HTTPConnection('127.0.0.1', g.model_port, timeout=5)
        try:
            g.start()
            c.request('POST','/v1/chat/completions',json.dumps(dict(model='local',messages=[
                dict(role='user',content='hello')])), {'Content-Type':'application/json','Authorization':'Bearer '+g.token()})
            assert s.arrived.wait(4)
            before = list(map(json.loads,journal.read_text().splitlines()))
            assert len(before)==2 and before[1]['kind']=='intent'
            start = time.monotonic()
            g.process.terminate()
            if normal:
                time.sleep(.1)
                s.release.set()
            status, size, success, err = None, None, False, None
            try:
                resp = c.getresponse()
                status = resp.status
                data = resp.read()
                size = len(data)
                success = b'LOCAL_SUCCESS' in data
            except (http.client.HTTPException,OSError) as ex:
                err = type(ex).__name__
            code = g.process.wait(timeout=5)
            elapsed = time.monotonic()-start
            s.release.set()
            log = (directory/'gateway.log').read_text()
            raw = journal.read_bytes()
            g.stop()
            g.start()
            g.process.terminate()
            assert g.process.wait(timeout=5)==0
            after = journal.read_bytes()
            assert after.startswith(raw)
            records = list(map(json.loads,after.splitlines()))
            assert len(records)==4 and records[:2]==before
            end, = [x for x in records if x['kind']=='end']
            delivery, = [x for x in records if x['kind']=='delivery']
            assert end['id']==before[1]['id'] and delivery['requestId']==before[1]['requestId']
            return dict(i=i, normal=normal, received=s.received, code=code, elapsed=elapsed,
                timeout='drain duration expired' in log, panic='panicked at' in log,
                status=status, size=size, success=success, error=err, beforeRestart=len(raw.splitlines()),
                records=records, state=delivery['state'], evidence=end['evidence'])
        finally:
            s.release.set()
            c.close()
            g.stop()
            g.signer.close()


with http.server.ThreadingHTTPServer(('127.0.0.1',0),Model) as server, output.open('x') as dest:
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        counts = collections.Counter()
        for i in range(40):
            row = trial(server,i,i%5==0)
            print(json.dumps(row),file=dest,flush=True)
            counts[row['normal'],row['status'],row['state'],row['evidence']]+=1
        print(counts)
    finally:
        server.shutdown()
