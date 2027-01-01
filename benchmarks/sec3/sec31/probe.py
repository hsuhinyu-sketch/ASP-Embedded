"""Compare synthetic SSE provider bytes, real HTTP client bytes and the opt-in V3 journal."""
import argparse
import base64
import hashlib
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
parser = argparse.ArgumentParser()
parser.add_argument('binary', type=Path)
parser.add_argument('output', type=Path)
parser.add_argument('--baseline', action='store_true')
args = parser.parse_args()
root = Path(__file__).resolve().parent
binary = args.binary.resolve()
args.output.mkdir()
cases = [json.loads(s) for s in (root/'fixtures/cases.jsonl').read_text().splitlines()]
assert len({case['name'] for case in cases}) == len(cases)
guard = {'streaming': 'Enabled', 'response': [{'regex': {'action': 'reject', 'rules': [{'pattern': 'QA_RESERVED'}]}}]}


def choice(part, pad):
    index, kind, text, *tool = part
    if kind == 'finish':
        return dict(index=index, delta={}, finish_reason=text)
    if kind == 'tool':
        delta = dict(tool_calls=[dict(index=tool[0], function=dict(arguments=text))])
    else:
        delta = {kind: 'a' * pad + text}
    return dict(index=index, delta=delta, finish_reason=None)


def events(case):
    for i, event in enumerate(case['events']):
        if event == 'done':
            yield '[DONE]'
            continue
        obj = dict(id='fixture', object='chat.completion.chunk', created=1, model='local', choices=[])
        if event == 'usage':
            obj['usage'] = dict(prompt_tokens=1, completion_tokens=2, total_tokens=3)
        elif event == 'annotation':
            obj['choices'] = [dict(index=0, delta={}, logprobs={'content':[{'token':'QA_RESERVED'}]})]
        else:
            parts = event if isinstance(event[0], list) else [event]
            obj['choices'] = [choice(part, 0 if i else case.get('padding', 0)) for part in parts]
        yield obj
    if 'done' not in case['events']:
        yield '[DONE]'


def encode(event, newline):
    text = event if isinstance(event, str) else json.dumps(event, ensure_ascii=False, separators=(',', ':'))
    return ('data: ' + text + newline * 2).encode()


def chunks(case, mode):
    rows = [encode(x, '\r\n' if mode == 'crlf' else '\n') for x in events(case)]
    if mode == 'joined':
        return [b''.join(rows)]
    if mode == 'crlf':
        return [part for row in rows for part in (row[:-1], row[-1:])]
    if mode == 'bytes':
        return [bytes([b]) for b in b''.join(rows)]
    return rows


class Provider(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        assert request['stream']
        parts, mode = self.server.payload
        self.server.calls += 1
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Transfer-Encoding', 'chunked')
        self.end_headers()
        try:
            for part in parts:
                self.wfile.write(b'%x\r\n' % len(part) + part + b'\r\n')
                if mode == 'crlf':
                    time.sleep(.005)
            self.wfile.write(b'0\r\n\r\n')
        except ConnectionError:
            self.close_connection = True


def request(g):
    c = http.client.HTTPConnection('127.0.0.1', g.model_port, timeout=10)
    try:
        body = dict(model='local', messages=[dict(role='user', content='hello')], stream=True)
        c.request('POST', '/v1/chat/completions', json.dumps(body),
                  {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + g.token()})
        r = c.getresponse()
        try:
            return r.status, r.read(), None
        except http.client.IncompleteRead as e:
            return r.status, e.partial, 'incomplete'
    finally:
        c.close()


def decoded(body):
    rows = []
    for event in body.decode().replace('\r\n','\n').split('\n\n'):
        parts = [line[5:].lstrip(' ') for line in event.splitlines() if line.startswith('data:')]
        if parts:
            text = '\n'.join(parts)
            rows.append(text if text == '[DONE]' else json.loads(text))
    return rows


def run(g, server, ledger, out):
    cfg = json.loads(g.config.read_text())
    cfg['aiSystems'][0]['llm']['models'][0]['guardrails'] = guard
    g.config.write_text(json.dumps(cfg))
    os.environ.pop('ASP_EXECUTION_JOURNAL', None)
    os.environ['ASP_EXECUTION_JOURNAL_V3'] = str(ledger)
    g.start()
    jobs = []
    for case in cases:
        for mode in ('event','joined','crlf','bytes'):
            if mode == 'bytes' and case['name'] not in ('single-safe','multi-utf8','interleaved-choices'):
                continue
            parts = chunks(case, mode)
            server.payload = parts, mode
            before = server.calls
            status, body, error = request(g)
            rows = decoded(body)
            blocked = [i for i, x in enumerate(rows) if isinstance(x, dict)
                       and x.get('error', {}).get('code') == 'guardrail_intervention']
            allowed = list(events(case)) if case['expect'] == 'pass' else []
            if case['expect'] == 'partial':
                allowed = list(events(case))[:1]
            ok = status == 200 and not error and server.calls == before + 1
            if case['expect'] == 'pass':
                ok = ok and rows == allowed
            else:
                ok = ok and blocked == [len(allowed)] and rows[:-1] == allowed and rows and len(rows) == len(allowed)+1
            row = dict(name=case['name'], mode=mode, expect=case['expect'], status=status, error=error,
                       dispatched=server.calls-before, provider=base64.b64encode(b''.join(parts)).decode(),
                       client=base64.b64encode(body).decode(), frames=rows, blocked=bool(blocked), ok=bool(ok))
            jobs.append(row)
            print(json.dumps(row,ensure_ascii=False),file=out,flush=True)
    g.process.terminate()
    assert g.process.wait(timeout=15) == 0
    assert 'panicked at' not in (g.directory / 'gateway.log').read_text()
    (args.output/'ledger.jsonl').write_bytes(ledger.read_bytes())
    return jobs


with tempfile.TemporaryDirectory() as tmp, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Provider) as s:
    s.calls = 0
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    g = Gateway(binary, Path(tmp), s.server_port, llm_only=True)
    try:
        with (args.output/'cases.jsonl').open('x') as f:
            jobs = run(g,s,Path(tmp)/'events',f)
    finally:
        g.stop()
        g.signer.close()
        s.shutdown()
        t.join()
with binary.open('rb') as f:
    sha = hashlib.file_digest(f, 'sha256').hexdigest()
mismatches = [(r['name'],r['mode']) for r in jobs if not r['ok']]
summary = dict(binary=sha, cases=len(jobs), mismatches=mismatches)
(args.output/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
print(len(jobs),len(mismatches),flush=True)
if not args.baseline:
    assert not mismatches,mismatches
