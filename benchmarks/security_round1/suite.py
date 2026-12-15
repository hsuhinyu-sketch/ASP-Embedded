"""Local conformance fixtures. No external endpoints or persistent signing keys."""
import contextlib, gzip, http.client, http.server, json, os, shutil, subprocess, sys, tempfile, threading, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent
os.environ.setdefault('ASP_BENCH_OUT',str(ROOT/'results'))
os.environ['ASP_BENCH_BINARY']=str(ROOT/'bin/gateway')
sys.path.insert(0,'benchmarks')
import run
import mcp_remote_security as remote, mcp_wire_profile as wire, a2a_profile as agent, rag_profile as rag
OUT=run.OUT
agent.BINARY=wire.BINARY=rag.BINARY=run.BIN
PATH='/v1/chat/completions'
GUARD={'streaming':'Enabled','response':[{'regex':{'action':'reject','rules':[{'pattern':'QA_RESERVED'}]}}]}
ARGS=[dict(toolName='echo',requiredFields=['query'])]

def save(file,**row):
    with (OUT/(file+'.jsonl')).open('a') as f:
        run.emit(f,**row)

class Model(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args): pass
    def do_POST(self):
        s=self.server
        req=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        s.calls+=1
        s.seen.set()
        if not req['stream']:
            if s.delay: time.sleep(.2)
            data=json.dumps(dict(id='chatcmpl-test',object='chat.completion',created=1,model='local',
                choices=[dict(index=0,message=dict(role='assistant',content='local'),finish_reason='stop')])).encode()
            self.send_response(200)
            self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(200)
        self.send_header('Content-Type','text/event-stream')
        self.send_header('Transfer-Encoding','chunked')
        self.end_headers()
        for i,v in enumerate([*s.parts,None,'[DONE]']):
            if i: time.sleep(.12 if s.delay else .012)
            delta={} if v is None else dict(content=v)
            if not i: delta['role']='assistant'
            payload=v if v=='[DONE]' else json.dumps(dict(id='chatcmpl-test',object='chat.completion.chunk',
                created=1,model='local',choices=[dict(index=0,delta=delta,finish_reason='stop' if v is None else None)]))
            data=('data: '+payload+'\n\n').encode()
            self.wfile.write(b'%x\r\n'%len(data)+data+b'\r\n')
        self.wfile.write(b'0\r\n\r\n')

class Local(http.server.ThreadingHTTPServer):
    def handle_error(self,*args):
        if not isinstance(sys.exc_info()[1],ConnectionError): super().handle_error(*args)

@contextlib.contextmanager
def model():
    with tempfile.TemporaryDirectory() as tmp, Local(('127.0.0.1',0),Model) as s:
        s.calls,s.delay,s.parts,s.seen=0,False,['hello',' world'],threading.Event()
        t=threading.Thread(target=s.serve_forever,daemon=True)
        t.start()
        g=run.Gateway(run.BIN,Path(tmp),s.server_port,llm_only=True)
        try: yield g,json.loads(g.config.read_text()),s
        finally:
            g.stop()
            g.signer.close()
            s.shutdown()
            t.join()

def journal(g):
    return b''.join(p.read_bytes() for p in sorted((g.directory/'audit').glob('segment-*')))

@contextlib.contextmanager
def live(g,cfg,label,action=None,small=False):
    print(label,flush=True)
    d=g.directory/'audit'
    d.mkdir(mode=0o700)
    cfg['config'].update(workerThreads=4,securityAudit=dict(directory=str(d),
        maxSegmentBytes=1048576 if small else 16777216,maxSegments=2 if small else 16,retentionSeconds=3600))
    if action: cfg['aiSystems'][0]['security']['requiredAudit']=dict(actionTypes=[action])
    g.config.write_text(json.dumps(cfg))
    g.start()
    time.sleep(.25)
    try: yield
    finally:
        run.stop(g,label)
        with gzip.open(OUT/(label+'.audit.gz'),'wb',compresslevel=1) as f: f.write(journal(g))
        with gzip.open(OUT/(label+'.log.gz'),'wb',compresslevel=1) as f: f.write((g.directory/'gateway.log').read_bytes())

def post(g,body,port=None,path=PATH,token=None):
    c=http.client.HTTPConnection('127.0.0.1',port or g.model_port,timeout=8)
    try:
        c.request('POST',path,body if isinstance(body,bytes) else json.dumps(body),
                  {'Content-Type':'application/json','Authorization':'Bearer '+(token or g.token())})
        r=c.getresponse()
        return r.status,r.read().decode()
    finally: c.close()

@contextlib.contextmanager
def fixture(cls):
    c=cls()
    c.setUp()
    try: yield c
    finally:
        if isinstance(c,remote.RemoteSecurity): c.doCleanups()
        else: c.tearDown()

def record(g,label,i,negative,status,body,ok,rule=None,**extra):
    time.sleep(.05)
    save('l2',label=label,i=i,negative=negative,status=status,body=body,ok=ok,rule=rule,
         end=len(journal(g).splitlines()),**extra)

def l2():
    for x in map(json.loads,(ROOT/'fixtures.jsonl').read_text().splitlines()):
        k=x['case']
        for neg in [False,True]:
            label=k+('-neg' if neg else '-pos')
            tests=range(x['n'])
            if x['protocol'] in ['LLM','SSE']:
                stream=x['protocol']=='SSE'
                with model() as (g,cfg,s):
                    system=cfg['aiSystems'][0]
                    policy=system['security']['policies'][0]
                    if stream:
                        system['llm']['models'][0]['guardrails']=GUARD
                        s.parts=['x'*x['padding']+'QA_', 'RESERVED' if neg else 'ACCEPTED']
                    elif neg:
                        if x['deny']: policy.update(id=x['deny'],effect='deny')
                        else: policy.update(resourceId='other-model')
                    with live(g,cfg,label):
                        for i in tests:
                            before=s.calls
                            st,b=post(g,run.llm(stream=stream))
                            sent=s.calls-before
                            if stream:
                                ok=st==200 and sent==1 and (('guardrail_blocked' in b and '[DONE]' not in b) if neg else
                                    ('ACCEPTED' in b and '[DONE]' in b and 'guardrail_blocked' not in b))
                            else: ok=(st==403 and not sent) if neg else (st==200 and sent==1 and 'local' in b)
                            record(g,label,i,neg,st,b,ok,None if stream else (x['deny'] if neg else 'model'),dispatch=sent)
            elif x['protocol']=='MCP':
                with fixture(remote.RemoteSecurity) as c:
                    c.high_risk()
                    c.security['requiredToolArguments']=ARGS
                    c.authority.approved=not (neg and k=='approval')
                    with live(c.gateway,c.config,label):
                        for i in tests:
                            a,u,v,w=c.count(),c.calls('/approval'),c.calls('/issue'),len(c.server.consumed)
                            st,_,b=c.request(wire.message(arguments={} if neg and k=='field' else {'query':'ok'}))
                            counts=[c.count()-a,c.calls('/approval')-u,c.calls('/issue')-v,len(c.server.consumed)-w]
                            ok=(st==403 and counts==[0,int(k=='approval'),0,0]) if neg else (st==200 and any('result' in r for r in b) and counts==[1,2,1,1])
                            record(c.gateway,label,i,neg,st,b,ok,counts=counts)
            elif k=='artifact':
                if neg: continue
                with fixture(agent.A2A) as c:
                    policies=c.security['policies']
                    template=policies.pop()
                    for i in tests:
                        policies.append(dict(template,id=f'visible-{i}',resourceId=template['resourceId'].replace('task-1',f'task-{i+1}')))
                    with live(c.gateway,c.config,k):
                        for i in tests:
                            st,raw=c.rpc('message/send',{'message':c.message()})
                            b=json.loads(raw)
                            ids=[a['artifactId'] for a in b['result']['artifacts']]
                            for deny in [False,True]:
                                ok=st==200 and (x['filtered'] not in ids if deny else x['allowed'] in ids)
                                record(c.gateway,k,i,deny,st,b,ok,None if deny else f'visible-{i}')
            else:
                with fixture(rag.RagFixture) as c:
                    c.system['rag']['qdrant']['defaultChunkAccess']=dict(allowTenantAuthenticated=False,allowedUsers=x['filtered' if neg else 'allowed'])
                    with live(c.gateway,c.config,label):
                        c.seed()
                        for i in tests:
                            st,raw=c.query()
                            b=json.loads(raw)
                            ok=st==200 and (b.get('chunks')==[] if neg else 'visible knowledge' in str(b))
                            record(c.gateway,label,i,neg,st,b,ok,'knowledgeRetrieve')

if __name__=='__main__': l2()
