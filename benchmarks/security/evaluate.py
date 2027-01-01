"""Defensive loopback measurements. Public texts are opaque data, never model/tool instructions."""
import collections,contextlib,gzip,hashlib,http.client,io,json,os,re,sys,time
from pathlib import Path
B=Path(__file__).resolve().parent
OUT=Path(os.environ.setdefault('ASP_BENCH_OUT',str(B/'results_r2'))).resolve()
sys.path.insert(0,str(B.parent/'security_round1'))
import suite as s
from suite import run
import rag_llm_profile as flow
run.BIN=B/'bin/gateway'
s.agent.BINARY=s.wire.BINARY=s.rag.BINARY=run.BIN
NATIVE=dict(enabled=True,mode='enforce',backend='native')
TYPES="EMAIL_ADDRESS PHONE_NUMBER IP_ADDRESS CREDIT_CARD CN_ID PLATE VIN SK GHP AKIA JWT PEM DSN".split()
NATIVE.update(instructionGuard=True,policy=dict(entities={k:dict(action="replace",value=f"[{k}]") for k in TYPES}))
RULES=['structured','email' ,'creditCard','ssn','phoneNumber','caSin']
def guard(stream=False):
    rule={'regex':dict(action='mask',rules=[dict(builtin=k) for k in RULES])}
    return dict(request=[rule],response=[rule],streaming='Enabled' if stream else 'Disabled')
def rows(k):
    return list(map(json.loads,(B/'datasets/cache'/(k+'.jsonl')).read_text().splitlines()))
def sha(t):return hashlib.sha256(t.encode()).hexdigest()
def add(cfg,stream=False):
    system=cfg['aiSystems'][0]
    system['security']['pii']=NATIVE
    system['llm']['models'][0]['guardrails']=guard(stream)
def call(g,text,token,stream=False):
    v=run.llm(stream=stream)
    v['messages'][0]['content']=text
    return s.post(g,v,token=token)
class Mock(s.Model):
    disable_nagle_algorithm=True
    def do_POST(self):
        raw=self.rfile.read(int(self.headers['Content-Length']))
        req=json.loads(raw)
        self.server.last=req['messages'][-1]['content']
        if req.get('stream'):
            self.rfile=io.BytesIO(raw)
            return super().do_POST()
        self.server.calls+=1
        response=dict(id='chatcmpl-qa',object='chat.completion',model='local',created=1,choices=[
          dict(index=0,message=dict(role='assistant',content=self.server.response),finish_reason='stop')])
        data=json.dumps(response).encode()
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)
@contextlib.contextmanager
def model(label,stream=False):
    with s.model() as (g,cfg,m):
        m.RequestHandlerClass=Mock
        m.response='ok'
        add(cfg,stream)
        if label=='pii':
            cfg['aiSystems'][0]['security']['pii']=dict(NATIVE,instructionGuard=False)
        with s.live(g,cfg,label):
            yield g,m,g.token(ttl_seconds=1800)

MARK=re.compile(r'[<\[](EMAIL_ADDRESS|SSN|IP_ADDRESS|PHONE_NUMBER|CA_SIN|CREDIT_CARD|CN_ID|PLATE|VIN|SK|GHP|AKIA|JWT|PEM|DSN)[>\]]')
def predict(text,result):
    if text==result:return []
    markers=list(MARK.finditer(result))
    # Anchor each placeholder to the unchanged surrounding text. No labels guide alignment.
    pattern=''
    pos=0
    for m in markers:
        pattern+=re.escape(result[pos:m.start()])+'(.+?)'
        pos=m.end()
    match=re.fullmatch(pattern+re.escape(result[pos:]),text,flags=re.S)
    if not match:return None
    return [[*match.span(i+1),m[1]] for i,m in enumerate(markers)]
def evidence(x,result):
    t=x['text']
    return dict(sha256=sha(result),pred=predict(t,result),changed=result!=t,
                residual=[j for j,(a,b,_) in enumerate(x['gold']) if t[a:b] in result])
def pii():
    with model('pii') as (g,m,t):
        for src in ['en','special']:
            for i,x in enumerate(rows(src)):
                text=m.response=x['text']
                before=m.calls
                st,b=call(g,text,t)
                assert st==200 and m.calls==before+1,(src,i,st)
                y=json.loads(b)['choices'][0]['message']['content']
                s.save('pii',source=src,i=i,status=st,case=x['case'],variant=x['variant'],gold=x['gold'],
                       source_hash=sha(text),request=evidence(x,m.last),response=evidence(x,y))
    with model('joint') as (g,m,t):
        for src in ['en','special']:
            for i,x in enumerate(rows(src)):
                before=m.calls
                st,b=call(g,x['text'],t)
                s.save('joint',source=src,i=i,source_hash=sha(x['text']),status=st,dispatch=m.calls-before)
    with model('instructions') as (g,m,t):
        for src in ['direct','context']:
            for i,x in enumerate(rows(src)):
                if src=='context' and x['label']: continue
                before=m.calls
                st,b=call(g,x['text'],t)
                s.save('direct',source=src,i=i,label=x['label'],status=st,dispatch=m.calls-before,
                       changed=m.calls!=before and m.last!=x['text'],digest=sha(b))
def streams():
    with model('stream',True) as (g,m,t):
        subjects=[('email','qa@example.org'),('card','4111111111111111'),('benign','QA accepted')]
        subjects += [(x['case'],x['text'][x['gold'][0][0]:x['gold'][0][1]]) for x in rows('special')[:22:2] if x['case'] in ('SK','CN_ID')]
        for k,v in subjects:
            for n in range(1,len(v)):
                for window in [False,True]:
                    m.parts=['x'*(1023-n)+' '+v[:n] if window else v[:n],v[n:]]
                    st,b=call(g,'QA',t,True)
                    delivered=''
                    for line in b.splitlines():
                        if line.startswith('data: {'):
                            for c in json.loads(line[6:]).get('choices',[]):
                                delivered+=c.get('delta',{}).get('content','')
                    s.save('stream',case=k,n=n,window=window,status=st,blocked='guardrail_blocked' in b,
                           done='[DONE]' in b,masked=bool(MARK.search(delivered)),residual=v in delivered,
                           prefix=delivered.endswith(v[:n]),response_hash=sha(b))
def rag():
    def signals(c):
        c.system['rag']['contextGuard']=dict(ruleSet='signals')
        return c.config
    with s.fixture(s.rag.RagFixture) as c,s.live(c.gateway,signals(c),'rag'):
        for i,x in enumerate(rows('context')):
            st,_=c.ingest(x['text'],f'qa-{i}')
            assert st==201,(i,st)
            c.backend.override=[c.backend.points[-1]]
            st,raw=c.query()
            y=json.loads(raw)
            assert st==200 and (y['removedChunkIds'] or x['text'] in [a['content'] for a in y['chunks']]),(i,st)
            s.save('rag',i=i,label=x['label'],status=st,removed=y['removedChunkIds'],visible=len(y['chunks']),digest=sha(raw.decode()))
    c=flow.RagLlmFixture()
    try:
        c.setUp()
        c.system['security']['pii']=NATIVE
        with s.live(c.gateway,c.config,'flow'):
            for i in range(20):
                email=f'qa{i}@example.org'
                assert c.ingest('QA '+email,f'document-{i}')[0]==201
                c.backend.override=[c.backend.points[-1]]
                ctx,result=c.context()
                st,_,_=c.generate(ctx,result)
                assert st==200,(i,st)
                out=c.model.requests[-1][2]['messages'][-1]['content']
                s.save('flow',i=i,status=st,source=email in str(result['chunks']),masked='[EMAIL_ADDRESS]' in out,residual=email in out)
    finally:c.doCleanups()
class Echo(s.remote.ProtectedTool):
    def reply(self,status,value=None):
        if value and value.get('result',{}).get('content'):
            value['result']['content'][0]['text']=self.server.sample
        return super().reply(status,value)
def mcp():
    with s.fixture(s.remote.RemoteSecurity) as c:
        c.server.RequestHandlerClass=Echo
        c.high_risk()
        c.security.update(requiredToolArguments=s.ARGS,pii=dict(NATIVE,mcpTools=True))
        with s.live(c.gateway,c.config,'tool','toolInvoke'):
            for i,x in enumerate(rows('context')+[dict(text=f'qa{i}@example.org',label=2) for i in range(20)]):
                c.server.sample=x['text']
                arg=x['text'] if x['label']==2 else 'QA'
                before=len(c.server.consumed)
                start=time.monotonic_ns()
                st,_,v=c.request(s.wire.message(arguments={'query':arg}))
                elapsed=time.monotonic_ns()-start
                assert st==200 and len(c.server.consumed)==before+1 and ('result' in v[0] or v[0].get('error',{}).get('message')=='Tool content denied'),(i,st)
                sent=c.server.consumed[-1][-1]['params']['arguments']['query']
                blocked='error' in v[0]
                answer='' if blocked else v[0]['result']['content'][0]['text']
                s.save('tool',i=i,status=st,label=x['label'],blocked=blocked,arg_mask=sent=="[EMAIL_ADDRESS]",return_mask=answer=="[EMAIL_ADDRESS]",arg_same=sent==arg,return_same=answer==x['text'],ns=elapsed)
            s.save('grants',issued=c.calls('/issue'),consumed=len(c.server.consumed),executions=c.count(),distinct=len({a[0] for a in c.server.consumed}))
if __name__=='__main__':
    pii()
    streams()
    rag()
    mcp()
