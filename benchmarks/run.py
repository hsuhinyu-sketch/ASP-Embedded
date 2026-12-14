"""Linux loopback harness. Run from repository root."""
import contextlib, gzip, http.client, json, os, socket, subprocess, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, 'tests/protocol')
from gateway_faults import Gateway

OUT = Path(os.environ.get('ASP_BENCH_OUT','benchmarks/round2/results'))
OUT.mkdir(exist_ok=True,parents=True)
BIN = Path(os.environ.get('ASP_BENCH_BINARY','target/round2-fat/release/ai-security-platform')).resolve()
LOAD = Path('benchmarks/target/release/asp-load').resolve()
CLOCK = os.sysconf('SC_CLK_TCK')
now = time.monotonic

def emit(f, **data):
    print(json.dumps(data, separators=(',', ':')), file=f, flush=True)

def stat(p):
    root = Path('/proc') / str(p.pid)
    fields = (root/'stat').read_text().split()
    return dict(rss=int((root/'statm').read_text().split()[1])*os.sysconf('SC_PAGE_SIZE'),
                cpu=sum(map(int,fields[13:15]))/CLOCK, fd=len(list((root/'fd').iterdir())))

def llm(model='local',stream=False):
    return dict(model=model,messages=[dict(role='user',content='hello')],stream=stream)

@contextlib.contextmanager
def setup(label, mode='enforce', kind='llm', *, workers=4):
    """Each scenario owns an ephemeral signer, mock, configuration and gateway."""
    if kind=='sessions':
        kind='mcp'
    with tempfile.TemporaryDirectory(dir=OUT.resolve()) as tmp, (OUT/(label+'.log')).open('w') as log:
        d=Path(tmp)
        mock=subprocess.Popen([LOAD,'mock'],cwd=d,stdout=subprocess.PIPE,text=True)
        g=None
        try:
            up=int(mock.stdout.readline())
            g=Gateway(BIN,d,up,mcp_only=kind=='mcp',llm_only=kind!='mcp')
            cfg=json.loads(g.config.read_text())
            cfg['config']['workerThreads']=workers
            system=cfg['aiSystems'][0]
            sec=system['security']
            sec['mode']=mode
            port=g.port if kind in ('mcp','rag','a2a') else g.model_port
            token=g.token(ttl_seconds=1200)
            path='/v1/chat/completions'
            body=llm(stream=kind=='sse')
            marker='hello' if kind=='sse' else 'local'
            base=f'http://127.0.0.1:{up}'
            if kind in ('a2a','rag'):
                auth=system.pop('llm')['policies']['jwtAuth']
                actions=['agentInvoke','agentTaskOperation'] if kind=='a2a' else ['knowledgeIngest','knowledgeRetrieve','contextAssemble']
                sec['policies']=[dict(id=a,actionType=a,enabled=True,effect='allow',tenantId='tenant-a') for a in actions]
                sec['requiredIdentity']=dict(user=True,tenant=True,agent=False)
                if kind=='a2a':
                    system['a2a']=dict(port=port,backend=dict(host=f'127.0.0.1:{up}'))
                    cfg['policies']=[dict(name=dict(name='jwt',namespace='internal'),target=dict(route=dict(name='ai-system:fault-acceptance:a2a:request',namespace='internal')),policy=dict(jwtAuth=auth))]
                    path='/agent'
                    body=dict(jsonrpc='2.0',id=1,method='message/send',params=dict(message=dict(kind='message',role='user',messageId='message',parts=[dict(kind='text',text='hello')])))
                    marker='hello'
                else:
                    system['rag']=dict(port=port,qdrant=dict(endpoint=base,collection='docs',quarantineCollection='quarantine',defaultChunkAccess=dict(allowTenantAuthenticated=True)),embedding=dict(endpoint=base+'/embeddings',model='local'),authentication=auth)
                    path='/v1/rag/query'
                    body=dict(corpusId='docs',query='question',limit=4)
                    marker='chunks'
            if label=='sessions':
                cfg['config']['mcp']={'sessionTtl':'2s'}
                sec['mcpSessions']=dict(maxSessions=4,maxSessionSeconds=3,reauthorizeSeconds=1)
            if kind=='content':
                system['llm']['models'][0]['guardrails']={'request':[{'regex':{'action':'reject','rules':[{'pattern':'BENCHMARK_RESERVED'}]}}]}
            if kind=='mcp':
                path='/mcp'
                body=dict(jsonrpc='2.0',id=1,method='tools/call',params=dict(name='echo',arguments={}))
                marker='hello'
            if kind in ('fault','eviction'):
                models=system['llm']
                models['models'].append(dict(name='cloud',provider='openAI',params=dict(baseUrl=base+'/v1')))
                if kind=='eviction':
                    models['models'][-1]['health']=dict(eviction=dict(consecutiveFailures=1,duration='50ms',restoreHealth=1.0))
                models['virtualModels']=[dict(name='pool',routing=dict(failover=dict(targets=[dict(model=m,priority=i) for i,m in enumerate(['cloud','local'])])))]
                cfg['policies']=[dict(name=dict(name='retry',namespace='internal'),target=dict(route=dict(name='ai-system:fault-acceptance:llm:request',namespace='internal')),policy=dict(retry=dict(attempts=2,codes=[503])))]
            if kind=='pressure':
                (d/'audit').mkdir(mode=0o700)
                cfg['config']['securityAudit']=dict(directory=str(d/'audit'))
                sec['requiredAudit']=dict(actionTypes=['modelInvoke'])
            if kind in ('policy','capacity'):
                (d/'audit').mkdir(mode=0o700)
                cfg['config']['securityAudit']=dict(directory=str(d/'audit'),maxSegmentBytes=1048576,maxSegments=2,retentionSeconds=3600)
                if label=='drain':
                    cfg['config']['securityAudit']=dict(directory=str(d/'audit'))
                if kind=='policy':
                    sec['policies'].extend(dict(id=f'fixture-deny-{i}',actionType='modelInvoke',userId=f'fixture-{i}',enabled=True,effect='deny') for i in range(50))
                else:
                    sec['requiredAudit']=dict(actionTypes=['modelInvoke'])
            g.config.write_text(json.dumps(cfg))
            g.role_ports.close()
            g.process=subprocess.Popen([BIN,'--file',g.config],cwd=d,stdout=log,stderr=log,env=dict(os.environ,RUST_LOG=os.environ.get('ASP_BENCH_LOG','error,ai_security_platform_runtime::security_events::group_commit=info')))
            for _ in range(400):
                if g.process.poll()!=None: raise RuntimeError((OUT/(label+'.log')).read_text()[-1500:])
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.1):break
                except OSError:time.sleep(.05)
            else:raise TimeoutError(label)
            time.sleep(.5)
            spec=dict(token=token,body=body,url=f'http://127.0.0.1:{port}'+path,marker=marker)
            if kind=='rag':
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
                conn.request('POST',path,json.dumps(body),{'Authorization':'Bearer '+token,'Content-Type':'application/json'})
                res=conn.getresponse()
                raw=res.read()
                assert res.status==200,(res.status,raw[:500])
                conn.close()
            if kind=='mcp' and label!='sessions':spec['session']=g.initialize()
            yield g,mock,spec,base+path
        finally:
            if g:
                g.role_ports.close()
                if g.process and g.process.poll()==None:
                    g.process.terminate()
                    try:g.process.wait(10)
                    except subprocess.TimeoutExpired:g.process.kill();g.process.wait()
                g.signer.close()
            mock.terminate()
            mock.wait()

def soak():
    with setup('soak') as (g,m,spec,_), (OUT/'soak.jsonl').open('w') as f, (OUT/'counts.jsonl').open('w') as counts:
        emit(f,t=-1,**stat(g.process))
        t=now()
        with subprocess.Popen([LOAD],stdin=subprocess.PIPE,stdout=counts,text=True) as client:
            client.stdin.write(json.dumps(dict(spec,c=32,duration=300)))
            client.stdin.close()
            while client.poll()==None:
                emit(f,t=now()-t,**stat(g.process))
                time.sleep(1)
            assert client.returncode==0
        time.sleep(3)
        emit(f,t=now()-t,**stat(g.process))



def micro():
    with tempfile.TemporaryDirectory(dir=OUT.resolve()) as tmp, (OUT/'micro.jsonl').open('w') as f:
        d=Path(tmp)
        g=Gateway(BIN,d,1,llm_only=True)
        try:
            (d/'audit').mkdir(mode=0o700)
            keys=json.loads(g.config.read_text())['aiSystems'][0]['llm']['policies']['jwtAuth']['jwks']
            subprocess.run([os.getenv('ASP_BENCH_MICRO','benchmarks/round2/bin/micro')],input=json.dumps(dict(keys=keys,token=g.token(),dir=str(d/'audit'))),text=True,stdout=f,check=True)
        finally:
            g.role_ports.close()
            g.signer.close()

def measure(f,g,m,spec,direct,kind,mode,c,rep,side,smoke):
    # Compare server processes only. The client records tick boundaries around
    # each phase while the parent samples the same PID for RSS and FD counts.
    p=m if side=='direct' else g.process
    v=dict(spec,pid=p.pid,c=c,warm=2 if smoke else max(3,256//c),samples=3 if smoke else 3072//c)
    if side=='direct':
        v['url']=direct
        if kind=='rag':
            base=direct.split('/v1/')[0]
            path,query=json.loads((g.directory/'query.json').read_text())
            v.update(url=base+'/embeddings',body=json.loads((g.directory/'embed.json').read_text()),query_url=base+path,query=query,marker='points')
    with subprocess.Popen([LOAD],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as proc:
        proc.stdin.write(json.dumps(v))
        proc.stdin.close()
        warm=proc.stdout.readline()
        t=now()
        resources=[(0,stat(p))]
        import select
        while not select.select([proc.stdout],[],[],.01)[0]:
            resources.append((now()-t,stat(p)))
        resources.append((now()-t,stat(p)))
        sample=json.loads(proc.stdout.readline())
        assert proc.wait()==0
    ok=sum(r[3] for r in sample['rows'])
    print(kind,mode,c,rep,side,ok,len(sample['rows']),round(sample['seconds'],4),flush=True)
    emit(f,hz=CLOCK,kind=kind,mode=mode,c=c,rep=rep,side=side,warm=json.loads(warm),resources=resources,**sample)

def e2e(smoke=False):
    with gzip.open(OUT/('smoke.gz' if smoke else 'e2e.jsonl.gz'),'wt') as f:
        for kind in ['llm','sse','mcp','a2a','rag']:
            for mode in (['audit','shadow','enforce'] if kind=='llm' and not smoke else ['enforce']):
                with setup(kind+mode,mode,kind) as (g,m,spec,direct):
                    for c in ([1,16,64,256] if kind=='llm' and not smoke else [1 if smoke else 16]):
                        for rep in range(1 if smoke else 3):
                            for side in (['direct','asp'] if rep%2==0 else ['asp','direct']):
                                measure(f,g,m,spec,direct,kind,mode,c,rep,side,smoke)

def post(conn,body,token):
    t=now()
    conn.request('POST','/v1/chat/completions',json.dumps(body),{'Authorization':'Bearer '+token,'Content-Type':'application/json'})
    r=conn.getresponse()
    raw=r.read()
    ms=(now()-t)*1000
    try:content=json.loads(raw)['choices'][0]['message']['content']
    except (ValueError,KeyError,IndexError,TypeError):content=None
    return dict(status=r.status,content=content,ms=ms)

def checks(kind,mode='enforce'):
    label=kind+mode
    with setup(label,mode,kind) as (g,m,spec,_), (OUT/(label+'.jsonl')).open('w') as f:
        conn=http.client.HTTPConnection('127.0.0.1',g.model_port,timeout=5)
        if kind in ('fault','eviction'):
            flag=g.directory/'fault'
            for i in range(110):
                for phase in ['before','503','recovery']:
                    if phase=='503':flag.touch()
                    if phase=='recovery':
                        flag.unlink()
                        if kind=='eviction':time.sleep(.1)
                    try:reply=post(conn,llm('pool'),spec['token'])
                    except (OSError,http.client.HTTPException) as e:
                        conn.close()
                        reply=dict(status=0,error=type(e).__name__)
                    emit(f,phase=phase,i=i,**reply,**stat(g.process))
        if kind=='policy':
            for i in range(50):
                for user in [f'alice-{i}',f'fixture-{i}']:
                    emit(f,i=i,user=user,**post(conn,llm(),g.token(user=user)))
        if kind=='content':
            for i in range(50):
                for text in ['hello','BENCHMARK_RESERVED']:
                    body=llm()
                    body['messages'][0]['content']=text+' '+str(i)
                    emit(f,i=i,text=text,**post(conn,body,spec['token']))
        if kind=='capacity':
            token=g.token(user='bench-'+'x'*3000)
            for i in range(500):
                emit(f,i=i,**post(conn,llm(),token))
        conn.close()
        time.sleep(1)
        emit(f,end=True,**stat(g.process))
        if kind in ('policy','capacity'):
            stop(g,label)
            with gzip.open(OUT/(label+'-journal.jsonl.gz'),'wb') as out:
                for path in sorted((g.directory/'audit').glob('segment-*')):
                    out.write(path.read_bytes())

def protected():
    import mcp_remote_security as remote
    import mcp_wire_profile as wire
    wire.BINARY=BIN
    case=remote.RemoteSecurity()
    try:
        case.setUp()
        case.high_risk()
        case.start()
        with (OUT/'protected.jsonl').open('w') as f:
            for rep in range(3):
                for i in range(-10,100):
                    t=now()
                    reply=case.request()
                    ms=(now()-t)*1000
                    ok=reply[0]==200 and any('result' in v for v in reply[2])
                    emit(f,rep=rep,i=i,ok=ok,ms=ms,status=reply[0],consumed=len(case.server.consumed),**stat(case.gateway.process))
            emit(f,issued=case.calls('/issue'),approved=case.calls('/approval'),consumed=len(case.server.consumed))

    finally:
        case.doCleanups()



def sessions():
    with setup('sessions',kind='sessions') as (g,m,spec,_), (OUT/'sessions.jsonl').open('w') as f:
        start=now()
        for batch in range(24):
            for i in range(4):
                try:
                    g.initialize()
                    ok=True
                except AssertionError:
                    ok=False
                emit(f,batch=batch,i=i,ok=ok,t=now()-start,**stat(g.process))
            time.sleep(3.1)
        emit(f,end=True,t=now()-start,**stat(g.process))


def stop(g,label):
    """Snapshot durable state only after a successful graceful termination."""
    start=now()
    g.process.terminate()
    code=g.process.wait(timeout=30)
    with (OUT/'shutdown.jsonl').open('a') as f:
        emit(f,label=label,code=code,seconds=now()-start)
    if code!=0:
        raise RuntimeError((label,code))

def pressure():
    with setup('pressure',kind='pressure') as (g,m,spec,direct), gzip.open(OUT/'pressure.jsonl.gz','wt') as f:
        for c in ([256] if os.environ.get('ASP_BENCH_TIMING') else [16,64,256]):
            for rep in range(3):
                v=dict(spec,pid=g.process.pid,c=c,warm=1,samples=512//c)
                d=dict(v,pid=m.pid,url=direct)
                def call(payload):
                    raw=subprocess.check_output([LOAD],input=json.dumps(payload),text=True,timeout=60)
                    warm,formal=map(json.loads,raw.splitlines())
                    return dict(warm=warm,**formal)
                if rep%2==0:
                    baseline=call(d)
                sample=call(v)
                if rep%2:
                    baseline=call(d)
                emit(f,c=c,rep=rep,direct=baseline,process=stat(g.process),**sample)
        stop(g,'pressure')
        with gzip.open(OUT/'pressure-journal.jsonl.gz','wb') as out:
            for path in sorted((g.directory/'audit').glob('segment-*')):
                out.write(path.read_bytes())

def drain():
    # A very small queue stresses ordinary (unacknowledged) callbacks. End the
    # process immediately after the client finishes, before collecting segments.
    with setup('drain',kind='policy') as (g,m,spec,direct):
        v=dict(spec,pid=g.process.pid,c=32,warm=1,samples=32)
        raw=subprocess.check_output([LOAD],input=json.dumps(v),text=True,timeout=60)
        stop(g,'drain')
        (OUT/'drain.jsonl').write_text(raw)
        with gzip.open(OUT/'drain-journal.jsonl.gz','wb') as out:
            for path in sorted((g.directory/'audit').glob('segment-*')):
                out.write(path.read_bytes())

if __name__ == '__main__':
    import argparse
    tasks = {'drain':drain,'pressure':pressure,'smoke': lambda: e2e(True), 'e2e': e2e, 'soak': soak,
             'protected': protected, 'micro': micro, 'sessions': sessions}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('steps', nargs='+', choices=[*tasks, 'policy', 'content',
                                                    'eviction', 'fault', 'capacity'])
    for step in parser.parse_args().steps:
        if step in tasks:
            tasks[step]()
        elif step in ('policy', 'content'):
            for mode in ['audit', 'shadow', 'enforce']:
                checks(step, mode)
        else:
            checks(step)
