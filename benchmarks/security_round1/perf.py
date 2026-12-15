from suite import *
import socket

R4=ROOT/'bin/r4'

@contextlib.contextmanager
def process(kind,full):
    mcp=kind=='mcp'
    label=('full-' if full else 'r4-')+kind
    with tempfile.TemporaryDirectory() as tmp,(OUT/(label+'.log')).open('w') as log:
        d=Path(tmp)
        mock=subprocess.Popen([run.LOAD,'mock'],cwd=d,stdout=subprocess.PIPE,text=True)
        g=None
        try:
            up=int(mock.stdout.readline())
            g=run.Gateway(run.BIN if full else R4,d,up,mcp_only=mcp,llm_only=not mcp)
            cfg=json.loads(g.config.read_text())
            cfg['config']['workerThreads']=4
            system=cfg['aiSystems'][0]
            sec=system['security']
            port=g.port if mcp else g.model_port
            path='/mcp' if mcp else PATH
            if full:
                sec['requiredIdentity']=dict(user=True,tenant=True,agent=False)
                action='toolInvoke' if mcp else 'modelInvoke'
                sec['requiredAudit']=dict(actionTypes=[action])
                sec['policies'].extend(dict(id=f'qa-{i}',actionType=action,resourceId=f'other-{i}',enabled=True,effect='deny') for i in range(50))
                if mcp: sec['requiredToolArguments']=ARGS
                else: system['llm']['models'][0]['guardrails']=GUARD
                (d/'audit').mkdir(mode=0o700)
                cfg['config']['securityAudit']=dict(directory=str(d/'audit'),maxSegmentBytes=16777216,maxSegments=32,retentionSeconds=3600)
            g.config.write_text(json.dumps(cfg))
            g.role_ports.close()
            g.process=subprocess.Popen([g.binary,'--file',g.config],cwd=d,stdout=log,stderr=log,env=dict(os.environ,RUST_LOG='error'))
            for _ in range(400):
                if g.process.poll()!=None: raise RuntimeError(label)
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.1):break
                except OSError:time.sleep(.05)
            else: raise TimeoutError(label)
            time.sleep(.5)
            spec=dict(token=g.token(ttl_seconds=1200),url=f'http://127.0.0.1:{port}'+path,
                      body=run.llm(stream=kind=='sse'),marker='local' if kind=='llm' else 'hello')
            if mcp: spec.update(session=g.initialize(),body=dict(jsonrpc='2.0',id=1,method='tools/call',params=dict(name='echo',arguments={'query':'ok'})))
            yield g,mock,spec,f'http://127.0.0.1:{up}'+path
            run.stop(g,label)
            if full:
                with gzip.open(OUT/(label+'.audit.gz'),'wb',compresslevel=1) as f: f.write(journal(g))
        finally:
            if g:
                g.stop()
                g.signer.close()
            mock.terminate()
            mock.wait()

def perf(smoke=False):
    with gzip.open(OUT/'perf.jsonl.gz','wt') as f:
        for kind in ['llm','sse','mcp']:
            with process(kind,False) as base,process(kind,True) as secured:
                for c in [16,64]:
                    for rep in range(1 if smoke else 3):
                        for full in ([False,True] if (rep+(c==64))%2==0 else [True,False]):
                            for side in (['direct','asp'] if rep%2==0 else ['asp','direct']):
                                run.measure(f,*(secured if full else base),kind,'full' if full else 'r4',c,rep,side,smoke)
                            if not smoke:time.sleep(1)
if __name__=='__main__': perf('--smoke' in sys.argv)
