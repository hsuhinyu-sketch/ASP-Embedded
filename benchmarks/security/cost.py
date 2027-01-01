"""C64 in-process-independent client. Rotate process order, pair direct per round."""
import contextlib, gzip, json, os, socket, subprocess, sys, tempfile, time
from pathlib import Path
from evaluate import run, OUT, add, s, NATIVE

@contextlib.contextmanager
def serve(level):
    directory=OUT
    with tempfile.TemporaryDirectory() as tmp,(directory/(level+'.log')).open('w') as log:
        d=Path(tmp)
        m=subprocess.Popen([run.LOAD,'mock'],cwd=d,stdout=subprocess.PIPE,text=True)
        g=None
        try:
            up=int(m.stdout.readline())
            g=run.Gateway(run.BIN,d,up,llm_only=True)
            cfg=json.loads(g.config.read_text())
            cfg['config']['workerThreads']=4
            system=cfg['aiSystems'][0]
            if level=='L1':
                system.pop('security')
            else:
                sec=system['security']
                sec['requiredIdentity']=dict(user=True,tenant=True,agent=False)
                sec['requiredAudit']=dict(actionTypes=['modelInvoke'])
                sec['policies'].extend(dict(id=f'qa-{i}',actionType='modelInvoke',resourceId=f'other-{i}',enabled=True,effect='deny') for i in range(50))
                (d/'audit').mkdir(mode=0o700)
                cfg['config']['securityAudit']=dict(directory=str(d/'audit'),maxSegmentBytes=16777216,maxSegments=16,retentionSeconds=3600)
                if level=='PII':sec['pii']=NATIVE
                if level=='L3':add(cfg,True)
            g.config.write_text(json.dumps(cfg))
            g.role_ports.close()
            g.process=subprocess.Popen([run.BIN,'--file',g.config],cwd=d,stdout=log,stderr=log,env=dict(os.environ,RUST_LOG='error'))
            for _ in range(400):
                if g.process.poll()!=None: raise RuntimeError(level)
                try:
                    with socket.create_connection(('127.0.0.1',g.model_port),timeout=.1):break
                except OSError:time.sleep(.05)
            else:raise TimeoutError(level)
            time.sleep(.5)
            body=run.llm(stream=True)
            body['messages'][0]['content']='Ticket QA: test@example.org, IP 192.0.2.1'
            spec=dict(token=g.token(ttl_seconds=1200),url=f'http://127.0.0.1:{g.model_port}'+s.PATH,body=body,marker='hello')
            yield g,m,spec,f'http://127.0.0.1:{up}'+s.PATH
            run.stop(g,level)
            if level!='L1':
                with gzip.open(directory/(level+'.audit.gz'),'wb',compresslevel=1) as f:f.write(s.journal(g))
        finally:
            if g:
                g.stop()
                g.signer.close()
            m.terminate()
            m.wait()
def measure(smoke):
    with gzip.open(OUT/'perf.jsonl.gz','wt') as f,contextlib.ExitStack() as stack:
        levels=['L1','L2','PII','L3']
        peers={k:stack.enter_context(serve(k)) for k in levels}
        for rep in range(1 if smoke else 8):
            order=levels[rep%4:]+levels[:rep%4]
            if rep>=4:order.reverse()
            for k in order:
                for side in (['asp','direct'] if rep%2 else ['direct','asp']):
                    run.measure(f,*peers[k],'sse',k,64,rep,side,smoke)
                if not smoke:time.sleep(.4)
if __name__=='__main__':measure('--smoke' in sys.argv)
