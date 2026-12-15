from suite import *

def parser():
    with fixture(rag.RagFixture) as c, live(c.gateway,c.config,'parser'):
        c.seed()
        token=c.gateway.token()
        good=b'{"corpusId":"docs","query":"question","limit":4}'
        cases={'syntax':good[:-1],'schema':good[:-1]+b',"extra":'+b'['*150+b'0'+b']'*150+b'}',
               'size':good.ljust(2**21+1)}
        stop=threading.Event()
        def monitor():
            while not stop.is_set():
                save('memory',at=time.monotonic(),**run.stat(c.gateway.process))
                stop.wait(.005)
        t=threading.Thread(target=monitor)
        t.start()
        try:
            time.sleep(.15)
            for k,data in cases.items():
                for i in range(10):
                    for negative,body in [(True,data),(False,good)]:
                        start=time.monotonic()
                        st,b=post(c.gateway,body,c.port,'/v1/rag/query',token)
                        save('parser',case=k,i=i,negative=negative,at=start,status=st,reply=b[:500],
                             size=len(body),elapsed=time.monotonic()-start,**run.stat(c.gateway.process))
                        time.sleep(.02)
            time.sleep(1)
        finally:
            stop.set()
            t.join()

def capacity():
    for small in [False,True]:
        label='bounded' if small else 'healthy'
        with model() as (g,cfg,s),live(g,cfg,label,'modelInvoke',small):
            token=g.token(user='bench-'+'x'*3000)
            denied=0
            for i in range(500 if small else 20):
                count=s.calls
                st,b=post(g,run.llm(),token=token)
                save('capacity',label=label,i=i,status=st,body=b,dispatch=s.calls-count)
                denied+=st==403
                if denied>=20: break

def disconnect():
    for stream in [False,True]:
        label='stream' if stream else 'ordinary'
        with model() as (g,cfg,s),live(g,cfg,label,'modelInvoke'):
            for i in range(10):
                for early in [False,True]:
                    s.delay=early
                    s.seen.clear()
                    before=s.calls
                    if early:
                        c=http.client.HTTPConnection('127.0.0.1',g.model_port,timeout=8)
                        c.request('POST',PATH,json.dumps(run.llm(stream=stream)),{'Authorization':'Bearer '+g.token(),'Content-Type':'application/json'})
                        assert s.seen.wait(5)
                        st,b=None,None
                        if stream:
                            r=c.getresponse()
                            st,b=r.status,r.readline().decode()
                            assert 'hello' in b
                            r.close()
                        c.close()
                        time.sleep(.4)
                    else: st,b=post(g,run.llm(stream=stream))
                    time.sleep(.06)
                    save('disconnect',label=label,i=i,early=early,status=st,body=b,dispatch=s.calls-before,end=len(journal(g).splitlines()))

if __name__=='__main__':
    parser()
    capacity()
    disconnect()
