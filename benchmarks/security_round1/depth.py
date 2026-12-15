from suite import *

def depth():
    with model() as (g,cfg,s),live(g,cfg,'depth'):
        token=g.token()
        clean=json.dumps(run.llm()).encode()
        nested=clean[:-1]+b',"metadata":{"qa":'+b'['*150+b'0'+b']'*150+b'}}'
        for i in range(10):
            for neg,body in [(True,nested),(False,clean)]:
                before=s.calls
                start=time.monotonic()
                status,b=post(g,body,token=token)
                save('depth',i=i,negative=neg,at=start,status=status,reply=b,dispatch=s.calls-before,
                     elapsed=time.monotonic()-start,**run.stat(g.process))
if __name__=='__main__':depth()
