"""Local fixture only. Simulate loss of the private journal path after an allowed control."""
import collections,http.server,json,os,sys,tempfile,threading
from pathlib import Path
sys.path.insert(0,'tests/protocol')
from gateway_faults import Gateway,Upstream,rpc

assert __debug__
with http.server.ThreadingHTTPServer(('127.0.0.1',0),Upstream) as server,tempfile.TemporaryDirectory() as tmp:
    server.lock=threading.Lock()
    server.calls=collections.Counter()
    server.effects=collections.Counter()
    threading.Thread(target=server.serve_forever,daemon=True).start()
    path=Path(tmp)/'test.jsonl'
    os.environ['ASP_EXECUTION_JOURNAL']=str(path)
    g=Gateway(Path('target/arch4b/gateway').resolve(),Path(tmp),server.server_port,mcp_only=True)
    try:
        g.start()
        session=g.initialize()
        g.request(rpc('tools/list'),session)
        def check(label,name,allowed):
            before=server.calls['tools/call']
            status,_,reply=g.request(rpc('tools/call',name=name,arguments={}),session)
            received=server.calls['tools/call']-before
            error=any('error' in v for v in reply)
            success=any('result' in v for v in reply)
            print(json.dumps(dict(label=label,status=status,received=received,error=error,result=success)),flush=True)
            assert received==int(allowed) and success==allowed
            assert (status==200 and not error) if allowed else (status>=400 or error)
        check('control','echo',True)
        check('policy-denial','forbidden',False)
        path.rename(Path(tmp)/'retained.jsonl')
        for i in range(20):
            check('storage-unavailable','echo',False)
        assert g.process.poll() is None
        g.process.terminate()
        assert g.process.wait(timeout=15)==0
    finally:
        g.stop()
        g.signer.close()
        server.shutdown()
