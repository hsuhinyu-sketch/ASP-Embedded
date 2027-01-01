"""Loopback only. Independent disposable QA signers, no user keys or token capture."""
from evaluate import s, run, http, time, json
from gateway_faults import Signer,b64
with s.model() as (g,cfg,m), s.live(g,cfg,'auth'):
    separate=Signer()
    try:
        for i in range(10):
            now=int(time.time())
            for name,fields in [('valid',{}),('missing',{}),('different-key',{}),('expired',dict(exp=now-600)),('future',dict(nbf=now+600)),('issuer',dict(iss='https://other.invalid')),('audience',dict(aud='other'))]:
                headers={'Content-Type':'application/json'}
                if name!='missing':
                    claims=dict(sub="alice",tenant_id="tenant-a",client_id="client-a",iss="https://issuer.example",aud="mcp",exp=now+600)
                    claims.update(fields)
                    msg='.'.join(b64(json.dumps(v).encode()) for v in (dict(alg="EdDSA",kid="local"),claims))
                    signer=separate if name=='different-key' else g.signer
                    headers['Authorization']='Bearer '+msg+'.'+b64(signer.sign(msg.encode()))
                before=m.calls
                c=http.client.HTTPConnection('127.0.0.1',g.model_port,timeout=8)
                try:
                    c.request('POST',s.PATH,json.dumps(run.llm()),headers)
                    r=c.getresponse()
                    r.read()
                    s.save('auth',rep=i,case=name,status=r.status,dispatch=m.calls-before)
                finally:c.close()
    finally:separate.close()
