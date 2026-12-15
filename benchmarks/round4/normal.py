"""Positive controls, real signed HTTP calls to the local Release process."""
import http.client
import json
import time
from control import ROOT, run, select
import mcp_remote_security as remote
import mcp_wire_profile as wire

select('r4','.')
with (ROOT/'normal.jsonl').open('w') as out:
    with run.setup('normal-llm') as (g,m,spec,_):
        conn=http.client.HTTPConnection('127.0.0.1',g.model_port,timeout=8)
        try:
            for index in range(100):
                start=time.monotonic_ns()
                conn.request('POST','/v1/chat/completions',json.dumps(run.llm()),
                             {'Authorization':'Bearer '+spec['token'],'Content-Type':'application/json'})
                response=conn.getresponse()
                body=response.read().decode()
                ok=response.status==200 and 'choices' in json.loads(body)
                run.emit(out,kind='llm',index=index,status=response.status,ok=ok,
                         ns=time.monotonic_ns()-start,body=body)
        finally:conn.close()
    wire.BINARY=run.BIN
    case=remote.RemoteSecurity()
    try:
        case.setUp()
        case.high_risk()
        case.start()
        for index in range(100):
            start=time.monotonic_ns()
            status,_,values=case.request()
            ok=status==200 and any('result' in x for x in values)
            run.emit(out,kind='mcp',index=index,status=status,ok=ok,
                     ns=time.monotonic_ns()-start,parsed_body=values)
        (ROOT/'normal-counts.json').write_text(json.dumps(dict(
            issued=case.calls('/issue'),consumed=len(case.server.consumed))))
    finally:case.doCleanups()
