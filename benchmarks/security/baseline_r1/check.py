"""Small valid-data fixture check before a full run."""
import evaluate as ev
import sys
if '--wiring' in sys.argv:
    ev.run.BIN=(ev.B.parent/'security_round2/bin/gateway').resolve()
    ev.s.rag.BINARY=ev.s.wire.BINARY=ev.run.BIN
def sample(key):
    data=orig(key)
    if key=='context':return data[:6]+data[-4:]
    return data[:10]
orig=ev.rows
ev.rows=sample
if '--wiring' in sys.argv:
    ev.mcp()
    with ev.s.fixture(ev.s.rag.RagFixture) as c, ev.s.live(c.gateway,c.config,'rag'):
        for i,x in enumerate(sample('context')):
            st,b=c.ingest(x['text'],f'qa-{i}')
            print(i,st)
            c.backend.override=[c.backend.points[-1]]
            st,b=c.query()
            y=ev.json.loads(b)
            print(st,len(y.get('removedChunkIds',[])),len(y.get('chunks',[])))
    with ev.s.model() as (g,cfg,m):
        cfg['aiSystems'][0]['llm']['models'][0]['guardrails']=ev.guard(True)
        with ev.s.live(g,cfg,'guards'):
            print(ev.call(g,'qa@example.org',g.token())[0])
else:
    ev.pii()
    ev.streams()
    ev.rag()
    ev.mcp()
