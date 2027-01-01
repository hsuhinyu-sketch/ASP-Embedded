"""Run unchanged paired local policy and parser contracts on this Release."""
import evaluate
import reliability,depth
evaluate.s.l2()
reliability.parser()
depth.depth()
# Fixed JSON decoding contract, not a fuzz campaign.
with evaluate.s.model() as (g,cfg,m), evaluate.s.live(g,cfg,'decode'):
    token=g.token()
    good=evaluate.json.dumps(evaluate.run.llm()).encode()
    for i in range(10):
        for invalid in [True,False]:
            before=m.calls
            st,b=evaluate.s.post(g,good.replace(b'hello',b'\xff') if invalid else good,token=token)
            evaluate.s.save('decode',i=i,negative=invalid,status=st,dispatch=m.calls-before,**evaluate.run.stat(g.process))
