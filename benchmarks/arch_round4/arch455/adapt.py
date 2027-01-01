"""Reuse frozen workloads with version mapping and the matching send vocabulary."""
from pathlib import Path
import sys
assert __debug__
base=Path(__file__).parent.parent/'arch454'
name=sys.argv.pop(1)
path=base/(name+'.py')
code=path.read_text()
def replace(a,b):
    global code
    assert code.count(a)==1, a
    code=code.replace(a,b)
if name=='measure':
    replace("'candidate':'arch453'", "'control':'arch453','candidate':'arch455'")
    replace("sends=name=='candidate-on'", "sends=name in ('candidate-on','control-on')")
elif name=='group':
    replace("4 if version=='arch453' else 3","4")
    replace("['arch45','arch453']", "['arch453','arch455']")
else:
    assert name=='storage'
    replace('if not prior:', '''stable=sys.argv.pop(3)=='stable'
def instrument(a,b):
    global script
    assert script.count(a)==1
    script=script.replace(a,b)
instrument("                    raw.write(proc)", "                    before = accepted\\n                    raw.write(proc)")
if stable:
    instrument("if blocked and path.stat()", "if blocked and before == accepted and path.stat()")
instrument("        size = path.stat().st_size", """        size = path.stat().st_size
        with gzip.open(out/'before.v3.gz','wb',compresslevel=1) as dst:
            dst.write(path.read_bytes())
        (out/'fill.json').write_text(json.dumps(dict(size=size,accepted=accepted,blocked=blocked)))""")
instrument("            codes = [suite.post(g, run.llm())[0] for _ in range(20)]", """            codes = []
            with (out/'restart.jsonl').open('x') as obs:
                for i in range(20):
                    codes.append(suite.post(g,run.llm())[0])
                    print(json.dumps(dict(i=i,status=codes[-1],calls=upstream.calls,size=path.stat().st_size)),file=obs,flush=True)""")
gate="assert codes == [403]*20 and not upstream.calls and size == path.stat().st_size"
instrument(gate,gate+', "restart isolation"')
if not prior:''')
exec(compile(code,str(path),'exec'),dict(__name__='__main__',__file__=str(path)))
