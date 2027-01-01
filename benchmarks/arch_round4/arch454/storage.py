"""Run G05/G06 with the original audit gates plus ordered send verification."""
from pathlib import Path
import sys
assert __debug__
prior=Path(sys.argv[1]).parent.name=='arch45'
source=Path(__file__).parent.parent/'faults/storage.py'
script=source.read_text()
if not prior:
    def replace(a,b):
        global script
        assert script.count(a)==1
        script=script.replace(a,b)
    replace('pending = {}','pending = {}\n    started=set()')
    replace("            elif r['kind'] == 'end':", """            elif r['kind'] == 'sendStarted':
                assert r['id'] in pending and r['id'] not in started
                started.add(r['id'])
            elif r['kind'] == 'end':
                started.remove(r['id'])""")
    replace('and delivered == requests and not pending','and delivered == requests and not pending and not started')
exec(compile(script,str(source),'exec'),dict(__name__='__main__',__file__=str(source)))
