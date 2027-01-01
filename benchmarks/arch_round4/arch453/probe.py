"""Run historical fixtures against the extended ledger without editing frozen files."""
import sys
from pathlib import Path

assert __debug__
base = Path(__file__).resolve().parent.parent
name, binary, output = sys.argv[1:]
out = Path(output)
paths = dict(v2='closure/probe.py', v3='protocols/probe.py',
             recovery='faults/recovery.py', deadline='acceptance/deadline.py')
fixture = base / paths[name]
source = fixture.read_text()


def replace(old, new):
    global source
    assert source.count(old) == 1, old
    source = source.replace(old, new)


# The legacy checks operate on the original event vocabulary. Archive every
# unique physical snapshot before projection, including crash and restart.
def project(rows):
    import hashlib
    import json
    folder = out / 'snapshots'
    folder.mkdir(exist_ok=True)
    payload = json.dumps(rows, separators=(',', ':')).encode()
    (folder / (hashlib.sha256(payload).hexdigest() + '.json')).write_bytes(payload)
    return [r for r in rows if r['kind'] not in ('sendStarted', 'reconciled')]


if name == 'v2':
    replace('return rows[1:]', 'return project(rows[1:])')
    replace('sum(batches) == len(rows)', 'sum(batches) == len(raw.splitlines()) - 1')
    replace('before = read(ledger)', '''before = read(ledger)
            assert json.loads(ledger.read_text().splitlines()[-1])['kind'] == 'sendStarted' ''')
elif name == 'v3':
    replace('for row in rows:', 'for row in project(rows):')
elif name == 'recovery':
    replace('    return rows', '    return project(rows)')
    replace('initial, = records(ledger)', '''initial, = records(ledger)
                assert json.loads(ledger.read_text().splitlines()[-1])['kind'] == 'sendStarted' ''')
else:
    replace('len(before)==2', "len(before)==3 and before[2]['kind']=='sendStarted' and before[2]['id']==before[1]['id']")
    replace('len(records)==4 and records[:2]==before', 'len(records)==5 and records[:3]==before')

sys.argv = [str(fixture), binary, output]
exec(compile(source, str(fixture), 'exec'), dict(__name__='__main__', __file__=str(fixture), project=project))
