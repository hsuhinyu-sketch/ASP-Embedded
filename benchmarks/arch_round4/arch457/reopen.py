"""Functional recovery checks on private copies of frozen records."""
import hashlib, json, os, sys, tempfile
from pathlib import Path
sys.path.insert(0,'tests/protocol')
from gateway_faults import Gateway

assert __debug__
base=Path('benchmarks/arch_round4')
binary=Path(sys.argv[1]).resolve()
for key in ('ASP_EXECUTION_JOURNAL','ASP_EXECUTION_JOURNAL_V3','ARCH456_TRACE'):
    os.environ.pop(key,None)

def check(name,version,data,valid):
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        p=root/'events'
        p.write_bytes(data)
        p.chmod(0o600)
        var='ASP_EXECUTION_JOURNAL_V3' if version==3 else 'ASP_EXECUTION_JOURNAL'
        gw=Gateway(binary,root,1,llm_only=True)
        os.environ[var]=str(p)
        try:
            try:
                gw.start()
            except RuntimeError as e:
                assert not valid and gw.process.poll() not in (None,0), (name,e)
                assert 'inconsistent delivery evidence' in str(e) and 'panicked at' not in str(e), (name,e)
                result='rejected'
            else:
                assert valid, name
                gw.process.terminate()
                assert gw.process.wait(timeout=10)==0
                result='opened'
            assert p.read_bytes()==data
            print(json.dumps(dict(name=name,result=result,unchanged=True,
                                  sha256=hashlib.sha256(data).hexdigest())),flush=True)
        finally:
            os.environ.pop(var)
            gw.stop()
            gw.signer.close()

for folder in ['protocols/results/20261228T101118-P8Lz8S','arch45/results/replay-EBFAMOtc',
               'arch453/results/replay-axl8QQqP','arch456/results/replay-kRYTuhWm/contract']:
    for version,fixtures in [(2,['single','multi']),(3,['Lifecycle','Retrieval','Agent','Sampling'])]:
        for sample in fixtures:
            p=base/folder/f'v{version}'/(sample+'.jsonl')
            check(str(p),version,p.read_bytes(),True)
for version,fixture in [(2,'single'),(3,'Agent')]:
    p=base/'arch456/results/replay-kRYTuhWm/contract'/f'v{version}'/(fixture+'.jsonl')
    lines=p.read_bytes().splitlines(keepends=True)
    for i,raw in enumerate(lines):
        e=json.loads(raw)
        if e['kind']=='delivery' and e['terminationReason']=='normal' and e['businessBodyBytes']>0:
            break
    else:
        raise AssertionError(p)
    for field,value in [('terminationReason','timeout'),('responseBodyBytes',0),('bodyBytes',0),
                        ('deliveryState','filtered'),('businessBodyBytes',None)]:
        changed=json.dumps(dict(e,**{field:value})).encode()+b'\n'
        check(f'v{version}-{field}',version,b''.join(lines[:i]+[changed]+lines[i+1:]),False)
