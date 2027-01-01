"""Verify raw pairs, group logs and pre/post-restart ledger counts offline."""
import json,gzip,sys,subprocess,collections,statistics
from pathlib import Path
assert __debug__
root=Path(sys.argv[1])
base=Path(__file__).parent.parent/'arch454'
def read(p):
    return json.loads((root/p).read_text())
def lines(p):
    with (gzip.open if p.endswith('.gz') else open)(root/p,'rt') as f:
        yield from map(json.loads,f)
def ledger(p,n,send):
    seen=collections.Counter()
    active=set()
    started=set()
    pending=set()
    for e in lines(p):
        t=e['kind']
        seen[t]+=1
        if t=='intent':
            assert e['id']==seen[t] and e['requestId'] not in pending
            pending.add(e['requestId'])
            active.add(e['id'])
        elif t=='sendStarted':
            assert send and e['id'] in active and e['id'] not in started
            started.add(e['id'])
        elif t=='end':
            active.remove(e['id'])
            if send:
                started.remove(e['id'])
        elif t=='delivery':
            pending.remove(e['requestId'])
            assert e['deliveryState']=='complete'
        else:
            assert t=='executionJournal' and e['version']==3
    assert not active and not started and not pending
    assert seen['executionJournal']==1 and seen['intent']==seen['delivery']==seen['end']==n
    assert seen['sendStarted']==(n if send else 0)
holds=[]
report=dict(group={},pairs={},restart={},holds=holds)
groups=list(lines('group/groups.jsonl'))
assert len(groups)==16
for v in ('arch453','arch455'):
    for c in (16,64):
        rows=[r for r in groups if r['version']==v and r['c']==c]
        assert sorted(r['rep'] for r in rows)==list(range(4))
        for r in rows:
            assert r['n']==3328 and r['events']==13312
            ledger(f"group/{v}-{c}-{r['rep']}.v3.gz",3328,True)
        report['group'][v+'-'+str(c)]={k:statistics.median(r[k] for r in rows) if k in ('groups','meanBatch') else list(map(statistics.median,zip(*(r[k] for r in rows)))) for k in ('groups','meanBatch','syncUs','maxWaitUs','writeUs')}
for key,arms in dict(adjacent=['control-on','candidate-on'],send=['prior-on','candidate-on'],enabled=['candidate-off','candidate-on'],base=['base-off','candidate-off']).items():
    for rep in [1,2]:
        label=f'{key}-{rep}'
        run=subprocess.run([sys.executable,'-B',str(base/'perf.py'),str(root/label)],capture_output=True,text=True)
        metrics=read(label+'.json')
        assert run.returncode in (0,2) and json.loads(run.stdout)==metrics
        assert all(m['modes']==arms for m in metrics.values())
        report['pairs'][label]={k:dict(change=v['change'],passed=v['passed']) for k,v in metrics.items()}
        for arm in arms:
            if arm.endswith('-on'):
                for route in ('mcp-16','mcp-64','sse-64'):
                    ledger(f'{label}/{arm}-{route}.v3.gz',8*3328+(2 if route.startswith('mcp') else 0),arm!='prior-on')
        if not run.returncode:
            break
        holds.append(label)
a=read('audit/results.json')
assert a['pressure']['ack']==5616 and not a['pressure']['denied']
assert a['queue']['blocked']==a['queue']['full']>0
assert a['standard']['denied']==a['standard']['routeDenied']==20
for k,v in a.items():
    ledger('audit/'+k+'.v3.gz',v['allowed'],True)
for v in ('arch45','arch455'):
    for mode in ('first','stable'):
        name=v+'-'+mode
        meta=read(name+'/fill.json')
        codes=collections.Counter()
        for trial in lines(name+'/fill.jsonl.gz'):
            codes.update(r[0] for r in trial['rows'])
        assert codes=={200:meta['accepted'],403:meta['blocked']}
        after=list(lines(name+'/restart.jsonl'))
        assert len(after)==20 and all(r['status'] in (200,403) for r in after)
        extra=sum(r['status']==200 for r in after)
        assert after[-1]['calls']==extra
        for file,n,size in [('before',codes[200],meta['size']),('ledger',codes[200]+extra,after[-1]['size'])]:
            path=f'{name}/{file}.v3.gz'
            ledger(path,n,v=='arch455')
            with gzip.open(root/path,'rb') as f:
                assert sum(map(len,f))==size<=64*1024*1024
        if extra:
            holds.append(name)
            log=(root/(name+'.log')).read_text()
            assert 'AssertionError: restart isolation' in log or (
                name=='arch45-first' and 'line 195, in ledger_full\nAssertionError' in log)
        else:
            assert read(name+'/results.json')['ledger']['after_restart']==[403]*20
        report['restart'][name]=dict(meta,extra=extra,final=after[-1]['size'])
print(json.dumps(report,indent=2))
sys.exit(2 if holds else 0)
