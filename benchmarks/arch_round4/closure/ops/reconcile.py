"""Offline evidence checks. Report numerical gate failures separately from collection."""
import json,sys,statistics,re
from pathlib import Path

root=Path(sys.argv[1])
assert __debug__
def load(name):
    return json.loads((root/name).read_text())
def rows(name):
    return [json.loads(line) for line in (root/name).read_text().splitlines()]

def audit():
    cases=rows('probe/cases.jsonl')
    rules={'single':'echo','filtered':'echo','lost':'commit','model':'model','retry':'model',
           'fanout':'discovery','fanout-partial':'discovery'}
    assert [c['name'] for c in cases]==list(rules)
    for file in ('single','multi'):
        all_rows=rows(f'probe/{file}.jsonl')
        assert all_rows.pop(0)==dict(version=2,kind='executionJournal')
        open_ids=set()
        pending=set()
        idx=0
        for r in all_rows:
            if r['kind']=='intent':
                idx+=1
                assert idx==r['id']
                open_ids.add(idx)
                if r['trackDelivery']:
                    pending.add(r['requestId'])
            elif r['kind']=='end':
                open_ids.remove(r['id'])
            else:
                assert r['kind']=='delivery'
                pending.remove(r['requestId'])
        assert not open_ids and not pending
        seen=set()
        for c in cases:
            if c['name'].startswith('fanout')!=(file=='multi'):
                continue
            trace=c['rows']
            req=trace[0]['requestId']
            assert req not in seen
            seen.add(req)
            ids={r['id'] for r in trace if r['kind']=='intent'}
            assert [r for r in all_rows if r.get('id') in ids or r.get('requestId')==req]==trace
            assert c['received']==len(ids)
            for event in trace:
                if event['kind']=='intent':
                    ref=event['binding']
                    assert ref['decision']['policyId']==rules[c['name']]
                    assert ref['config']['mode']=='Enforce' and ref['config']['policyDigest']
                    assert all(ref[k] for k in ('subjectDigest','resourceDigest','contextDigest'))
                    assert event['inputDigest'] and event['targetDigest']
            delivery,=[r for r in trace if r['kind']=='delivery']
            assert delivery['state']==('filtered' if c['name']=='filtered' else 'complete')
            if c['name']=='filtered':
                assert c['error'] and not c['marker']
        print(file,'closed',idx)
    assert sum(c['received'] for c in cases)==10
    recovery=load('probe/recovery.json')
    assert len(recovery)==2 and recovery[0]['rows']==recovery[1]['rows']
    assert all(r['received']==1 for r in recovery)
    intent,end,delivery=recovery[0]['rows']
    assert intent['id']==end['id'] and end['evidence']=='recoveredUnknown'
    assert delivery['state']=='unknown'
    drop=load('probe/disconnect.json')
    d,=[r for r in drop['rows'] if r['kind']=='delivery']
    assert d['state']=='partial' and d['bodyBytes']>=drop['clientBytes']>0
    print('disconnect',drop['clientBytes'],d['bodyBytes'])
    print('recovery',[r['ready_ms'] for r in recovery])

def gates():
    errors=[]
    for name,tput,tail in [('default',-3,5),('enabled',-25,40)]:
        for row in load(name+'/summary.json'):
            a,b=row['trials']
            assert len(a)==len(b)==8
            diff=[statistics.median((y[i]/x[i]-1)*100 for x,y in zip(a,b)) for i in range(3)]
            assert diff==row['change']
            if diff[0]<tput or diff[2]>tail:
                errors.append((name,row['kind'],row['c']))
    for n in (300,600):
        data=rows(f'soak/steady{n}.jsonl')
        xy=[(v['t'],v['rss']/2**20) for v in data if 30<=v['t']<n]
        rate=statistics.linear_regression(*zip(*xy)).slope*60
        result=load(f'soak/steady{n}.json')
        assert rate==result['slope'] and result['workers']==[4] and result['errors']==0
        if rate>.125: errors.append(('soak',n))
    for n in range(1,6):
        log=(root/f'workspace-{n}.log').read_text()
        totals=[sum(map(int,x)) for x in zip(*re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored',log))]
        assert totals[1]==0
        print(n,totals)
    print('numerical gate failures',errors)
    if errors:sys.exit(2)

audit()
if '--functional-only' not in sys.argv:gates()
