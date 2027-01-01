"""Read-only review. Do not import previous reports, aggregators or test assertions."""
import collections as co
import gzip
import json
from pathlib import Path
import re
import statistics
import subprocess
import sys
from perf import calc

assert __debug__
d = Path('benchmarks/arch_round4')
r = Path(sys.argv[1])
a = d/'dispatch/results/20261227-local/probe'
b = d/'closure/results/20261228T092515-KyWbUe'
c = d/'protocols/results/20261228T101118-P8Lz8S'
f = d/'faults/results/20261228T104127-0XJEDS'
data = {}
def load(path):
    return json.loads(path.read_text())
def stream(path):
    with (gzip.open if path.suffix=='.gz' else open)(path,'rt') as src:
        yield from map(json.loads,src)
def verify(path):
    subprocess.run(['sha256sum','--quiet','-c',path],check=True)
    return len(path.read_text().splitlines())

data['archives'] = {str(p):verify(p/'SHA256SUMS') for p in (d,d/'dispatch',d/'closure',d/'protocols',d/'faults')}
data['inputs'] = {str(p):verify(p) for p in (f/'source.sha256',f/'binaries.sha256',d.parent/'arch_round3/results/binaries.sha256')}
for path in (f/'status.tsv',f/'gates/status.tsv',r/'checks/status.tsv'):
    assert all(line.split()[1]=='0' for line in path.read_text().splitlines())
data['workspace'] = []
for i in range(1,6):
    log = (f/'gates'/f'workspace-{i}.log').read_text()
    counts = re.findall(r'test result: ok\. (\d+) passed; 0 failed; (\d+) ignored',log)
    assert counts and 'FAILED' not in log
    data['workspace'].append(list(map(sum,zip(*[map(int,x) for x in counts]))))

def ledger(path,version):
    it = stream(path)
    assert next(it)=={'kind':'executionJournal','version':version}
    pending,seen,expected,done = set(),set(),set(),set()
    decisions,ends,states,missing = co.Counter(),co.Counter(),co.Counter(),co.Counter()
    n = 0
    for row in it:
        if row['kind']=='intent':
            n+=1
            assert n==row['id'] and row['operationId'] and row['targetDigest']
            pending.add(n)
            seen.add(row['requestId'])
            if version>1:
                if row['trackDelivery']:
                    expected.add(row['requestId'])
                binding=row['binding']
                assert binding['subjectDigest'] and binding['config']
                if not (binding['decision'] or binding.get('sessionDecision')):
                    decisions['unmatched']+=1
                    assert version==2 and binding['action']=='mcpOperation'
                for key in ('decision','sessionDecision'):
                    if binding.get(key):
                        assert binding[key]['effect']=='allow'
                        decisions[key]+=1
                if not row['inputDigest']:
                    missing[row['protocol']]+=1
        elif row['kind']=='end':
            pending.remove(row['id'])
            ends[row['evidence']]+=1
        else:
            assert row['kind']=='delivery' and row['requestId'] in expected
            assert row['requestId'] not in done
            done.add(row['requestId'])
            states[row['state']]+=1
    assert not pending and done==expected
    return seen,dict(intents=n,ends=ends,delivery=states,decisions=decisions,missingInput=missing)

def probes(folder,version):
    for name in ['single','multi']:
        ledger(folder/(name+'.jsonl'),version)
    cases={}
    for case in stream(folder/'cases.jsonl'):
        rows=case['rows']
        name=case['name']
        intents=[v for v in rows if v['kind']=='intent']
        ends=[v for v in rows if v['kind']=='end']
        assert len(intents)==len(ends)==case['received']
        assert len(set(i['id'] for i in intents))==len(intents)
        assert sorted(i['id'] for i in intents)==sorted(i['id'] for i in ends)
        if name=='retry':
            assert [i['attempt'] for i in intents]==[0,1]
            assert len(set(i['operationId'] for i in intents))==1
            assert [i['status'] for i in ends]==[503,200]
        if name.startswith('fanout'):
            for field in ('operationId','targetDigest'):
                assert len(set(i[field] for i in intents))==2
        if name=='filtered' and version==2:
            assert not case['marker'] and any(v.get('state')=='filtered' for v in rows)
        cases[name]=[case['received'],sorted(v['evidence'] for v in ends)]
    assert len(cases)==7
    return cases
data['v12']={str(p):probes(p,v) for p,v in ((a,1),(b/'probe',2),(f/'v2',2),(r/'closure-probe',2))}
data['v3']={}
for p in (c/'v3',f/'v3',r/'protocols-probe'):
    result={}
    for name,group in load(p/'summary.json').items():
        path=p/(name+'.jsonl')
        _,summary=ledger(path,3)
        entries={x['id']:x for x in stream(path) if x['kind']=='intent'}
        assert len(entries)==sum(group['upstream'].values())==len(group['matched'])
        for match in group['matched']:
            entry=entries.pop(match['id'])
            assert match['requestId']==entry['requestId']
            bind=entry['binding']
            for key,act in [('decision',bind['action']),('sessionDecision','mcpSessionOperation')]:
                if bind.get(key):
                    assert [act[0].upper()+act[1:],'Allow',bind[key]['policyId']] in match['audit']
        result[name]=summary
    data['v3'][str(p)]=result

data['lifecycle']={}
for p in (f/'lifecycle',r/'faults-lifecycle'):
    records={}
    for case in stream(p/'summary.jsonl'):
        _,v=ledger(p/(case['name']+'.jsonl'),3)
        assert v['intents']==case['external']
        records[case['name']]=v
    assert len(records)==15
    data['lifecycle'][str(p)]=records

data['policy']={}
for mode in ('audit','shadow','enforce'):
    name='policy'+mode
    folder=r/'extra/policy'
    http={v['user']:v for v in stream(folder/(name+'.jsonl')) if 'user' in v}
    events=[v['event'] for v in stream(folder/(name+'-journal.jsonl.gz'))]
    assert len(http)==100
    for user,h in http.items():
        flagged=user.startswith('fixture-')
        expected='fixture-deny-'+str(h['i']) if flagged else 'model'
        e,=[e for e in events if e['userId']==user and e['policyId']==expected]
        assert e['decision']==('deny' if flagged else 'allow')
        sent=not (flagged and mode=='enforce')
        assert h['status']==(200 if sent else 403)
        assert sum(v['requestId']==e['requestId'] and v['policyId']=='routing:dispatch:attempt:0' and v['decision']=='allow' for v in events)==int(sent)
    data['policy'][mode]=dict(matched=len(http),status=co.Counter(h['status'] for h in http.values()))

data['storage']={}
for p in (f/'storage',r/'extra/storage'):
    results={}
    for name in ['pressure','queue','standard','extreme','ledger']:
        sent,obs=ledger(p/(name+'.v3.gz'),3)
        assert len(sent)==obs['intents']==obs['ends']['bodyComplete']==obs['delivery']['complete']
        results[name]=obs
        if name=='ledger':
            count=co.Counter(v[0] for group in stream(p/'fill.jsonl.gz') for v in group['rows'])
            assert count[200]==len(sent) and count[403]>0 and len(count)==2
            log=gzip.open(p/'restart.log.gz','rt').read()
            assert log.count('execution journal admission exhausted')==20
            obs['status']=count
            obs['bytes']=len(gzip.open(p/'ledger.v3.gz','rb').read())
            assert obs['bytes']<=2**26
            continue
        if name=='pressure':
            z=list(stream(p/'pressure.jsonl.gz'))
            assert sorted((v['c'],v['rep']) for v in z)==[(x,i) for x in (16,64,256) for i in range(3)]
            assert all(len(t['rows'])==512 and len(t['warm']['rows'])==v['c'] and all(rr[3] for rr in t['rows']+t['warm']['rows']) for v in z for t in (v,v['direct']))
            assert len(sent)==5616
            blocked=0
            source=p/'pressure-journal.jsonl.gz'
            log=(p/'pressure.log').read_text()
        else:
            if name=='queue':
                queue,=stream(p/'queue.jsonl')
                assert queue['upstream']==len(sent)
                codes=queue['codes']
            else:
                records=[v for v in stream(p/'requests.jsonl') if v['label']==name]
                assert all(v['dispatch']==int(v['status']==200) for v in records)
                codes=[v['status'] for v in records]
            blocked=codes.count(403)
            assert blocked and codes.count(200)==len(sent)==len(codes)-blocked
            source=p/(name+'.audit.gz')
            log=gzip.open(p/(name+'.log.gz'),'rt').read()
        groups=co.defaultdict(set)
        for idx,item in enumerate(stream(source),1):
            e=item['event']
            assert idx==e['sequence']==item['sequence']
            key=(e['decision'], e['policyId'])
            assert e['requestId'] not in groups[key]
            groups[key].add(e['requestId'])
        assert sent==groups['allow','audit:required:model']==groups['allow','routing:dispatch:attempt:0']
        acks=groups['deny','security:required-audit-unavailable']
        routes=groups['deny','routing:dispatch:attempt:0']
        assert not sent.intersection(acks|routes)
        line,=[line for line in log.splitlines() if 'managed audit drained' in line]
        stats={k:int(v) for k,v in re.findall(r'(\w+)=(\d+)',line)}
        assert stats['committed']==idx and stats['required_denial_overflows']==blocked-len(acks)
        assert stats['priority_overflows']==2*blocked-len(acks)-len(routes)
        if name=='extreme':
            assert len(gzip.open(source,'rb').read())==2097152 and blocked==160
        else:
            assert acks==routes and len(acks)==blocked
        if name=='standard': assert blocked==20
        if name=='queue': assert log.count('queue_full')==blocked
        obs.update(denied=blocked,primary=len(acks),route=len(routes),events=idx)
    data['storage'][str(p)]=results

data['soak']={}
for n in (300,600):
    folder=f/'soak'
    points=[(v['t'],v['rss']/1048576) for v in stream(folder/f'steady{n}.jsonl') if 30<=v['t']<n]
    x,y=zip(*points)
    mx,my=map(statistics.mean,(x,y))
    slope=60*sum((i-mx)*(j-my) for i,j in points)/sum((i-mx)**2 for i in x)
    workers=list(stream(folder/f'steady{n}-counts.jsonl'))
    assert len(workers)==32 and all(len(w)==n for w in workers)
    errors,ok=map(sum,zip(*(point for w in workers for point in w)))
    archived=load(folder/f'steady{n}.json')
    assert errors==0 and ok==archived['ok'] and abs(slope-archived['slope'])<1e-9 and slope<=.125
    data['soak'][n]=[ok,errors,slope,max(y)]
data['perf']={str(p):calc(p) for p in [b/'default',b/'enabled',d/'closure/recheck',c/'default',c/'enabled',f/'default',f/'enabled',*sorted(r.glob('pair[12]'))]}
observations=list(stream(r/'deadline.jsonl'))
assert len(observations)==40
counts=co.Counter()
for v in observations:
    assert v['code']==0 and v['received']==1 and not v['panic']
    assert v['success']==v['normal'] and v['normal']!=v['timeout']
    if v['normal']: assert v['status']==200 and v['evidence']=='bodyComplete' and v['state']=='complete'
    else: assert v['status']!=200 and v['evidence'] in ('unknown','transportError','recoveredUnknown')
    counts[str((v['normal'],v['state'],v['evidence'],v['status']))]+=1
data['deadline']=counts
data['deadlineContractFailures']=[v['i'] for v in observations if not v['normal'] and v['state'] not in ('unknown','notObserved')]
data['originalReplayExit']=int((r/'recovery.exit').read_text())
data['deliveryReview']={}
for label,folder in [('archive',f),('replay',r)]:
    entries=[]
    for path in sorted(folder.glob('**/*.jsonl')):
        if path.name=='summary.jsonl' or not (path.name in ('single.jsonl','multi.jsonl') or path.parent.name.endswith('lifecycle')):
            continue
        active={}
        for ev in stream(path):
            if ev['kind']=='intent':
                active[ev['id']]=ev['requestId']
            elif ev['kind']=='end':
                del active[ev['id']]
            elif ev['kind']=='delivery':
                assert ev['requestId'] not in active.values()
                if ev['state']=='filtered' and ev['bodyBytes'] or ev['state']=='complete' and (ev['status'] or 0)>=400:
                    entries.append(dict(file=str(path.relative_to(folder)),event=ev))
    data['deliveryReview'][label]=entries
data['frozen']=json.loads((r/'frozen.log').read_text().splitlines()[-1])
data['holds']=[]
if data['deadlineContractFailures'] or data['originalReplayExit']: data['holds'].append('deadline')
if any(data['deliveryReview'].values()): data['holds'].append('delivery')
if any(x['differences'] for x in data['frozen'].values()): data['holds'].append('frozen')
if any(not item['passed'] for tests in data['perf'].values() for item in tests.values()): data['holds'].append('performance')
data['result']='HOLD' if data['holds'] else 'NEEDS_REVIEW'
print(json.dumps(data,indent=2))
