"""Recompute gates from the acquired files. A first breach stays on hold."""
from pathlib import Path
from statistics import median, linear_regression
import sys, json, gzip, hashlib, itertools, subprocess
from collections import Counter
assert __debug__
root=Path(sys.argv[1])
sys.path.insert(0,'benchmarks/arch_round4/acceptance')
from perf import calc
sys.path.insert(0,'benchmarks/round3')
from analysis import phase


def rows(name):
    path=root/name
    with (gzip.open if path.suffix=='.gz' else open)(path,'rt') as f:
        yield from map(json.loads,f)


def read(name):
    return json.loads((root/name).read_text())


def counts(name, candidate, n):
    ids, delivered, active, sent=set(),set(),set(),set()
    seen=Counter()
    for row in rows(name):
        t=row['kind']
        seen[t]+=1
        if t=='intent':
            assert row['id']==seen[t] and row['trackDelivery']
            active.add(row['id'])
            ids.add(row['requestId'])
        elif t=='sendStarted':
            assert candidate and row['id'] in active and row['id'] not in sent
            sent.add(row['id'])
        elif t=='end':
            active.remove(row['id'])
            if candidate:
                sent.remove(row['id'])
        elif t=='delivery':
            assert row['state']==row['deliveryState']=='complete' and row['terminationReason']=='normal'
            delivered.add(row['requestId'])
        else:
            assert t=='executionJournal' and row['version']==3
    assert seen['executionJournal']==1 and seen['intent']==seen['end']==seen['delivery']==len(ids)==n
    assert delivered==ids and not active and not sent
    return seen


summary=dict(holds=[],steady={},pairs={},group={},index={},capacity={},pressure={},thermal={})
disk=len(sys.argv)>2 and sys.argv[2]=="disk"
status=[line.split('\t') for line in (root/'status.tsv').read_text().splitlines()]
assert all(len(row)==3 for row in status)
expected={'storage','prior','group'} if disk else {'storage','prior','group','index'}
prior_failed=disk and any(r[1:]==['prior','1'] for r in status)
if prior_failed:
    assert 'assert codes == [403]*20 and not upstream.calls and size == path.stat().st_size' in (root/'prior.log').read_text()
    summary['holds'].append('prior-restart-assertion')
for n in ([] if disk else [300,600]):
    p='soak/steady'+str(n)
    points=[r for r in rows(p+'.jsonl') if 30<=r['t']<n]
    samples=list(rows(p+'-counts.jsonl'))
    assert len(samples)==32 and all(len(s)==n for s in samples)
    totals=[sum(item[i] for item in itertools.chain.from_iterable(samples)) for i in (0,1)]
    slope=linear_regression([r['t'] for r in points],[r['rss']/2**20 for r in points]).slope*60
    s=read(p+'.json')
    assert s['workers']==[4] and len(points)==s['samples']>=n-40 and abs(slope-s['slope'])<1e-9
    assert totals==[0,s['ok']] and not s['errors']
    if slope>.125:
        summary['holds'].append(p)
    summary['steady'][n]=s
for label in (('enabled','send') if disk else ('base','adjacent','enabled','send')):
    for rep in [1,2]:
        name=f'{label}-{rep}'
        expected.add(name)
        metrics=read(name+'.json')
        recheck=subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('perf.py')),str(root/name)],capture_output=True,text=True)
        assert recheck.returncode in (0,2) and json.loads(recheck.stdout)==metrics
        check=calc(root/name)
        failed=False
        for cell,v in metrics.items():
            assert all(abs(a-b)<1e-7 for a,b in zip(check[cell]['change'],v['change']))
            q,_,t=v['change']
            gate=(q>=-25 and t<=40) if label=='enabled' else (q>=-3 and t<=5)
            assert v['passed']==gate
            if not gate:
                summary['holds'].append(name+'-'+cell)
                failed=True
        summary['pairs'][name]={k:{f:v[f] for f in ('a','b','change','passed')} for k,v in metrics.items()}
        if label in ('enabled','send'):
            audits=list(rows(name+'/journal.jsonl'))
            assert len(audits)==(3 if label=='enabled' else 6)
            for item in audits:
                path=f"{name}/{item['mode']}-{item['kind']}-{item['c']}.v3.gz"
                counts(path,item['mode']=='candidate-on',item['counts']['intent'])
        if not failed:
            break
assert {r[1] for r in status}==expected
for label in expected:
    assert [r[2] for r in status if r[1]==label]==['start','1' if prior_failed and label=='prior' else '0']
for folder in ('prior','storage'):
    if prior_failed and folder=='prior':
        fill=Counter(r[0] for v in rows('prior/fill.jsonl.gz') for r in v['rows'])
        with gzip.open(root/'prior/ledger.log.gz','rb') as f:
            assert sum(b'execution journal admission exhausted' in line for line in f)==fill[403]>0
        with gzip.open(root/'prior/ledger.v3.gz','rb') as f:
            size=sum(map(len,f))
        n=sum(r['kind']=='intent' for r in rows('prior/ledger.v3.gz'))
        assert size<=64*1024*1024 and fill[200]<n<=fill[200]+20
        counts('prior/ledger.v3.gz',False,n)
        summary['capacity'][folder]=dict(fill=fill,postRestartEntries=n,extra=n-fill[200],size=size)
        continue
    data=read(folder+'/results.json')
    for k,v in data.items():
        counts(f'{folder}/{k}.v3.gz',folder=='storage',v.get('accepted',v.get('allowed')))
    v=data['ledger']
    assert v['after_restart']==[403]*20 and v['upstream']==0 and v['overflow']==v['blocked']>0
    assert v['size']<=64*1024*1024 and v['remaining']+v['size']==64*1024*1024
    with gzip.open(root/f'{folder}/ledger.v3.gz','rb') as f:
        assert sum(map(len,f))==v['size']
    summary['capacity'][folder]=dict(v,bytesPerRequest=v['size']/v['accepted'])
assert data['standard']['denied']==data['standard']['routeDenied']==20
extreme=data['extreme']
assert extreme['drain']['priority_overflows']==320-extreme['denied']-extreme['routeDenied']
assert data['queue']['blocked']==data['queue']['full']>0
assert data['pressure']['ack']==5616 and data['pressure']['denied']==0
for c in (16,64,256):
    samples=[v for v in rows('storage/pressure.jsonl.gz') if v['c']==c]
    assert len(samples)==3
    vals=[]
    for v in samples:
        a,b=phase(v),phase(v['direct'])
        assert a[2]==b[2]==0
        vals.append([a[0],a[1][0]-b[1][0],a[1][2]-b[1][2]])
    summary['pressure'][c]=list(map(median,zip(*vals)))
group=list(rows('group/groups.jsonl'))
assert len(group)==16
for ver in ('arch45','arch453'):
    for c in (16,64):
        subset=[r for r in group if r['version']==ver and r['c']==c]
        assert len(subset)==4
        for r in subset:
            counts(f"group/{ver}-{c}-{r['rep']}.v3.gz",ver=='arch453',r['n'])
        summary['group'][ver+'-'+str(c)]={key:median(r[key] for r in subset)
          if isinstance(subset[0][key],(float,int)) else list(map(median,zip(*(r[key] for r in subset))))
          for key in ('groups','meanBatch','size','syncUs','writeUs','maxWaitUs')}
for label,digest in ({} if disk else read('index/inputs.json')).items():
    with gzip.open(root/f'index/{label}.jsonl.gz','rb') as f:
        assert hashlib.file_digest(f,'sha256').hexdigest()==digest
    points=[r for r in rows('index/samples.jsonl') if label==f"{r['state']}-{r['n']}"]
    assert len(points)==3
    summary['index'][label]={k:median(r[k] for r in points) for k in ('bytes','readyMs','Rss','Anonymous','VmHWM')}
for name in (['thermal-load'] if disk else ['thermal','thermal-load']):
    samples=list(rows(name+'.jsonl'))
    temps=[t/1000 for r in samples for t in r['cpu_mC'].values() if t]
    freqs=[x/1000 for r in samples for x in r['freq_kHz'].values() if x]
    summary['thermal'][name]=dict(n=len(samples),peakC=max(temps,default=None),medianMHz=median(freqs) if freqs else None)
summary['decision']='HOLD' if summary['holds'] else 'PASS'
dest=root/'summary.json'
if dest.exists():
    assert json.loads(dest.read_text())==json.loads(json.dumps(summary))
else:
    dest.write_text(json.dumps(summary,indent=2)+'\n')
print(summary['decision'],summary['holds'])
sys.exit(2 if summary['holds'] else 0)
