"""Independent counts from raw records, including the post-warmup slope and V3 closures."""
from pathlib import Path
import collections
import gzip
import json
import re
import statistics
import sys

assert __debug__
root = Path(sys.argv[1])
def read(p):
    return json.loads((root / p).read_text())
def lines(p):
    with (gzip.open if str(p).endswith('.gz') else open)(root / p,'rt') as f:
        yield from map(json.loads,f)

checks = {}
for mode, q, p in [('default', -3, 5), ('enabled', -25, 40)]:
    for r in read(mode+'/summary.json'):
        a, _, b = r['change']
        checks[(mode, r['kind'], r['c'])] = a >= q and b <= p
if len(sys.argv) == 3 and sys.argv[2] == 'performance':
    print(checks)
    sys.exit(0 if all(checks.values()) else 2)
print(checks)
for n in [300,600]:
    r = read(f'soak/steady{n}.json')
    points = [v for v in lines(f'soak/steady{n}.jsonl') if 30 <= v['t'] < n]
    x,y = zip(*[(v['t'],v['rss']/2**20) for v in points])
    slope = statistics.linear_regression(x,y).slope*60
    assert abs(r['slope']-slope)<1e-10 and not r['errors'] and r['workers']==[4]
    print(n, r, 'PASS' if slope<=.125 else 'REVIEW')
broker = list(lines('broker.log'))
assert len(broker)==40 and all(len(v['ns'])==500 and not v['rejected'] for v in broker)
assert broker[-1]['live']+broker[-1]['reclaimed']==20000 and broker[-1]['live']<=1500
print('broker',broker[-1]['live'],broker[-1]['reclaimed'],max(v['rssKiB'] for v in broker)/1024)
cases = list(lines('lifecycle/summary.jsonl'))
assert len(cases)==15
print('external',sum(c['external'] for c in cases))
print('ends', collections.Counter(e for c in cases for _,e,_ in c['events']))
print('delivery',collections.Counter(r['state'] for c in cases for r in lines('lifecycle/'+c['name']+'.jsonl') if r['kind']=='delivery'))
for case in cases:
    print(case['name'],case['calls'],case['events'])
for name, summary in read('storage/results.json').items():
    records = collections.Counter()
    ids = set()
    requests = set()
    delivered = set()
    for r in lines('storage/'+name+'.v3.gz'):
        records[r['kind']]+=1
        if r['kind']=='intent':
            ids.add(r['id'])
            requests.add(r['requestId'])
        elif r['kind']=='end':
            ids.remove(r['id'])
        elif r['kind']=='delivery':
            delivered.add(r['requestId'])
    count = summary.get('allowed',summary.get('accepted'))
    assert records['intent']==records['end']==records['delivery']==count==len(requests)
    assert not ids and requests == delivered
    print(name, records)
for log in sorted((root/'gates').glob('workspace*.log')):
    matches = re.findall(r'test result: ok\. (\d+) passed; 0 failed; (\d+) ignored',log.read_text())
    assert matches
    print(log.name,*map(sum,zip(*(map(int,m) for m in matches))))
