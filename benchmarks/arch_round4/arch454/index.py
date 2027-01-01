"""Synthetic journal replay. No replay of actions or new tool sends."""
import os, sys, json, hashlib, re, time, uuid, tempfile, statistics, gzip, shutil
from pathlib import Path
sys.path.insert(0,'tests/protocol')
from gateway_faults import Gateway

assert __debug__
out=Path(sys.argv[1])
out.mkdir(parents=True)
binary=Path('target/arch453/gateway').resolve()
source=Path('benchmarks/arch_round4/arch453/results/replay-axl8QQqP/v3/Sampling.jsonl')
rows=list(map(json.loads,source.read_text().splitlines()))
intent,start,end,receipt=[x for x in rows if x.get('id')==4]
assert end['evidence']=='taskAccepted' and receipt['initialEndId']==4
delivery,=[x for x in rows if x['kind']=='delivery' and x['requestId']==intent['requestId']]
limit=64*1024*1024


def generate(path,n,state):
    # Both sides contain the same accepted tasks. Matched outcomes are
    # appended immediately or at the end to measure allocator retention.
    def line(x):
        return (json.dumps(x,separators=(',',':'))+'\n').encode()
    def outcome(i):
        return line(dict(receipt,id=i,initialEndId=i,receiptDigest=hashlib.sha256(str(i).encode()).hexdigest()))
    with path.open('xb') as f:
        f.write(line(rows[0]))
        for i in range(1,n+1):
            req=str(uuid.UUID(int=i))
            f.write(line(dict(intent,id=i,requestId=req,operationId=str(uuid.UUID(int=2**64+i)),parentOperationId='mcp:'+req)))
            f.write(line(dict(start,id=i)))
            f.write(line(dict(end,id=i)))
            f.write(line(dict(delivery,requestId=req)))
            if state=='immediate':
                f.write(outcome(i))
        if state=='late':
            for i in range(1,n+1):
                f.write(outcome(i))
    assert path.stat().st_size<=limit
    path.chmod(0o600)


def measure(file,rep,state,n):
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp)
        path=root/'ledger'
        shutil.copyfile(file,path)
        path.chmod(0o600)
        os.environ['ASP_EXECUTION_JOURNAL_V3']=str(path)
        gw=Gateway(binary,root,1,llm_only=True)
        cfg=json.loads(gw.config.read_text())
        cfg['config']['workerThreads']=4
        gw.config.write_text(json.dumps(cfg))
        try:
            t=time.monotonic()
            gw.start()
            ready=time.monotonic()-t
            proc=Path('/proc')/str(gw.process.pid)
            points=[]
            for _ in range(8):
                time.sleep(.25)
                sm=(proc/'smaps_rollup').read_text()
                status=(proc/'status').read_text()
                point={k:int(v) for k,v in re.findall(r'^(Rss|Anonymous|VmHWM):\s+(\d+)',sm+status,re.M)}
                assert len(point)==3
                points.append(dict(t=time.monotonic()-t,**point))
            gw.process.terminate()
            assert gw.process.wait(timeout=10)==0
            assert 'panicked at' not in (root/'gateway.log').read_text()
            assert hashlib.file_digest(path.open('rb'),'sha256').hexdigest()==hashes[file.name]
            return dict(n=n,state=state,rep=rep,bytes=file.stat().st_size,readyMs=ready*1000,samplesKiB=points,
                        **{k:statistics.median(s[k] for s in points[4:])/1024 for k in point})
        finally:
            gw.stop()
            gw.signer.close()


hashes={}
with tempfile.TemporaryDirectory() as td, (out/'samples.jsonl').open('x') as dest:
    folder=Path(td)
    for n in (0,5000,15000,25000):
        states=['immediate','pending','late'] if n else ['empty']
        for state in states:
            path=folder/f'{state}-{n}'
            generate(path,n,state)
            hashes[path.name]=hashlib.file_digest(path.open('rb'),'sha256').hexdigest()
            with path.open('rb') as src, gzip.open(out/(path.name+'.jsonl.gz'),'wb',compresslevel=1) as dst:
                shutil.copyfileobj(src,dst)
        for rep in range(3):
            for state in states[rep:]+states[:rep]:
                row=measure(folder/f'{state}-{n}',rep,state,n)
                print(json.dumps(row),file=dest,flush=True)
(out/'inputs.json').write_text(json.dumps(hashes,indent=2))
