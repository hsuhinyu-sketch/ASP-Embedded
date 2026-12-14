"""Optional balanced order sensitivity check, independent of the release gate."""
import gzip
import hashlib
import json
import math
import statistics
import subprocess
from pathlib import Path
import run

base=Path('benchmarks/round2')
out=base/'diagnostics'/'order'
out.mkdir(parents=True,exist_ok=True)
run.OUT=out
variants={
    'R1':base/'bin/asp-round1',
    'R1-strip':base/'bin/asp-round1-stripped',
    'R2':Path('target/round2-fat/release/ai-security-platform'),
    'Thin':base/'bin/asp-thin',
}
def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

hashes={label:digest(path) for label,path in variants.items()}
assert hashes['R1']==Path('benchmarks/round1/results/binary.log').read_text().split()[1]
record=(base/'results/binary.log').read_text()
assert all(hashes[label] in record for label in ['R2','Thin'])
(out/'sha256.json').write_text(json.dumps(hashes,indent=2))
# Every variant occurs once at each position and each ordered adjacent pair occurs once.
orders=[[0,1,3,2],[1,2,0,3],[2,3,1,0],[3,0,2,1]]
summaries=[]
with gzip.open(out/'raw.jsonl.gz','wt') as f:
    for block,order in enumerate(orders):
        for position,index in enumerate(order):
            label=list(variants)[index]
            run.BIN=variants[label].resolve()
            with run.setup(f'{block}-{label}') as (gateway,mock,spec,direct):
                for stream in ([False,True] if block%2==0 else [True,False]):
                    kind='SSE' if stream else 'LLM'
                    payload=dict(spec,body=run.llm(stream=stream),marker='hello' if stream else 'local',
                                 pid=gateway.process.pid,c=16,warm=64,samples=1024)
                    result=subprocess.check_output([run.LOAD],input=json.dumps(payload),text=True,timeout=60)
                    warm,formal=map(json.loads,result.splitlines())
                    run.emit(f,label=label,kind=kind,block=block,position=position,warm=warm,**formal)
                    valid=sorted(t[1] for t in formal['rows'] if t[3])
                    row=dict(label=label,kind=kind,block=block,position=position,
                             qps=len(valid)/formal['seconds'],errors=len(formal['rows'])-len(valid),
                             p99=valid[math.ceil(.99*len(valid))-1]/1e6)
                    summaries.append(row)
                    print(json.dumps(row),flush=True)
(out/'summary.json').write_text(json.dumps(summaries,indent=2))
lines=['# 交替顺序复测','',
       '本项仅检验顺序和轮长敏感性，独立于封板脚本，不替换主报告任何样本。Enforce，无持久审计，16 并发。每个版本在每个排序位置出现一次，每轮使用新网关，LLM 和 SSE 顺序按轮交替。每路径预热 1,024 次后采 16,384 次。表中为 4 轮中位数。相对变化先按轮计算再取中位数。R1-strip 由同一 R1 文件用 GNU strip 生成。','',
       '| 路径 | 版本 | 成功 QPS | 相对同轮 R1 | P99 ms | 失败 |','| --- | --- | ---: | ---: | ---: | ---: |']
for kind in ['LLM','SSE']:
    for label in variants:
        def get(name):
            return [v for v in summaries if v['kind']==kind and v['label']==name]
        group=get(label)
        med=statistics.median
        diff=med((x['qps']/y['qps']-1)*100 for x,y in zip(group,get('R1')))
        lines.append(f"| {kind} | {label} | {med(v['qps'] for v in group):.0f} | {diff:+.2f}% | {med(v['p99'] for v in group):.3f} | {sum(v['errors'] for v in group)} |")
lines+=['','四轮结果不足以证明统计等效。比较仅涵盖两条本机 Mock 路径。原始分轮记录见 summary.json 与 raw.jsonl.gz。']
(out/'report.md').write_text('\n'.join(lines)+'\n')
