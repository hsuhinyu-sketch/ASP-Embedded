"""Generate detail tables from the reviewed JSON, without re-rounding inputs."""
from pathlib import Path
import json,sys
report=json.loads(Path(sys.argv[1]).read_text())
cells={k:v['median'] for k,v in report['cells'].items()}
def header(title,h):
    print('\n## '+title+'\n')
    print('|'+h+'|')
    print('|---|'+'---:|'*h.count('|'))
def row(*args):
    print('|'+ '|'.join(map(str,args))+'|')
def show(x):
    return f'{x:.2f}'
def quant(item):
    return ' / '.join(map(show,item['p']))
print('# ARCH-4.5.6 诊断明细\n\n除百分比、条数和 QPS 外均为 µs。以各轮统计量的中位数报告。分位数组为 P50 / P95 / P99。各分量单独取中位数，比例之和可能与 100% 有微小差异。')
header('原版 → 诊断版','场景|QPS|附加 P50|附加 P99|配对 QPS 变化|配对附加 P99 变化|敏感性提示')
for k,m in cells.items():
    a,b=m['perf']['stock'],m['perf']['trace']
    q,t=m['change']
    row(k, f"{a['qps']:.1f} → {b['qps']:.1f}",
        *[f"{a['added'][i]:.1f} → {b['added'][i]:.1f}" for i in [0,2]],
        f'{q:+.2f}%',f'{t:+.2f}%','有' if k in report['alerts'] else '无')
header('每条命令等待分位','场景|阶段|总等待|投递到出队|同步|ACK 到接收')
for k,m in cells.items():
    for stage,s in m['phases']['stages'].items():
        row(k,stage,*(quant(s[tag]) for tag in ['total','queue','sync','ackToRecv']))
header('分量占全部提交等待的百分比','场景|进入|投递到出队|暂存|余批|编码检查|写入|同步|后检查|ACK 分发|ACK 到接收|退出')
for k,m in cells.items():
    row(k,*map(show,m['phases']['share'].values()))
header('已去重的物理批次，含初始化和预热','场景|批数|平均条数|每批同步|正式段投递至出队与先前同步重叠比例')
for k,m in cells.items():
    p=m['phases']
    row(k,p['batchCount'],show(p['batchMean']),quant(p['syncPerPhysicalGroup']),show(p['queueOverSync'])+'%')
header('正式请求的本地时间，区间为提交入口至返回','场景|Begin 至 Start 返回|Begin 至最后返回|四项提交时长之和|Finish 与 Deliver 重叠数（轮中位数）')
for k,m in cells.items():
    p=m['phases']
    row(k,*(quant(p[tag]) for tag in ['beginThroughStart','beginThroughLast','summedWait']),p['finishDeliverOverlap'])
header('C1 本地阶段返回晚于客户端观测的可证下界，合计两轮','场景|客户端观测|样本|Begin|Start|Finish|Deliver')
for k,v in report['cells'].items():
    if not k.endswith('-1'):
        continue
    for event in v['median']['phases']['serial']:
        row(k,event,1024,*[sum(r['phases']['serial'][event][s] for r in v['runs']) for s in ['Begin','Start','Finish','Deliver']])
