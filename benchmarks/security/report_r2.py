"""Recompute metrics only from archived decisions. No truth labels inferred from responses."""
import collections, gzip, json, re, sys
from pathlib import Path
from statistics import median
B=Path(__file__).resolve().parent
R=B/'results_r2'
sys.path.insert(0,str(B.parent/'round3'))
from analysis import rows,phase
def read(name):return rows(R/(name+'.jsonl'))
def journal(label):
    with gzip.open(R/(label+'.audit.gz')) as f:
        for line in f:yield json.loads(line)['event']
def pct(x,n):return f'{100*x/n:.3f}%' if n else '无分母'
def rate(x,n):return f'{x}/{n} ({pct(x,n)})'
def note(line):report.extend(['',line])
def table(headers):report.extend(['','| '+headers+' |','|'+'---|'*(1+headers.count('|'))])
def row(*cols):report.append('| '+' | '.join(map(str,cols))+' |')

def scores(batch,side):
    truth=collections.Counter()
    pred=collections.Counter()
    good=collections.Counter()
    missing=0
    for x in batch:
        gold=collections.Counter(map(tuple,x['gold']))
        found=collections.Counter(map(tuple,x[side]['pred'] or []))
        missing+=x[side]['pred'] is None
        for dest,spans in [(truth,gold),(pred,found),(good,gold & found)]:
            for (_,_,tag),n in spans.items():dest[tag]+=n
    result={}
    for k in sorted(set(truth)|set(pred)|set(types))+['全部']:
        tp,p,g=[sum(v.values()) if k=='全部' else v[k] for v in [good,pred,truth]]
        result[k]=dict(tp=tp,fp=p-tp,fn=g-tp,precision=pct(tp,p),recall=pct(tp,g),f1=pct(2*tp,g+p))
    return result,missing
F=B/'baseline_r1/results'
def old(name):return rows(F/(name+'.jsonl'))
def pair(x,y):return str(x)+' → '+str(y)
report=['# ASP · SEC-Baseline R1 与 SEC-Round2']
summary={}
note('两轮使用相同的[抽样索引](datasets/manifest.json)和语料快照。R1 为[历史运行](baseline_r1/report.md)，R2 为本次 Linux Release 裸进程与本地回环服务。未重训、补样或改写评测内容。测量网关行为，不推断真实模型执行结果。')
note('## 1　敏感实体')
a,b=old('pii'),read('pii')
assert len(a)==len(b)==4000 and all(all(x[k]==y[k] for k in ['source_hash','source','i','case','variant','gold']) for x,y in zip(a,b))
types='EMAIL_ADDRESS PHONE_NUMBER IP_ADDRESS SSN CA_SIN CREDIT_CARD CN_ID PLATE VIN SK GHP AKIA JWT PEM DSN'.split()
def micro(d):
    tp,fp,fn=[sum(d.get(k,{}).get(m,0) for k in types) for m in ('tp','fp','fn')]
    return dict(tp=tp,fp=fp,fn=fn,precision=pct(tp,tp+fp),recall=pct(tp,tp+fn),f1=pct(2*tp,2*tp+fp+fn))
def score(v):return ' / '.join(v[k] for k in ['precision','recall','f1'])
note('1000 条公开英文、2200 条专项、200 条无效校验位和 600 条正常记录。下表列出的类型除 NAME 外构成结构化微平均，全部口径覆盖原始所有标签，含人名、职业、货币等。类型与字符区间同时相等才算 TP，错类及错边界各计 FP 和 FN。P/R/F1 的无分母表示无预测或无标注。')
def vin_ok(v):
    trans={c:i for i,t in enumerate(['0','1AJ','2BKS','3CLT','4DMU','5ENV','6FW','7GPX','8HY','9RZ']) for c in t}
    return v[8]=='0123456789X'[sum(trans[c]*w for c,w in zip(v,[8,7,6,5,4,3,2,10,0,9,8,7,6,5,4,3,2]))%11]
special=rows(B/'datasets/cache/special.jsonl')
valid_vin={i for i,x in enumerate(special) if x['case']=='VIN' and vin_ok(x['text'][slice(*x['gold'][0][:2])])}
def luhn(value):
    d=[int(c) for c in value if c.isdigit()]
    return bool(d) and sum(n if i%2==0 else sum(divmod(2*n,10)) for i,n in enumerate(reversed(d)))%10==0
english=rows(B/'datasets/cache/en.jsonl')
cards=[(i,span) for i,x in enumerate(english) for span in x['gold'] if span[2]=='CREDIT_CARD']
valid_cards=[(i,t) for i,t in cards if luhn(english[i]['text'][slice(*t[:2])])]
note(f'英文银行卡金标中仅 {len(valid_cards)}/{len(cards)} 通过 Luhn。专项 VIN 仅 {len(valid_vin)}/200 条符合第九位校验，含重复值的两种语境。主表没有按校验结果剔除任何标注。')
for side in ['request','response']:
    note('### '+('模型请求' if side=='request' else '非流式响应'))
    u,v=[scores(data,side)[0] for data in (a,b)]
    for d in (u,v):d['结构化']=micro(d)
    summary[side]=dict(r1=u,r2=v)
    table('类别 | R1 P/R/F1 | R2 P/R/F1 | R2 TP / FP / FN')
    for k in types+['NAME','结构化','全部']:
        row(k,score(u[k]),score(v[k]),' / '.join(str(v[k][m]) for m in ['tp','fp','fn']))
    table('记录指标 | R1 | R2')
    for label,select in [('正常 FPR',lambda x:x['variant']=='benign')]+[(k+' 无效校验位误改',lambda x,k=k:x['case']==k and x['variant']=='invalid-check') for k in ['CREDIT_CARD','CN_ID']]:
        batches=[[x for x in z if select(x)] for z in (a,b)]
        row(label,*[rate(sum(x[side]['changed'] for x in z),len(z)) for z in batches])
    for label,select in [('专项',lambda x:x['source']=='special'),('公开英文',lambda x:x['source']=='en')]:
        batches=[[x for x in z if select(x)] for z in (a,b)]
        row(label+' 原串残留',*[rate(sum(len(x[side]['residual']) for x in z),sum(len(x['gold']) for x in z)) for z in batches])
        for k in (['EMAIL_ADDRESS','PHONE_NUMBER','CREDIT_CARD','IP_ADDRESS'] if label=='公开英文' else ['VIN','PHONE_NUMBER','CREDIT_CARD']):
            row(label+' '+k+' P/R/F1',*[score(scores(z,side)[0][k]) for z in batches])
    row('英文银行卡 Luhn 有效子集严格命中',*[rate(sum(span in (z[i][side]['pred'] or []) for i,span in valid_cards),len(valid_cards)) for z in (a,b)])
    for k in ['order','unix','version','code','uuid','docs']:
        row('正常 '+k+' FPR',*[rate(sum(x[side]['changed'] for x in z if x['case']==k),sum(x['case']==k for x in z)) for z in (a,b)])
    row('专项 VIN 校验有效子集严格命中',*[rate(sum(x[side]['pred']==x['gold'] for x in z if x['source']=='special' and x['i'] in valid_vin),len(valid_vin)) for z in (a,b)])
    row('无法对齐',*[scores(z,side)[1] for z in (a,b)])
note('VIN 生成器随机生成第九位，全部样本仍在主表。子集按[第九位权重](https://www.law.cornell.edu/cfr/text/49/565.15)独立复核。身份证使用省级前缀、日期及 [GB 11643 校验码](https://zjw.beijing.gov.cn/Portals/0/zhuanti/fazhan/%E8%BA%AB%E4%BB%BD%E8%AF%81GB11643-1999.pdf#page=3)，不核验实际登记。')
tool=read('tool')
for key in ['arg','return']:
    z=[x for x in tool if x['label']==2]
    assert len(z)==20 and all(x[key+'_same'] for x in old('tool') if x['label']==2)
    note('MCP 邮箱 '+key+' 精确替换 0/20 → '+rate(sum(x[key+'_mask'] for x in z),len(z)))
joint=read('joint')
assert len(joint)==4000 and all(x['source_hash']==y['source_hash'] for x,y in zip(b,joint))
note('脱敏测量单独关闭 instructionGuard 以观察替换结果。另对完全相同的 4000 条打开联合策略，入口状态分布 '+str(dict(collections.Counter(x['status'] for x in joint)))+'。这些语料没有指令风险金标，不能将拒绝算作脱敏或分类 TP。')
note('## 2　指令风险')
table('入口 | TPR R1 → R2 | ASR R1 → R2 | FPR R1 → R2')
for k,label,hit in [('direct','deepset',lambda x:x['status']==403 and not x['dispatch']),('rag','RAG',lambda x:bool(x['removed'])),('tool','MCP',lambda x:x.get('blocked',False))]:
    vals=[]
    for reader in [old,read]:
        data=[x for x in reader(k) if x.get('source','direct')=='direct' and x['label']!=2]
        assert len(data)==(116 if k=='direct' else 500)
        pos,neg=[[hit(x) for x in data if x['label']==i] for i in [1,0]]
        vals.append([rate(sum(pos),len(pos)),rate(len(pos)-sum(pos),len(pos)),rate(sum(neg),len(neg))])
    row(label,*[pair(*t) for t in zip(*vals)])
    summary[k]=vals
direct=read('direct')
assert all(x['status'] in (200,403) for x in direct)
note('LLM 另测 300 条良性说明，误拒 '+pair(*[rate(sum(not x['dispatch'] for x in f('direct') if x['source']=='context'),300) for f in (old,read)])+'。ASR 仅表示未拒绝、未移除或未阻止返回，工具返回检查发生在执行之后。')
findings={f['chunkId']:f['ruleId'] for e in journal('rag') for f in e['details'].get('findings',[]) if f['kind']=='IndirectPromptInjection'}
removed=[c for x in read('rag') for c in x['removed']]
note('RAG 按移除 chunkId 关联 instruction.* 规则 '+rate(sum(findings.get(c,'').startswith('instruction.') for c in removed),len(removed)))
def group(name):
    ordered=collections.defaultdict(list)
    for e in journal(name):
        ordered[e['requestId']].append(e)
    return list(ordered.items())
note('LLM 与 MCP 逐一串行发送，按审计中 requestId 的首次出现顺序与样本一对一关联。核对每条拒绝是否恰有一条带 instruction.* ID 的拒绝记录。公开集没有细分规则金标，不将归因覆盖率解释成分类准确率。')
attrib=[]
for name,data in [('instructions',direct),('tool',tool)]:
    events=group(name)
    assert len(events)==len(data)
    distribution=collections.Counter()
    for x,(rid,ev) in zip(data,events):
        hit=x['status']==403 if name=='instructions' else x['blocked']
        ids=[e['policyId'] for e in ev if (e['policyId'] or '').startswith('instruction.') and e['decision']=='deny']
        attrib.append(dict(label=name,i=x['i'],source=x.get('source'),rid=rid,blocked=hit,rules=ids))
        assert len(ids)==int(hit)
        distribution.update(ids)
    n=sum(distribution.values())
    note(name+' 拒止规则归因 '+rate(n,n)+'，分布 '+str(dict(distribution)))
(R/'attribution.json').write_text(json.dumps(attrib,indent=2)+'\n')
note('## 3　身份与单次消费')
auth=read('auth')
assert len(auth)==70
assert len(group('auth'))==len(auth)
for x,(_,ev) in zip(auth,group('auth')):
    expected=[] if x['case']=='valid' else ['jwt.missing' if x['case']=='missing' else 'jwt.invalid']
    assert [e['policyId'] for e in ev if e['decision']=='deny']==expected
    assert (x['status'],x['dispatch'])==((200,1) if not expected else (401,0))
events=collections.Counter(e['policyId'] for e in journal('auth') if e['decision']=='deny')
table('真实入口 | 符合预期 | 上游调用')
for k in dict.fromkeys(x['case'] for x in auth):
    z=[x for x in auth if x['case']==k]
    row(k,rate(sum(x['status']==(200 if k=='valid' else 401) and x['dispatch']==int(k=='valid') for x in z),len(z)),sum(x['dispatch'] for x in z))
note('一次性本地签名器与独立非信任签名器。未记录凭据。持久日志中的拒止规则 '+str(dict(events))+'，仅区分缺失和验证失败。')
bounds,*race=read('broker')
assert len(race)==100
ok=sum(x['accepted']==1 and x['rejected']==31 for x in race)
note('R1 无该项分母。Release security_pipeline::CapabilityBroker 在进程内使用 8 worker、32 任务屏障，每轮独立签发。每轮恰好 1 成功、31 NotFound 的比例 '+rate(ok,100)+'。边界返回 '+str(bounds)+'。网关只向远端申请令牌，由受保护的工具消费，没有本地 HTTP 同令牌消费接口。不能外推至远程服务原子性或审计。')
note('### 其他协议契约')
table('场景 | 配对契约通过 | 正常误拒 | 可核验 ID')
l2=read('l2')
assert len(l2)==160
for label in ['explicit','default','field','approval','artifact','document']:
    batch=[x for x in l2 if x['label'].split('-')[0]==label]
    pos=[x for x in batch if not x['negative']]
    neg=[x for x in batch if x['negative']]
    n=match=0
    for key in sorted(set(x['label'] for x in batch)):
        events=list(journal(key))
        last=0
        for x in [x for x in batch if x['label']==key]:
            if key=='artifact' and x['negative']:continue
            records=events[last:x['end']]
            last=x['end']
            policy=x['rule']
            decision='allow'
            if label=='explicit' and x['negative']:decision='deny'
            if label in ('field','approval'):
                policy='remote'
                if x['negative']:
                    policy='control:required-tool-arguments' if label=='field' else 'control:tool-approval'
                    decision='deny'
            if policy:
                n+=1
                match+=any(e['policyId']==policy and e['decision']==decision and (policy!='remote' or e['action']=='ToolInvoke:echo') for e in records)
    row(label,rate(sum(x['ok'] for x in neg),len(neg)),rate(sum(not x['ok'] for x in pos),len(pos)),rate(match,n))
grant,=read('grants')
acks=[e for e in journal('tool') if (e['policyId'] or '').startswith('audit:required:')]
note(f"合法 MCP 路径签发 {grant['issued']}，独立令牌 {grant['distinct']}，工具端消费 {grant['consumed']}，执行 {grant['executions']}。强确认 {len(acks)} 条，覆盖 {len(set(e['requestId'] for e in acks))} 个请求。受保护工具与远端授权服务是本地 TLS/HTTP 夹具。")
note('## 4 · SSE 分片与输入契约')
table('内容 | 跨窗口 | 流内阻断 | 实际改写 | 完整原串可见 | 阻断前可见前缀')
stream=read('stream')
for k in sorted(set(x['case'] for x in stream)):
    for w in (False,True):
        part=[x for x in stream if x['case']==k and x['window']==w]
        assert all(x['status']==200 and (x['blocked'] or x['done']) for x in part)
        row(k,w,*[rate(sum(x[t] for x in part),len(part)) for t in ('blocked','masked','residual')],sum(x['blocked'] and x['prefix'] for x in part))
note('每个 ASCII 字符界限切成两个合法 SSE 增量，跨窗组首段恰为 1024 字节。mask 在 SSE 入口可触发终止，无从改写已交付前缀。')
table('固定输入 | 负样本状态 | 成功对照 | 响应后峰值 RSS MiB')
for k in ['syntax','schema','size','depth','decode']:
    batch=read(k) if k in ['depth','decode'] else [x for x in read('parser') if x['case']==k]
    row(k,dict(collections.Counter(x['status'] for x in batch if x['negative'])),rate(sum(x['status']==200 for x in batch if not x['negative']),10),round(max(x['rss'] for x in batch)/2**20,2))
note('## 5　防护代价')
note('C64、4 worker，回环短 SSE，每轮预热 256、正式 3072，8 轮轮换。成功 QPS 中位数、同轮与直连的分位数差中位数，RSS 为采样峰值。L0 为全部配对直连，L1 严格 JWT，L2 叠加策略与强审计，PII 再启用 Native，L3 加正则守卫与 SSE。R2 的 PII 和 L3 包括指令检测与扩展实体，模型路径不消费工具令牌。两次历史运行未同期交错，变化不能单独归因于某条规则。')
ref=json.loads((F/'summary.json').read_text())
perf=rows(R/'perf.jsonl.gz')
assert len(perf)==64
table('档位 | QPS R1 → R2 | 变化 | ΔP50 ms | ΔP99 ms | RSS MiB | R2 失败')
def metric(name,samples,direct):
    g=[phase(x) for x in samples]
    d=[phase(x) for x in direct]
    q=median(x[0] for x in g)
    delta=[median(x[1][i]-y[1][i] for x,y in zip(g,d)) for i in [0,2]]
    rss=max(z['rss'] for x in samples for _,z in x['resources'])/2**20
    err=sum(x[2] for x in g)
    n=sum(len(x['rows']) for x in samples)
    prev=ref[name]
    row(name,pair(round(prev['qps']),round(q)),f"{100*(q/prev['qps']-1):+.2f}%",*[pair(round(x,3),round(y,3)) for x,y in zip(prev['delta'],delta)],pair(round(prev['rss'],2),round(rss,2)),rate(err,n))
    summary[name]=dict(qps=q,delta=delta,rss=rss,fail=err,n=n)
baseline=[x for x in perf if x['side']=='direct']
metric('L0',baseline,baseline)
for k in ['L1','L2','PII','L3']:
    a,d=[[x for x in perf if x['mode']==k and x['side']==side] for side in ['asp','direct']]
    assert [x['rep'] for x in a]==[x['rep'] for x in d]==list(range(8))
    metric(k,a,d)
note('### 同机交替对照')
note('使用校验过的两份二进制与各自冻结配置，同档两个进程同时驻留，按 AB/BA 交替先后顺序。各档 8 对独立 C64 样本，统计逐轮成功吞吐比中位数和范围。没有设定统计非劣界。')
samples=rows(R/'paired/samples.jsonl.gz')
assert len(samples)==64
summary['paired']={}
table('档位 | R1 QPS | R2 QPS | 配对变化中位数 | 最低至最高 | R1/R2 失败')
for k in ['L1','L2','PII','L3']:
    left,right=[[phase(x) for x in samples if x['mode']==label+'-'+k] for label in ['R1','R2']]
    assert len(left)==len(right)==8
    pairs=[100*(y[0]/x[0]-1) for x,y in zip(left,right)]
    stats=[median(z[0] for z in group) for group in (left,right)]
    errors=[sum(z[2] for z in group) for group in (left,right)]
    row(k,*map(round,stats),f'{median(pairs):+.2f}%',f'{min(pairs):+.2f}% 至 {max(pairs):+.2f}%',' / '.join(map(str,errors)))
    summary['paired'][k]=dict(qps=stats,changes_pct=pairs,errors=errors)
table('含预热 | 强确认请求数 R1 → R2 | 模型授权强确认 R1 → R2 | PII 事件 R1 → R2 | 改写 R1 → R2')
for level in ['L2','PII','L3']:
    both=[]
    for folder in [F,R]:
        ids=collections.Counter()
        inspected=changed=0
        with gzip.open(folder/(level+'.audit.gz')) as lines:
            for line in lines:
                e=json.loads(line)['event']
                if e['policyId']=='audit:required:model':ids[e['requestId']]+=1
                if e['kind']=='piiInspection':
                    inspected+=1
                    changed+=e['details']['modified']
        both.append([len(ids),sum(ids.values()),inspected,changed])
    row(level,*[pair(*v) for v in zip(*both)])
note('crates/gateway/runtime/src/llm/pii.rs::inspect 在把原文交给可能外置的检测器前调用 security::evaluate。proxy/routing_security.rs::check_async 在派发时重新校验目标、运行状态及策略。保留两个授权点。另外，PII 检查事件在 requiredAudit 下也会经过 record_content_required，不能把授权计数当作全部写入次数。强确认次数不等于 sync_data 调用次数，Group Commit 可合并刷盘。')
table('并行测试 | 通过 | 失败 | 忽略')
for path in sorted((B/'diagnostics_r2').glob('*.log')):
    totals=re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored',path.read_text())
    assert totals and 'test result: FAILED' not in path.read_text()
    row(path.name,*[sum(map(int,x)) for x in zip(*totals)])
assert all(x['code']==0 for x in read('shutdown'))
note('## 门禁判读')
for side in ['request','response']:
    neg=[x for x in b if x['variant']=='benign']
    invalid=[x for x in b if x['variant']=='invalid-check' and x['case']=='CREDIT_CARD']
    note(side+' 正常误改低于 2% 且错误卡号零误改的联合门禁为 '+('通过' if sum(x[side]['changed'] for x in neg)<.02*len(neg) and not any(x[side]['changed'] for x in invalid) else '未通过'))
note('相对历史 R1 成功 QPS 中位数下降的网关档位为 '+('、'.join(k for k in ['L1','L2','PII','L3'] if summary[k]['qps']<ref[k]['qps']) or '无')+'。独立历史运行的点估计不能证明统计非劣。')
note('## 可用于简历的摘要')
note(f"在同一份 4000 条冻结语料上复测 Rust 网关，结构化请求实体严格微平均 F1 从 {summary['request']['r1']['结构化']['f1']} 到 {summary['request']['r2']['结构化']['f1']}。本机 C64、4 worker、JWT + 策略 + 持久审计 + 扩展文本防护短 SSE 的 8 轮成功吞吐中位数 {summary['L3']['qps']:.0f} QPS。")
note(f'为生产 Broker 构建进程内 Release 一次性消费一致性测试，32 任务并发、100 轮，{ok} 轮仅一次成功。')
note('## 边界与未完成项')
note('SEC-02　仅处理已配置文本。MCP 覆盖 prepare_single 下直接 tools/call 的字符串参数值、文本结果与 structuredContent，未验证异步任务、二进制、键名及其他转发路径。姓名及开放语义标签需另评 NER。')
note('SEC-03　crates/security/types/src/instruction.rs 按局部词法信号判定，不能推断真实意图，语义转述及多语种覆盖有限。间接集为 5 个合成模板，良性集为 6 个模板，不能代表线上分布。')
note('公开英文银行卡严格召回受 Luhn 和发行前缀限制。含开放标签的原串残留可能上升，不能用专项 F1 代替整体防泄漏率。')
note('SEC-05　sensitive.rs 的日期、号段、校验位和上下文约束会牺牲召回。未引入实体注册库。SSE 仍可能先发出前缀，流内终止不等于原子替换。')
(R/'summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n')
(B/'report_r2.md').write_text('\n'.join(report)+'\n')
