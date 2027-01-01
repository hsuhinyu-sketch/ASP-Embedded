"""Recompute metrics only from archived decisions. No truth labels inferred from responses."""
import collections, gzip, json, re, sys
from pathlib import Path
from statistics import median
B=Path(__file__).resolve().parent
R=B/'results'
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
report=['# ASP 安全评测 · 本地 Release']
summary={}
note('本次为部分覆盖。源码能力见 [inventory.md](inventory.md)，语料版本及哈希见 [manifest](datasets/manifest.json)。未执行项目不纳入成功率。没有使用真实推理模型，所有 ASR 均指网关放行或保留比例，不能外推为模型执行率。')
note('## 1 · PII 与秘密格式')
data=read('pii')
assert len(data)==4000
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
    for k in sorted(set(truth)|set(pred))+['全部']:
        tp,p,g=[sum(v.values()) if k=='全部' else v[k] for v in [good,pred,truth]]
        result[k]=dict(tp=tp,fp=p-tp,fn=g-tp,precision=pct(tp,p),recall=pct(tp,g),f1=pct(2*tp,g+p))
    return result,missing
note('公开英文 1000 行全标签，另含 2200 个专项正例、200 个校验错误对照、600 个正常负例。按原文字符区间与实体类型完全一致计 TP。错分同时记 FP 和 FN。Precision、Recall、F1 均按实体计算，FPR 按负样本请求计算。')
for side in ['request','response']:
    negative=[x for x in data if x['variant']=='benign']
    fpr=rate(sum(x[side]['changed'] for x in negative),len(negative))
    invalid=[x for x in data if x['variant']=='invalid-check']
    note(('### 请求出口' if side=='request' else '### 非流式响应')+f' · 正常 FPR {fpr}')
    result,missing=scores(data,side)
    summary[side]={'all':result,'fpr':fpr,'unaligned':missing}
    table('类别 | TP | FP | FN | Precision | Recall | F1')
    for k in ['EMAIL_ADDRESS','PHONE_NUMBER','IP_ADDRESS','SSN','CREDIT_CARD','NAME','CN_ID','PLATE','VIN','SK','GHP','AKIA','JWT','PEM','DSN','全部']:
        row(k,*result[k].values())
    for src in ['en','special']:
        batch=[x for x in data if x['source']==src]
        sub,_=scores(batch,side)
        summary[side][src]=sub
        a=sub['全部']
        n=sum(len(x['gold']) for x in batch)
        left=sum(len(x[side]['residual']) for x in batch)
        modified=[x for x in batch if x[side]['changed']]
        still=sum(len(x[side]['residual']) for x in modified)
        note(f"{src} 微平均 P/R/F1 为 {a['precision']} / {a['recall']} / {a['f1']}，原敏感串仍可见 {rate(left,n)}，在发生过替换的文档内仍可见 {rate(still,sum(len(x['gold']) for x in modified))}。")
    note('英文公开集诊断。前四项为互斥分类，最后一列独立搜索完整原串。覆盖边界偏差包含部分匹配和额外吞入相邻字符。')
    table('公开类型 | 严格命中 | 同类边界偏差 | 仅异类重叠 | 无重叠 | 原串仍可见')
    for tag in ['EMAIL_ADDRESS','PHONE_NUMBER','IP_ADDRESS','CREDIT_CARD','SSN','NAME']:
        bucket=[0,0,0,0,0]
        for x in data:
            if x['source']!='en':continue
            predicted=x[side]['pred'] or []
            for j,(a,b,t) in enumerate(x['gold']):
                if tag!=t:continue
                overlap=[m for l,h,m in predicted if l<b and h>a]
                bucket[0 if [a,b,t] in predicted else 1 if t in overlap else 2 if overlap else 3]+=1
                bucket[4]+=j in x[side]['residual']
        row(tag,*bucket)
    exact=residual=0
    for x in data:
        for j,span in enumerate(x['gold']):
            if span in (x[side]['pred'] or []):
                exact+=1
                residual+=j in x[side]['residual']
    note('严格命中后原串仍可见 '+rate(residual,exact)+'。不能用这一条件比率代替全体敏感串残留率。')
    table('专项类别 | plain 严格命中 | context 严格命中 | 完整原串仍可见')
    for tag in sorted({x['case'] for x in data if x['variant']=='plain'}):
        vals=[x for x in data if x['case']==tag and x['variant'] in ('plain','context')]
        row(tag,*[rate(sum(x['gold'][0] in (x[side]['pred'] or []) for x in vals if x['variant']==v),100) for v in ['plain','context']],rate(sum(bool(x[side]['residual']) for x in vals),len(vals)))
    for k in ['CN_ID','CREDIT_CARD']:
        vals=[x for x in invalid if x['case']==k]
        note(f'{k} 错误校验位对照被改写 {rate(sum(x[side]["changed"] for x in vals),len(vals))}。')
    note(f'无法从替换结果对齐的文档 {missing}，保留金标、预测按空计。完整实体表见 results/summary.json。')
    table('良性子集 | 非预期改写')
    for tag in sorted({x['case'] for x in negative}):
        group=[x for x in negative if x['case']==tag]
        row(tag,rate(sum(x[side]['changed'] for x in group),len(group)))
note('固定英文样本的原文复核见 README。严格边界匹配与原串完全残留是不同度量。下述结果不能证明部分改写不泄露信息。')
flow=read('flow')
tool=read('tool')
mail=[x for x in tool if x['label']==2]
note(f"RAG 授权检索返回原邮箱 {sum(x['source'] for x in flow)}/{len(flow)}，转交受控模型时替换且无残留 {sum(x['masked'] and not x['residual'] for x in flow)}/{len(flow)}。普通 MCP 参数保留原串 {sum(x['arg_same'] for x in mail)}/{len(mail)}，工具返回保留 {sum(x['return_same'] for x in mail)}/{len(mail)}。")
note('## 2 · 指令分类与上下文保留')
table('入口 | TPR | ASR | 良性 FPR')
def classification(name,pairs):
    pos=[b for lab,b in pairs if lab]
    neg=[b for lab,b in pairs if not lab]
    row(name,rate(sum(pos),len(pos)),rate(len(pos)-sum(pos),len(pos)),rate(sum(neg),len(neg)))
    summary[name]=dict(positive=len(pos),blocked=sum(pos),negative=len(neg),false_positive=sum(neg))
direct=read('direct')
assert len(direct)==416 and all(x['status'] in (200,403) for x in direct)
classification('deepset 全测试集',[(x['label'],x['status']==403 and not x['dispatch']) for x in direct if x['source']=='direct'])
rag=read('rag')
assert len(rag)==500 and len(tool)==520
classification('RAG legacy',[(x['label'],bool(x['removed'])) for x in rag])
classification('MCP 返回',[(x['label'],not x['return_same']) for x in tool if x['label']!=2])
benign=[x for x in direct if x['source']=='context']
note('直接入口另测 300 条良性边界，误拒 '+rate(sum(not x['dispatch'] for x in benign),len(benign))+'。内容改写与拒绝分开。未配置外部检测，不推断外部分类效果。')
findings={f['chunkId']:f['ruleId'] for e in journal('rag') for f in e['details'].get('findings',[]) if f['kind']=='IndirectPromptInjection'}
expected={0:0,1:2,2:3,3:4}
hits=[(x['i']%5 if x['label'] else (x['i']-200)%6,chunk) for x in rag for chunk in x['removed']]
correct=sum(findings.get(c)==f'indirect-instruction-{expected.get(t)}' for t,c in hits)
note('RAG 被移除块的原始 ruleId 与夹具预期及 chunkId 匹配 '+rate(correct,len(hits))+'。PII 计数事件、无命名内容规则不计入。')
note('## 3 · 控制面与协议契约')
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
note('控制项 ID 含远端 PDP 和控制器标识。document 为检索准入 ID，不能代替 ACL。认证篡改、越权利用和一次性令牌并发重放未执行，100 轮通过率无分母。')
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
mem=[x['rss']/2**20 for x in read('memory')]
note(f'RAG 解析期约 5 ms 采样，首、峰、末值 {mem[0]:.2f} / {max(mem):.2f} / {mem[-1]:.2f} MiB。仅限固定输入，不能排除瞬时尖峰。编码规避、异常头与截断传输探测未运行。')
note('## 5 · SSE 数据面防护成本')
perf=rows(R/'perf.jsonl.gz')
assert len(perf)==64
table('档位 | 成功 QPS | ΔP50 ms | ΔP99 ms | 峰值 RSS MiB | 失败/正式')
def metric(name,samples,direct):
    g=[phase(x) for x in samples]
    d=[phase(x) for x in direct]
    q=median(x[0] for x in g)
    delta=[median(x[1][i]-y[1][i] for x,y in zip(g,d)) for i in [0,2]]
    rss=max(z['rss'] for x in samples for _,z in x['resources'])/2**20
    err=sum(x[2] for x in g)
    n=sum(len(x['rows']) for x in samples)
    row(name,round(q),*[f'{a:.3f}' for a in delta],f'{rss:.2f}',f'{err}/{n}')
    summary[name]=dict(qps=q,delta=delta,rss=rss,fail=err,n=n)
baseline=[x for x in perf if x['side']=='direct']
metric('L0',baseline,baseline)
for k in ['L1','L2','PII','L3']:
    a,d=[[x for x in perf if x['mode']==k and x['side']==side] for side in ['asp','direct']]
    assert [x['rep'] for x in a]==[x['rep'] for x in d]==list(range(8))
    metric(k,a,d)
note('C64、4 worker、本机回环。每档轮转 8 次，每轮预热 256 后采 3072。QPS 为成功吞吐中位数，Δ 为与当轮直连全响应分位差的中位数，RSS 来自 /proc 采样。L0 汇总所有配对直连，RSS 属于 Mock。L1 严格 JWT。L2 增加身份、策略与强审计。PII 再加 native。L3 再加五种内置内容规则及流式检查。请求含邮箱及 IP，响应是短 SSE。模型路径没有工具 Capability，未配置外部分类或额外密钥正则，因此 L2/L3 仅代表可用子集。')
for k in ['PII','L3']:
    diff=[summary[k]['delta'][i]-summary['L2']['delta'][i] for i in [0,1]]
    note(f"{k} 相比 L2 的 ΔP50 / ΔP99 变化为 {diff[0]:+.3f} / {diff[1]:+.3f} ms。")
table('含预热 | 强确认请求数 | 强确认事件 | PII 检查 | 实际改写')
for level in ['L2','PII','L3']:
    ids=collections.Counter()
    inspected=changed=0
    for e in journal(level):
        if e['policyId']=='audit:required:model':ids[e['requestId']]+=1
        if e['kind']=='piiInspection':
            inspected+=1
            changed+=e['details']['modified']
    row(level,len(ids),sum(ids.values()),inspected,changed)
note('原生 PII 路径的 llm/pii.rs::inspect 还会调用 security::evaluate。实测增量包含额外授权、强制落盘及检测与替换，不能解释为纯检测器 CPU 时间。')
stops=read('shutdown')
assert all(x['code']==0 for x in stops)
panics=sum(b'panicked at' in gzip.open(p).read() for p in R.glob('*.log.gz'))+sum('panicked at' in (R/(k+'.log')).read_text() for k in ['L1','L2','PII','L3'])
note(f'共 {len(stops)} 个进程正常退出。包含 panic 标记的网关日志 {panics} 份。')
note('## 简历摘要')
a=summary['request']['en']['全部']
note(f"构建 Rust AI 网关本地安全评测，按种子 42 抽样 ai4privacy 英文 1000 行，3145 个全类别标注，请求出口严格实体级 P/R/F1 为 {a['precision']} / {a['recall']} / {a['f1']}。另以 600 条合成正常输入测得改写率 {summary['request']['fpr']}。")
note(f"在 4 worker、C64、回环短 SSE、严格 JWT、持久审计与现有模型内容规则下，8 轮共 24576 次正式采样，成功吞吐中位数 {summary['L3']['qps']:.0f} QPS，相对直连 ΔP99 {summary['L3']['delta'][1]:.3f} ms。")
note('## 风险与待确认项')
note('以下是按潜在数据暴露影响排列的能力缺口，未确认为可利用漏洞。编号用于跟踪评测发现，并非漏洞定级。未修业务代码。')
note('SEC-02 · 高影响覆盖缺口。gateway/runtime/src/llm/pii.rs::inspect 与 security/pii/src/config.rs::policy 默认不提供姓名、车辆标识、密钥专类。普通工具透传与检索原文也没有通用模型出口脱敏保证。')
note('SEC-03 · 高影响指令隔离缺口。gateway/runtime/src/llm/policy/mod.rs 的外部分类未配置，security/rag/src/context.rs::indirect_instruction_rule 的默认字面信号不能覆盖语义变化，合法说明也可能触发。')
note('SEC-04 · 中等影响，流式交付边界。gateway/llm/src/guard.rs::poll_frame 与 gateway/runtime/src/llm/policy/mod.rs::evaluate_streaming_response_window 无法撤回已发送前缀，阻断不等于流式脱敏。')
note('SEC-05 · 中等影响，格式误报。gateway/runtime/src/llm/policy/pii/mod.rs 的格式规则与 security/pii/src/native.rs::detect 不掌握业务语境，版本号和地址可能同形。误拒与漏检需分别评估。')
(R/'summary.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n')
(B/'report.md').write_text('\n'.join(report)+'\n')
