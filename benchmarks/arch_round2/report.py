"""Verify production adapter decisions against frozen ARCH-1, excluding ephemeral IDs."""
import collections
import gzip
import json
from pathlib import Path
import re
from statistics import median
import sys
import os
from statistics import linear_regression

BASE = Path(__file__).resolve().parent
OLD = BASE.parent / 'arch_round1/results'
R = BASE / 'results/release'
sys.path.insert(0, str(BASE.parent / 'round3'))
from analysis import rows, phase
os.environ.setdefault("ASP_BENCH_OUT", str(R))
import sample

out = ['# ARCH-07 至 ARCH-11 Release 验证', '',
       'Linux，启用 security-pii。行为参照 ARCH-1 发布二进制的冻结记录。吞吐和长稳均重新启动两版网关。', '']
for name in ('pii-tests','wire'):
    data = json.loads((R/(name+'.json')).read_text())
    assert data['successful'] and not data['skipped'] and data['testsRun'] == {'pii-tests':20, 'wire':16}[name]
    out.append(f"- {name} 通过 {data['testsRun']} 项。")
out += ['', '## 冻结样本对照', '', '| 夹具 | 记录 | 差异 |', '|---|---:|---:|']


def projection(folder, name):
    data = rows(folder / (name + '.jsonl'))
    if name == 'rag':
        return [(x['i'], x['label'], x['status'], len(x['removed']), x['visible']) for x in data]
    keys = {
        'tool': 'i label status arg_mask return_mask blocked arg_same return_same',
        'direct': 'i source label status dispatch changed',
        'stream': 'case n window status blocked done masked residual prefix',
    }.get(name)
    if keys:
        return [[x.get(k) for k in keys.split()] for x in data]
    return data


summary = {}
for name in 'pii joint direct stream rag flow tool grants'.split():
    ref = projection(OLD, name)
    new = projection(R, name)
    assert len(ref) == len(new) > 0, name
    mismatches = [i for i, (x, y) in enumerate(zip(ref, new)) if x != y]
    summary[name] = {'records': len(ref), 'different': mismatches}
    out.append(f'| {name} | {len(ref)} | {len(mismatches)} |')
out.append(f"| 合计 | {sum(v['records'] for v in summary.values())} | {sum(len(v['different']) for v in summary.values())} |")
out += ['', 'PII、联合策略、RAG 到模型链路及工具授权计数逐条比较。其余按 projection 的稳定字段比较，排除随机标识及耗时。']


def journal(folder, name):
    return [x['event'] for x in rows(folder / (name + '.audit.gz'))]


def ids(folder, name):
    groups = collections.defaultdict(list)
    for e in journal(folder, name):
        if e['decision'] == 'deny':
            groups[e['requestId']].append(e['policyId'])
    return list(groups.values())


def correlated(folder):
    grouped = collections.defaultdict(list)
    for e in journal(folder, 'instructions'):
        grouped[e['requestId']].append((e['kind'], e.get('decision'), e.get('policyId')))
    assert len(grouped) == 416
    assert all(sum(item[0]=='piiInspection' for item in events)==1 for events in grouped.values())
    return collections.Counter(tuple(events) for events in grouped.values())


assert correlated(R) == correlated(OLD)
out.append('416 组 LLM 授权与检查有序事件序列分布一致，每组恰有一次 PII 检查。')
for label in ['instructions', 'tool']:
    assert ids(OLD, label) == ids(R, label), label


def removed_rules(folder):
    rule = {f['chunkId']: f['ruleId'] for e in journal(folder, 'rag')
            for f in e['details'].get('findings', []) if f['kind'] == 'IndirectPromptInjection'}
    return [rule[c] for x in rows(folder/'rag.jsonl') for c in x['removed']]


assert removed_rules(OLD) == removed_rules(R)
out += ['', '指令和工具拒止规则按串行请求顺序比对，RAG 通过各轮 chunkId 关联移除规则。', '',
        '## 强审计存储预留', '', '| 情形 | 放行 | 放行路由落盘 | 拒止落盘 | 拒止溢出 | 漏放 |', '|---|---:|---:|---:|---:|---:|']
for label, blocked in [('standard', 20), ('extreme', 160)]:
    calls = [x for x in rows(R/'requests.jsonl') if x['label'] == label]
    events = journal(R, label)
    assert all(x['status'] in (200, 403) and x['dispatch'] == int(x['status'] == 200) for x in calls)
    assert sum(x['status'] == 403 for x in calls) == blocked
    groups = collections.defaultdict(set)
    for seq, e in enumerate(events, 1):
        key = (e['decision'], e['policyId'])
        assert e['sequence'] == seq and e['requestId'] not in groups[key]
        groups[key].add(e['requestId'])
    ack = groups['allow', 'audit:required:model']
    denied = groups['deny', 'security:required-audit-unavailable']
    route_denied = groups['deny', 'routing:dispatch:attempt:0']
    assert len(ack) == len(calls) - blocked
    assert ack == groups['allow', 'routing:dispatch:attempt:0']
    log = gzip.open(R/(label + '.log.gz'), 'rt').read()
    line, = [s for s in log.splitlines() if 'managed audit drained' in s]
    metrics = dict((k, int(v)) for k, v in re.findall(r'(\w+)=(\d+)', line))
    overflow = metrics['required_denial_overflows']
    assert metrics['reserve_bytes'] == 314573 and overflow == blocked - len(denied)
    assert metrics['priority_overflows'] == 2 * blocked - len(denied) - len(route_denied)
    assert metrics['committed'] == len(events)
    if label == 'standard':
        assert overflow == 0 and denied == route_denied
    else:
        assert metrics['writable_bytes'] == 0 and overflow > 0
    summary[label] = dict(allowed=len(ack), blocked=blocked, persisted=len(denied), overflow=overflow)
    out.append(f'| {label} | {len(ack)} | {len(ack)}/{len(ack)} | {len(denied)}/{blocked} | {overflow} | 0 |')

out += ['', '两个 1 MiB 分段，保留 3,600 秒，预留 314,573 字节。极限情形打满物理上限后，拒止事件不能全部写入，缺失数量与溢出计数逐项核对。', '',
        '## 同机性能对照', '',
        '两档均启用 JWT、模型策略和强审计。PII 档使用 Native 引擎，L3 另启用输入、输出规则和流式检查。4 worker、C64、短 SSE，每档 8 对 AB/BA 交替样本，每轮预热 256、正式采样 3072。'
        '吞吐与 ΔP99 分别取中位数，ΔP99 为同轮相对直连的全响应时间差。变化取配对比率中位数。', '',
        '| 档位 | ARCH1 QPS | ARCH2 QPS | 吞吐变化 | ARCH1 ΔP99 ms | ARCH2 ΔP99 ms | ΔP99 变化 |',
        '|---|---:|---:|---:|---:|---:|---:|']
observations = []
for batch, folder in [('', R)]:
    pairs = rows(folder / 'pairs.jsonl.gz')
    assert len(pairs) == 64
    for level in ['PII', 'L3']:
        trials = []
        for name in ['arch1', 'arch2']:
            runs = [x for x in pairs if x['mode'] == name + '-' + level]
            measurements = []
            for rep in range(8):
                cohort = [x for x in runs if x['rep'] == rep]
                assert [v['side'] for v in cohort] == ['direct','asp']
                assert all(len(v['rows']) == 3072 and len(v['warm']['rows']) == 256
                           and all(row[3] for row in v['warm']['rows']) for v in cohort)
                d, g = map(phase, cohort)
                assert not (d[2] or g[2])
                measurements.append([g[0], g[1][2] - d[1][2]])
            trials.append(measurements)
        cells = []
        changes = []
        for i in (0, 1):
            a, b = [[z[i] for z in trial] for trial in trials]
            change = median(100 * (y/x - 1) for x, y in zip(a, b))
            changes.append(change)
            cells.extend([f'{median(a):.3f}', f'{median(b):.3f}', f'{change:+.2f}%'])
        summary[batch+level] = {'trials':trials, 'change_pct':changes}
        out.append('| ' + batch + level + ' | ' + ' | '.join(cells) + ' |')
        if changes[0] < -3 or changes[1] > 5:
            observations.append(batch + level + ' 超出建议观察阈值。')
out.extend(['', '仅作性能观察，不构成统计非劣证明。建议观察阈值为配对吞吐下降不超过 3%，ΔP99 增加不超过 5%。' + ''.join(observations)])
out += ['', '## 标准负载 RSS', '',
        '标准 LLM 回环 C32、4 worker，各持续 300 秒，按 30 ≤ t < 300 秒的采样做最小二乘拟合。'
        '无全量内容检测或强审计。按旧、新二进制顺序运行，单次差异不足以确定因果。', '',
        '| 进程 | 成功 | 失败 | RSS 起点 → 终点 MiB | 峰值 MiB | RSS 斜率 MiB/min | 匿名页斜率 MiB/min | 文件页斜率 MiB/min |',
        '|---|---:|---:|---:|---:|---:|---:|---:|']
for batch, folder in [('', R)]:
    for label in ['arch1-steady','arch2-steady']:
        mem = sample.metrics(folder, label, 300)
        summary[label] = mem
        assert not mem['errors']
        data = [x for x in rows(folder/(label+'.jsonl')) if 30 <= x['t'] < 300]
        assert len(data) >= 260
        assert all(sum(t.startswith('agentgateway-') for t in x['threads']) == 4 for x in data)
        for k in ('RssAnon','RssFile'):
            mem[k + '_median'] = median(x[k]/1024 for x in data)
            mem[k] = linear_regression([x['t']/60 for x in data], [x[k]/1024 for x in data]).slope
        out.append(f"| {batch}{label} | {mem['ok']} | {mem['errors']} | {mem['start']:.2f} → {mem['end']:.2f} | {mem['peak']:.2f} | {mem['slope']:+.5f} | {mem['RssAnon']:+.5f} | {mem['RssFile']:+.5f} |")
    shutdown = rows(folder/'shutdown.jsonl')
    assert len(shutdown) == 15 and all(x['code'] == 0 for x in shutdown)
    out += ['', f'受测进程正常退出 {len(shutdown)}/{len(shutdown)}。']
above = [key for key, value in summary.items() if value.get('slope', 0) > .125]
old, new = summary['arch1-steady'], summary['arch2-steady']
out += ['', 'RSS 观察上限为 +0.125 MiB/min。' + ('超出上限的运行包括 ' + '、'.join(above) if above else '两版均在上限内') + '。',
        '', '预热后各项常驻内存单独统计，单位 MiB。峰值和中位数不可相加归因。', '',
        '| 指标 | ARCH1 | ARCH2 | 差值 |', '|---|---:|---:|---:|']
for key, name in [('peak', 'RSS 峰值'), ('RssAnon_median', '匿名页中位数'), ('RssFile_median', '文件页中位数')]:
    out.append(f'| {name} | {old[key]:.3f} | {new[key]:.3f} | {new[key]-old[key]:+.3f} |')
out += ['', '文件页常驻量受映射与触页情况影响，匿名页包含分配器保留页面。单次进程对照无法确定常驻量差异的具体成因，也无法排除更长时间的内存增长。']
(R/'comparison.json').write_text(json.dumps(summary, indent=2)+'\n')
(BASE/'report.md').write_text('\n'.join(out)+'\n')
assert all(not x.get('different') for x in summary.values())
