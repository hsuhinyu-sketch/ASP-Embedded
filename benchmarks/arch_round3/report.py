"""Recompute all reported figures from local snapshots."""
from pathlib import Path
from statistics import median
import json
import re
import sys

HERE = Path(__file__).resolve().parent
R = HERE / 'results'
NEW = R / 'release'
OLD = HERE.parent / 'arch_round2/results/release'
sys.path.insert(0, str(HERE.parent / 'round3'))
from analysis import rows, phase

out = ['# ARCH-3 受控执行与任务授权回归', '',
       '本地 Linux。MCP JSON-RPC 单目标与扇出共用按值消费的发送绑定，统一已有信息流规则的目标计算，在工具任务最终 HTTP 发送前复查会话登记和有效性。', '',
       '## 测试', '', '| 套件 | 通过 | 失败 | 忽略 |', '|---|---:|---:|---:|']
for name in ('default', 'runtime', 'mcp'):
    log = (R / (name+'.log')).read_text()
    counts = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored', log)
    assert counts and 'test result: FAILED' not in log
    out.append('| ' + name + ' | ' + ' | '.join(str(sum(map(int, group))) for group in zip(*counts)) + ' |')
assert (R/'profiles.log').read_text().count('Finished `dev`') == 7
for name in ('wire','security','sampling','workflow','restricted','output','durable'):
    tests = json.loads((R/(name+'.json')).read_text())
    assert tests['successful'] and tests['testsRun'] and not tests['skipped']
    out.append(f"| Release {name} | {tests['testsRun']} | 0 | 0 |")
out += ['', '工作流与持久化套件有继承用例，避免跨套件合计为独立样本。durable 测试的持久化对象是 A2A 任务。']

if (R/'previous-output.json').exists() and (R/'before-wait').exists():
    prior = json.loads((R/'previous-output.json').read_text())
    assert prior['successful'] and prior['testsRun'] == 8 and not prior['skipped']
    counts = [len(json.loads((R/'before-wait'/name).read_text())['failures'])
              for name in ('old-output.json', 'arch3.json')]
    durable = json.loads((R/'before-wait/arch3-durable.json').read_text())
    assert len(durable['failures']) == 1
    out += ['', '## 输出审计读取时序', '',
            f'原测试在响应返回后立即读文件，ARCH-2 和 ARCH-3 分别有 {counts[0]}/8、{counts[1]}/8 项缺少预期的异步观察记录。'
            '测试改为最多等待 2 秒，按作用域读取足量完整 JSONL 事件后执行原断言。未重发业务请求，未改变刷盘策略。'
            '调整后两版均通过 8/8。结果说明在该等待范围内可读取事件，不保证响应返回时普通观察事件已持久化。', '',
            '持久化工作流初次检查时有 1/7 项在撤销后只读到 destination。按同一上下文摘要等待 revoke 完整记录后，保留最终事件顺序和原始授权断言，复测 7/7 通过。初次日志见 results/before-wait。']


def tools(folder):
    records = rows(folder/'tool.jsonl')
    for item in records:
        item.pop('ns')
    return records

assert len(tools(NEW)) == 520 and tools(NEW) == tools(OLD)
assert rows(NEW/'grants.jsonl') == rows(OLD/'grants.jsonl') == [
    dict(issued=520, consumed=520, executions=520, distinct=520)]
shutdown = rows(NEW/'shutdown.jsonl')
assert sorted(v['label'] for v in shutdown) == ['arch2','arch3','tool'] and all(v['code']==0 for v in shutdown)
out += ['', '## 工具回放', '', '对照 ARCH-2，520 条 MCP 工具记录逐条排除耗时后完全一致。签发、消费、执行、不同凭证数各 520。此项验证既有请求与结果处理契约。', '',
        '## 同机 MCP 性能观察', '', '4 worker，Enforce，已初始化会话的 echo 工具，回环 Mock。每档 8 对交替运行，单轮预热 256，正式 3,072。未启用全量内容检测、强审计或任务工作流。ΔP99 为全响应 P99 减同轮直连 P99。各列分别取中位数，变化列取逐对变化百分比的中位数。', '',
        '| 并发 | ARCH-2 QPS | ARCH-3 QPS | 吞吐变化 | ARCH-2 ΔP99 ms | ARCH-3 ΔP99 ms | ΔP99 变化 |',
        '|---|---:|---:|---:|---:|---:|---:|']
runs = rows(NEW/'pairs.jsonl.gz')
assert len(runs) == 64
for c in (16,64):
    trials = []
    for name in ('arch2','arch3'):
        pairs = []
        for rep in range(8):
            pair = [v for v in runs if (v['c'], v['mode'], v['rep']) == (c, name, rep)]
            assert [v['side'] for v in pair] == ['direct','asp']
            assert all(len(v['rows'])==3072 and len(v['warm']['rows'])==256 and all(x[3] for x in v['warm']['rows']) for v in pair)
            direct, gateway = map(phase, pair)
            assert not direct[2] and not gateway[2]
            pairs.append((gateway[0], gateway[1][2] - direct[1][2]))
        trials.append(pairs)
    cells = [str(c)]
    for i in (0,1):
        a,b = [[pair[i] for pair in series] for series in trials]
        change = median(100*(y/x-1) for x,y in zip(a,b))
        cells += [f'{median(a):.3f}',f'{median(b):.3f}',f'{change:+.2f}%']
    out.append('| ' + ' | '.join(cells) + ' |')
out += ['', '预热与正式采样均无失败。短测不构成统计非劣或长期内存稳定性证明。未覆盖外部生产服务、跨节点任务一致性和 Android。']
(HERE/'report.md').write_text('\n'.join(out)+'\n')
