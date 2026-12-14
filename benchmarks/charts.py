"""Small standalone SVG charts with no network or plotting dependency."""
from html import escape

def plot(path, title, labels, series, unit):
    width, height = 820, 310
    left, top, bottom, right = 82, 64, 262, 788
    colors = ['#09675e', '#a64e16', '#374ba4']
    data = [y for _, ys in series for y in ys if y is not None]
    if not data:
        return
    peak = max(data) * 1.08 or 1
    def x(i):
        return left + i*(right-left)/(len(labels)-1)
    def y(v):
        return bottom - v*(bottom-top)/peak
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
           '<rect width="100%" height="100%" rx="10" fill="#f7fafc"/>',
           '<g font-family="sans-serif" font-size="13" fill="#21344b">',
           f'<text x="20" y="30" font-size="16" font-weight="bold">{escape(title)} ({unit})</text>']
    for tick in range(5):
        val = peak*tick/4
        pos = y(val)
        svg.append(f'<path stroke="#d6e0e8" d="M{left} {pos} H{right}"/>')
        svg.append(f'<text x="{left-10}" y="{pos+4}" text-anchor="end">{val:,.2f}</text>')
    for i,label in enumerate(labels):
        if label:
            svg.append(f'<text x="{x(i)}" y="286" text-anchor="middle">{label}</text>')
    for j,(name,ys) in enumerate(series):
        color = colors[j]
        svg.append(f'<text x="{450+j*115}" y="30" fill="{color}">● {escape(name)}</text>')
        points = ' '.join(f'{x(i):.2f},{y(v):.2f}' for i,v in enumerate(ys) if v is not None)
        svg.append(f'<polyline fill="none" stroke="{color}" stroke-width="2.4" points="{points}"/>')
        if len(ys) < 10:
            for i,v in enumerate(ys):
                if v is not None:
                    svg.append(f'<circle cx="{x(i)}" cy="{y(v)}" r="4" fill="{color}"><title>{v:.3f}</title></circle>')
    path.write_text('\n'.join(svg+['</g></svg>']))

def charts(r, summary, full):
    levels=[1,16,64,256]
    for name,title,unit,metric in [('qps','LLM throughput by concurrency','req/s',lambda x:x['qps']),
                                   ('tail','LLM P99 by concurrency','ms',lambda x:x['ms'][2]),
                                   ('errors','LLM errors by concurrency','%',lambda x:100*x['errors']/x['n'])]:
        series=[(mode,[metric(summary[f'LLM {mode} {c}']['asp']) for c in levels])
                for mode in ['audit','shadow','enforce']]
        plot(r/(name+'.svg'), title, levels, series, unit)
    plot(r/'rss.svg','LLM C32 RSS by elapsed time',[f'{t:.0f}s' if i%50==0 or i==len(full)-1 else ''
                                                   for i,(t,_) in enumerate(full)],
         [('enforce',[v for _,v in full])],'MiB')
