"""Compare only unique full label/host/port/protocol matches, not array order."""
import collections, hashlib, json, os, re
from pathlib import Path
from urllib.parse import urlsplit
root=Path(os.environ['RUNNER_TEMP'])
rows=json.loads((root/'nekospeed-results.json').read_text())
traces=[json.loads(p.read_text()) for p in (root/'diagnostics').glob('**/node-traces/*.json')]

def norm_type(t):
    t=(t or '').lower()
    return {'hy2':'hysteria2','shadowsocks':'ss','shadowsocksr':'ssr'}.get(t,t)
def tracekey(t):
    try:
        u=urlsplit('//'+t.get('server',''))
        host=(u.hostname or '').lower().rstrip('.')
        port=str(u.port or '')
    except ValueError: return None
    return (t.get('name',''),host,port,norm_type(t.get('type')))
def nekokey(n):
    host=n.get('server','').strip('[]').lower().rstrip('.')
    return (n.get('name',''),host,str(n.get('port','')),norm_type(n.get('type')))
by_base=collections.defaultdict(list);by_other=collections.defaultdict(list)
for t in traces: by_base[tracekey(t)].append(t)
for n in rows: by_other[nekokey(n)].append(n)
matched={}
for k,ns in by_other.items():
    bs=by_base.get(k,[])
    if k and all(k) and len(bs)==len(ns)==1: matched[ns[0]['index']]=bs[0]
mapping={'youtube':'youtube','netflix':'netflix','disney_plus':'disney',
         'bilibili':'bilibili_hkmctw','tiktok':'tiktok','dazn':'dazn',
         'abema':'abema','bahamut':'bahamut','spotify':'spotify',
         'openai':'chatgpt_web','copilot':'copilot','gemini':'gemini','claude':'claude'}
valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'}
nekovalid={'unlock','pending','senttocn','failed','reqfailed','na'}
statuses=collections.Counter(); targets=collections.defaultdict(list)
for n in sorted(rows,key=lambda r:r['index']):
    t=matched.get(n['index'])
    checks={c.get('platform'):valid.get(c.get('outcome')) for c in (t or {}).get('unlock',[])}
    for res in (n.get('media') or [])+(n.get('ai') or []):
        platform=res.get('platform'); status=res.get('status')
        if platform not in {'youtube','netflix','disney_plus','bilibili','tiktok','dazn','abema','bahamut','spotify','openai','copilot','gemini','llama','claude','perplexity','sora','grok'}: continue
        if status not in nekovalid: status='na'
        statuses[status]+=1
        region=res.get('region') or None
        if region and not re.fullmatch(r'[A-Za-z]{2,3}',region): region=None
        targets[platform].append([n['index'],t['index'] if t else None,checks.get(mapping.get(platform)),status,region])
summary={'subscription':os.environ['SUBSCRIPTION_NAME'],
    'snapshot_sha256':hashlib.sha256((root/'snapshot').read_bytes()).hexdigest(),
    'baseline_exit_code':int((root/'baseline-exit').read_text()),
    'nekospeed_exit_code':int((root/'nekospeed-exit').read_text()),
    'baseline_nodes':len(traces),'nekospeed_nodes':len(rows),'uniquely_matched_nodes':len(matched),
    'unmatched_nekospeed_nodes':len(rows)-len(matched),
    'node_initialization_errors':sum(bool(n.get('error')) for n in rows),
    'platforms_recorded':len(targets),'platform_records':sum(len(v) for v in targets.values()),
    'nekospeed_status_counts':dict(statuses)}
(root/'nekospeed-summary.json').write_text(json.dumps({'summary':summary,'mapping':mapping,'targets':targets},ensure_ascii=False,indent=2),encoding='utf8')
print('::notice::NEKOSPEED_SUMMARY '+json.dumps(summary,ensure_ascii=False,separators=(',',':')))
keys=sorted(targets)
for start in range(0,len(keys),6):
    values={k:targets[k] for k in keys[start:start+6]}
    text=json.dumps({'subscription':summary['subscription'],'fields':['nekospeed_index','nodechecker_index','nodechecker_outcome','nekospeed_status','nekospeed_region'],'targets':values},ensure_ascii=False,separators=(',',':'))
    assert len(text)<3900
    print('::notice::NEKOSPEED_EVIDENCE '+text)
with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf8') as f:
    f.write('## NekoSpeed unlock-only comparison\n```json\n'+json.dumps(summary,ensure_ascii=False,indent=2)+'\n```\n')
