import collections, hashlib,json,os
from pathlib import Path
r=Path(os.environ['RUNNER_TEMP']); name=os.environ['SUBSCRIPTION_NAME']
traces=[json.loads(p.read_text()) for p in (r/'diagnostics').glob('**/node-traces/*.json')]
base={x['index']:x for x in traces};a=json.loads((r/'automerge-results.json').read_text());g=json.loads((r/'gemini-results.json').read_text())
assert len(a)==len(g) and len(base)==len(traces)
gby={n['index']:n for n in g}; valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'}
rows=[];matched=0
for x in sorted(a,key=lambda n:n['index']):
 t=base.get(x['index']); other=gby.get(x['index']); same=bool(t and other and t.get('name')==x.get('name')==other.get('name') and t.get('server')==x.get('server')==other.get('server'))
 matched+=same
 checks={c['platform']:valid.get(c.get('outcome')) for c in (t if same else {}).get('unlock',[])}
 ev={z['host']:z.get('status') or z.get('error') for z in x.get('events',[])}
 rows.append([x['index'],checks.get('netflix'),x.get('netflix'),ev.get('www.netflix.com'),checks.get('chatgpt_web'),x.get('chatgpt'),ev.get('chat.openai.com'),checks.get('gemini'),other.get('studio'),other.get('gemini'),other.get('error')])
summary={'subscription':name,'sha256':hashlib.sha256((r/'snapshot').read_bytes()).hexdigest(), 'baseline_exit':int((r/'baseline-exit').read_text()), 'automerge_exit':int((r/'automerge-exit').read_text()),'gemini_guest_exit':int((r/'gemini-exit').read_text()),'baseline_nodes':len(base),'nodes':len(a),'identity_matched':matched,'automerge_adapter_errors':sum(bool(n.get('adapter_error')) for n in a),'guest_errors':sum(bool(n.get('error')) for n in g), 'studio_counts':dict(collections.Counter(n.get('studio') or 'error' for n in g)), 'gemini_counts':dict(collections.Counter(n.get('gemini') or 'error' for n in g))}
fields=['index','base_netflix','automerge_netflix','netflix_http_or_error','base_chatgpt','automerge_chatgpt','chatgpt_http_or_error','base_gemini','guest_studio','guest_gemini','guest_error']
(r/'paired-summary.json').write_text(json.dumps({'summary':summary,'fields':fields,'rows':rows},ensure_ascii=False,indent=2))
print('::notice::PAIRED_SUMMARY '+json.dumps(summary,separators=(',',':')))
for i in range(0,len(rows),8):
 text=json.dumps({'subscription':name,'fields':fields,'rows':rows[i:i+8]},ensure_ascii=False,separators=(',',':'));assert len(text)<3900
 print('::notice::PAIRED_EVIDENCE '+text)
with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:f.write('## Comparison\n```json\n'+json.dumps(summary,indent=2)+'\n```\n')
