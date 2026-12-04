import collections,hashlib,json,os
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']);nodes=json.loads((root/'egern-results.json').read_text());traces=[json.loads(p.read_text()) for p in (root/'diagnostics').glob('**/node-traces/*.json')];base={r['index']:r for r in traces};assert len(base)==len(traces)
mapping={'B站大陆':'bilibili_cn','B站港澳台':'bilibili_hkmctw','ChatGPT Web':'chatgpt_web','ChatGPT iOS':'chatgpt_ios','YouTube Premium':'youtube','Spotify':'spotify'}
valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'};targets=collections.defaultdict(list);counts=collections.Counter();http=collections.Counter();matched=0
for n in sorted(nodes,key=lambda n:n['index']):
 t=base.get(n['index']);same=bool(t and t['name']==n['name'] and t['server']==n['server']);matched+=same
 checks={c['platform']:valid.get(c.get('outcome')) for c in (t if same else {}).get('unlock',[])}
 outcomes={x['provider']:x['status'] for x in n.get('http',[])}
 for x in n['results']:
  counts[x['status']]+=1;code=outcomes.get(x['provider']);http[(x['provider'],str(code or 'missing'))]+=1
  targets[x['provider']].append([n['index'],checks.get(mapping[x['provider']]),x['status'],x['region'],code])
s={'subscription':os.environ['SUBSCRIPTION_NAME'],'sha256':hashlib.sha256((root/'snapshot').read_bytes()).hexdigest(),'baseline_exit':int((root/'baseline-exit').read_text()),'egern_exit':int((root/'egern-exit').read_text()),'baseline_nodes':len(traces),'nodes':len(nodes),'matched_identity':matched,'adapter_errors':sum(bool(n.get('adapter_error')) for n in nodes),'target_count':len(targets),'records':sum(map(len,targets.values())),'status_counts':dict(counts),'trace_skipped':sum(n.get('trace_skipped',0) for n in nodes),'http_counts':[[*k,v] for k,v in sorted(http.items())]}
(root/'egern-summary.json').write_text(json.dumps({'summary':s,'targets':targets},ensure_ascii=False,indent=2))
print('::notice::EGERN_SUMMARY '+json.dumps(s,ensure_ascii=False,separators=(',',':')))
for k in sorted(targets):
 text=json.dumps({'subscription':s['subscription'],'fields':['index','nodechecker','egern','region','http'],'targets':{k:targets[k]}},ensure_ascii=False,separators=(',',':'));assert len(text.encode())<3800
 print('::notice::EGERN_EVIDENCE '+text)
with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:f.write('## Comparison\n```json\n'+json.dumps(s,ensure_ascii=False,indent=2)+'\n```\n')
