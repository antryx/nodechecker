import collections,hashlib,json,os
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']);nodes=json.loads((root/'gsnode-results.json').read_text());traces=[json.loads(p.read_text()) for p in (root/'diagnostics').glob('**/node-traces/*.json')];base={r['index']:r for r in traces};assert len(base)==len(traces)
mapping={'Netflix':'netflix','Disney+':'disney','YouTube Premium':'youtube','TikTok':'tiktok','Spotify':'spotify','Prime Video':'prime_video','Max':'hbomax','Hulu':'hulu','Paramount+':'paramount','Apple TV+':None,'BBC iPlayer':None,'DAZN':'dazn','Abema':'abema','ChatGPT':'chatgpt_web','Claude':'claude','Gemini':'gemini','Microsoft Copilot':'copilot','Reddit':None}
valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'};targets=collections.defaultdict(list);counts=collections.Counter();http=collections.Counter();matched=0
for n in sorted(nodes,key=lambda n:n['index']):
 t=base.get(n['index']);same=bool(t and t['name']==n['name'] and t['server']==n['server']);matched+=same
 checks={c['platform']:valid.get(c.get('outcome')) for c in (t if same else {}).get('unlock',[])}
 for x in n['results']:
  counts[x['status']]+=1;targets[x['provider']].append([n['index'],checks.get(mapping[x['provider']]),x['status'],x.get('region') or None])
 for x in n.get('http',[]):http[(x['provider'],x['method'],x['status'])]+=x['count']
s={'subscription':os.environ['SUBSCRIPTION_NAME'],'sha256':hashlib.sha256((root/'snapshot').read_bytes()).hexdigest(),'baseline_exit':int((root/'baseline-exit').read_text()),'gsnode_exit':int((root/'gsnode-exit').read_text()),'baseline_nodes':len(traces),'nodes':len(nodes),'matched_identity':matched,'adapter_errors':sum(bool(n.get('adapter_error')) for n in nodes),'target_count':len(targets),'records':sum(map(len,targets.values())),'status_counts':dict(counts),'trace_skipped':sum(n.get('trace_skipped',0) for n in nodes)}
(root/'gsnode-summary.json').write_text(json.dumps({'summary':s,'targets':targets,'http':[[*k,v] for k,v in sorted(http.items())]},ensure_ascii=False,indent=2))
print('::notice::GSNODE_SUMMARY '+json.dumps(s,ensure_ascii=False,separators=(',',':')))
for k in sorted(targets):
 text=json.dumps({'subscription':s['subscription'],'fields':['index','nodechecker','gsnode','region'],'targets':{k:targets[k]}},ensure_ascii=False,separators=(',',':'));assert len(text.encode())<3800
 print('::notice::GSNODE_EVIDENCE '+text)
with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:f.write('## Comparison\n```json\n'+json.dumps(s,ensure_ascii=False,indent=2)+'\n```\n')
