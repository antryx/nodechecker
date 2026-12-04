import collections,hashlib,json,os
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']);nodes=json.loads((root/'ipcheck-results.json').read_text()); traces=[json.loads(p.read_text()) for p in (root/'diagnostics').glob('**/node-traces/*.json')];base={r['index']:r for r in traces};assert len(base)==len(traces)
mapping={'Netflix':'netflix','DisneyPlus':'disney','PrimeVideo':'prime_video','YouTube':'youtube','TikTok':'tiktok','Reddit':None,'Max':'hbomax','Hulu':'hulu','DAZN':'dazn','DMM':'dmm','Bilibili':None,'TVB':'tvb','Bahamut':'bahamut','ChatGPT':'chatgpt_web','Sora':None,'Claude':'claude','Gemini':'gemini','AI-Studio':None,'Copilot':'copilot','Grok':None,'Perplexity':None,'Poe':None}
valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'};targets=collections.defaultdict(list);counts=collections.Counter();matched=0
for n in sorted(nodes,key=lambda n:n['index']):
 t=base.get(n['index']);same=bool(t and t['name']==n['name'] and t['server']==n['server']);matched+=same
 checks={c['platform']:valid.get(c.get('outcome')) for c in (t if same else {}).get('unlock',[])}
 for x in n['results']:
  counts[x['status']]+=1;targets[x['provider']].append([n['index'],checks.get(mapping.get(x['provider'])),x['status'],x.get('region') or None])
s={'subscription':os.environ['SUBSCRIPTION_NAME'],'sha256':hashlib.sha256((root/'snapshot').read_bytes()).hexdigest(),'baseline_exit':int((root/'baseline-exit').read_text()),'ipcheck_exit':int((root/'ipcheck-exit').read_text()),'baseline_nodes':len(traces),'nodes':len(nodes),'matched_identity':matched,'adapter_errors':sum(bool(n.get('adapter_error')) for n in nodes),'target_count':len(targets),'records':sum(map(len,targets.values())),'status_counts':dict(counts)}
(root/'ipcheck-summary.json').write_text(json.dumps({'summary':s,'targets':targets},ensure_ascii=False,indent=2))
print('::notice::IPCHECK_SUMMARY '+json.dumps(s,ensure_ascii=False,separators=(',',':')))
for k in sorted(targets):
 text=json.dumps({'subscription':s['subscription'],'fields':['index','nodechecker','ipcheck','region'],'targets':{k:targets[k]}},ensure_ascii=False,separators=(',',':'));assert len(text.encode())<3800
 print('::notice::IPCHECK_EVIDENCE '+text)
with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:f.write('## Comparison\n```json\n'+json.dumps(s,ensure_ascii=False,indent=2)+'\n```\n')
