import collections,hashlib,json,os
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']);nodes=json.loads((root/'selector-results.json').read_text())
traces=[json.loads(p.read_text()) for p in (root/'diagnostics').glob('**/node-traces/*.json')];base={r['index']:r for r in traces}
assert len(base)==len(traces)
mapping={'chatgpt':'chatgpt_web','claude':'claude','claude-api':'claude','gemini':'gemini','youtube':'youtube','netflix':'netflix','disney-plus':'disney','max':'hbomax','prime-video':'prime_video','spotify':'spotify','tiktok':'tiktok','bahamut':'bahamut'}
valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'}
targets=collections.defaultdict(list);counts=collections.Counter();matched=0
for n in sorted(nodes,key=lambda x:x['index']):
    t=base.get(n['index']);same=bool(t and t['name']==n['name'] and t['server']==n['server']);matched+=same
    checks={c['platform']:valid.get(c.get('outcome')) for c in (t if same else {}).get('unlock',[])}
    for x in n['results']:
        p=x['profile'];kind=x['kind'];check=x['check']; key=p+'/'+kind
        counts[kind+'/'+check['status']]+=1
        targets[key].append([n['index'],checks.get(mapping.get(p)),check['status'],check.get('observed_status') or None,check.get('body_matched')])
s={'subscription':os.environ['SUBSCRIPTION_NAME'],'sha256':hashlib.sha256((root/'snapshot').read_bytes()).hexdigest(),
 'baseline_exit':int((root/'baseline-exit').read_text()),'selector_exit':int((root/'selector-exit').read_text()),'baseline_nodes':len(traces),'selector_nodes':len(nodes),'identity_matched':matched,'adapter_errors':sum(bool(n.get('adapter_error')) for n in nodes),
 'target_count':len(targets),'records':sum(map(len,targets.values())),'status_counts':dict(counts)}
(root/'selector-summary.json').write_text(json.dumps({'summary':s,'mapping':mapping,'targets':targets},ensure_ascii=False,indent=2))
print('::notice::SELECTOR_SUMMARY '+json.dumps(s,ensure_ascii=False,separators=(',',':')))
keys=sorted(targets)
# Seven or fewer annotations to avoid the 10-per-step Actions limit.
for start in range(0,len(keys),3):
  text=json.dumps({'subscription':s['subscription'],'fields':['index','nodechecker','status','http','body_match'],'targets':{k:targets[k] for k in keys[start:start+3]}},ensure_ascii=False,separators=(',',':'))
  assert len(text.encode())<3800
  print('::notice::SELECTOR_EVIDENCE '+text)
with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:f.write('## Selector comparison\n```json\n'+json.dumps(s,ensure_ascii=False,indent=2)+'\n```\n')
