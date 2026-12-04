import collections,hashlib,json,os
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']); nodes=json.loads((root/'lmc999-results.json').read_text())
traces=[json.loads(x.read_text()) for x in (root/'diagnostics').glob('**/node-traces/*.json')]
base={x['index']:x for x in traces}; assert len(base)==len(traces) and len({x['index'] for x in nodes})==len(nodes)
mapping={'ChatGPT':'chatgpt_web','Gemini':'gemini','Claude':'claude','Prime Video':'prime_video','Viu.com':'viu','Dazn':'dazn','Bilibili HKMCTW':'bilibili_hkmctw','Abema':'abema','Hami Video':'hamivideo','4GTV':'4gtv','KKTV':'kktv','Paramount+':'paramount','Peacock':'peacock','Hotstar':'hotstar','U-NEXT':'unext','LineTV':'linetv'}
valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'}
matched=0; counts=collections.Counter(); contradictions=collections.Counter(); values=collections.defaultdict(list)
for row in sorted(nodes,key=lambda r:r['index']):
 t=base.get(row['index']); same=bool(t and t.get('name')==row.get('name') and t.get('server')==row.get('server')); matched+=same
 checks={c['platform']:valid.get(c.get('outcome')) for c in (t if same else {}).get('unlock',[])}
 for r in row['results']:
  counts[r['status']]+=1
  if r['status'] in ('YES','NO') and r['curl_failures']: contradictions[r['name']]+=1
  values[r['name']].append([row['index'],checks.get(mapping.get(r['name'])),r['status'],r.get('region') or None,r['curl_failures'],r['curl_calls']])
summary={'subscription':os.environ['SUBSCRIPTION_NAME'],'snapshot_sha256':hashlib.sha256((root/'snapshot').read_bytes()).hexdigest(),'baseline_nodes':len(traces),'target_nodes':len(nodes),'matched_identity':matched,'adapter_errors':sum(bool(x.get('adapter_error')) for x in nodes),'records':sum(len(x['results']) for x in nodes),'status_counts':dict(counts),'yes_or_no_with_curl_failures':dict(contradictions)}
result={'summary':summary,'fields':['index','nodechecker','upstream','region','curl_failed','curl_calls'],'targets':values}
(root/'lmc999-summary.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
print('::notice::LMC999_SUMMARY '+json.dumps(summary,separators=(',',':')))
entries=list(values.items())
for i in range(0,len(entries),3):
 payload=json.dumps({'subscription':summary['subscription'],'targets':dict(entries[i:i+3])},separators=(',',':'))
 assert len(payload)<3900
 print('::notice::LMC999_EVIDENCE '+payload)
