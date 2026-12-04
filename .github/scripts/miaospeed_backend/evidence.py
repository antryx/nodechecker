"""Publish only indexed, sanitized backend outputs and node-checker outcomes."""
import os,json,pathlib,collections
p=pathlib.Path(os.environ['RUNNER_TEMP']); data=json.loads((p/'backend-result.json').read_text())
traces=[json.loads(f.read_text()) for f in (p/'diagnostics').glob('**/node-traces/*.json')]
base={r['index']:r for r in traces}; assert len(base)==len(traces)==data['nodes']
valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'}
mapping={'Youtube':'youtube','Disney+':'disney','OpenAI':'chatgpt_web','Claude':'claude','Netflix':'netflix','Bilibili':'bilibili_hkmctw','Copilot':'copilot','TikTok':'tiktok','Viu':'viu'}
targets={k:[] for k in mapping}
for row in data['rows']:
 checks={c['platform']:valid.get(c.get('outcome')) for c in base[row['index']].get('unlock',[])}
 for k,v in mapping.items(): targets[k].append([row['index'],checks.get(v),row['values'][k],row['valid_vendor_identity']])
summary={k:v for k,v in data.items() if k not in ('rows','bad_proxy')}
summary['bad_proxy']=data['bad_proxy']
summary['vendor_failures']=[[r['index'],r['node_type']] for r in data['rows'] if not r['valid_vendor_identity']]
summary['vendor_success_types']=dict(collections.Counter(r['node_type'] for r in data['rows'] if r['valid_vendor_identity']))
print('::notice::MIAOBACK_SUMMARY '+json.dumps(summary,ensure_ascii=False,separators=(',',':')))
keys=list(mapping)
for i in range(0,len(keys),3):
 payload=json.dumps({'subscription':data['subscription'],'targets':{k:targets[k] for k in keys[i:i+3]}},ensure_ascii=False,separators=(',',':'))
 assert len(payload)<3900
 print('::notice::MIAOBACK_EVIDENCE '+payload)
