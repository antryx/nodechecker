import collections,json,os,re
from pathlib import Path
root=Path(os.environ['EVIDENCE_DIR'])
logs=list(root.glob('**/lmc999-logs/*.log'))
assert logs, 'no diagnostic logs'
summary=collections.defaultdict(lambda: collections.Counter())
per_node=collections.defaultdict(list)
for path in sorted(logs):
 m=re.fullmatch(r'(\d{3})-(.+)\.log',path.name); assert m,path
 idx=int(m.group(1)); name=m.group(2)
 for line in path.read_text().splitlines():
  match=re.fullmatch(r'CURL host=([A-Za-z0-9.\-]+) exit=(\d+) http=(none|[\d,]+)',line)
  if not match: continue
  host,exit_code,code=match.groups()
  # HTTP values can include proxy CONNECT responses, redirect hops and target response.
  key=f'{host} exit={exit_code} http={code}'
  summary[name][key]+=1
  per_node[name].append([idx,host,int(exit_code),code])
result={'summary':{k:dict(v) for k,v in summary.items()},'per_node':per_node}
Path(os.environ['RUNNER_TEMP'],'lmc999-evidence.json').write_text(json.dumps(result,indent=2))
for name in sorted(per_node):
 payload=json.dumps({'subscription':os.environ['SUBSCRIPTION_NAME'],'function':name,'requests':per_node[name]},separators=(',',':'))
 assert len(payload)<3900
 print('::notice::LMC999_HTTP '+payload)
