import concurrent.futures,json,os,subprocess
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']);nodes=json.loads((root/'bridge-manifest.json').read_text())
expected={'chatgpt','claude','gemini','flow','pixverse'}
def run(n):
 out={k:n[k] for k in ('index','name','server')};out['results']=[]
 try:
  address=n['address'];host,port=address.rsplit(':',1)
  assert host=='127.0.0.1' and 1<=int(port)<=65535
  p=subprocess.run([os.environ['NODE_BIN'],str(root/'youyu-adapter.cjs'),port],capture_output=True,text=True,timeout=125,env={'PATH':'/usr/bin:/bin','HOME':str(root),'LC_ALL':'C'})
  if p.returncode: raise ValueError('adapter exit')
  rows=json.loads(p.stdout)
  assert len(rows)==5 and {r['provider'] for r in rows}==expected
  assert all(r['status'] in {'available','blocked','timeout','failed'} and r['reachability'] in {'ok','guarded','blocked','unknown'} and (r['httpCode'] is None or isinstance(r['httpCode'],int) and 100<=r['httpCode']<=599) for r in rows)
  out['results']=rows
 except (AssertionError,KeyError,ValueError,AttributeError,subprocess.TimeoutExpired):out['adapter_error']=True
 return out
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as p:results=list(p.map(run,nodes))
(root/'youyu-results.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
print('nodes',len(results),'records',sum(len(n['results']) for n in results),'adapter_errors',sum(bool(n.get('adapter_error')) for n in results))
