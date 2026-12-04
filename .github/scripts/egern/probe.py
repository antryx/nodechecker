import concurrent.futures,json,os,re,subprocess
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']);nodes=json.loads((root/'bridge-manifest.json').read_text());source=os.environ['EGERN_SOURCE'];adapter=os.environ['EGERN_ADAPTER'];node=os.environ['NODE_BIN']
expected={'B站大陆','B站港澳台','ChatGPT Web','ChatGPT iOS','YouTube Premium','Spotify'}
def run(n):
 out={k:n[k] for k in ('index','name','server')};out['results']=[]
 try:
  p=subprocess.run([node,adapter,source,n['address']],capture_output=True,text=True,timeout=35,env={'PATH':'/usr/bin:/bin','HOME':str(root)})
  if p.returncode:raise ValueError('adapter exit')
  value=json.loads(p.stdout);r=value['results'];assert len(r)==6 and {x['provider'] for x in r}==expected
  assert all(x['status'] in {'YES','NO','ERR','ISP','BLOCK'} and (x['region'] is None or re.fullmatch('[A-Z]{2,3}',x['region'])) for x in r)
  assert all(x['provider'] in expected and re.fullmatch('error|[1-5][0-9]{2}',x['status']) and x['count']==1 for x in value['http'])
  out.update(results=r,http=value['http'],trace_skipped=value['traceSkipped'])
 except (AssertionError,KeyError,TypeError,ValueError,subprocess.TimeoutExpired):out['adapter_error']=True
 return out
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as p:results=list(p.map(run,nodes))
(root/'egern-results.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
print('nodes',len(results),'records',sum(len(n['results']) for n in results),'adapter_errors',sum(bool(n.get('adapter_error')) for n in results))
