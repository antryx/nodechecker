import concurrent.futures,json,os,subprocess
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']);nodes=json.loads((root/'bridge-manifest.json').read_text())
expected={'Netflix','Disney+','YouTube Premium','TikTok','Spotify','Prime Video','Max','Hulu','Paramount+','Apple TV+','BBC iPlayer','DAZN','Abema','ChatGPT','Claude','Gemini','Microsoft Copilot','Reddit'}
def run(n):
 out={k:n[k] for k in ('index','name','server')};out['results']=[]
 try:
  p=subprocess.run([str(root/'gsnode-probe'),n['address']],capture_output=True,text=True,timeout=130,env={'PATH':'/usr/bin:/bin','HOME':str(root)})
  if p.returncode:raise ValueError('adapter exit')
  value=json.loads(p.stdout);r=value['results'];assert len(r)==18 and {x['provider'] for x in r}==expected
  assert all(x['status'] in {'unlocked','blocked','failed','original','web_only','app_only','other'} for x in r)
  out.update(results=r,http=value['http'] or [],trace_skipped=value['trace_skipped'])
 except (AssertionError,KeyError,ValueError,TypeError,subprocess.TimeoutExpired):out['adapter_error']=True
 return out
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as p:results=list(p.map(run,nodes))
(root/'gsnode-results.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
print('nodes',len(results),'records',sum(len(n['results']) for n in results),'adapter_errors',sum(bool(n.get('adapter_error')) for n in results))
