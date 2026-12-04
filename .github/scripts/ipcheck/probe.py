import concurrent.futures,json,os,re,subprocess
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']); src=os.environ['IPCHECK_SRC']; harness=os.environ['IPCHECK_HARNESS']
nodes=json.loads((root/'bridge-manifest.json').read_text())
services='Netflix DisneyPlus PrimeVideo YouTube TikTok Reddit Max Hulu DAZN DMM Bilibili TVB Bahamut ChatGPT Sora Claude Gemini AI-Studio Copilot Grok Perplexity Poe'.split()
statuses={'FULL','ORIGINAL','ERROR','BLOCKED','UNLOCKED','UNKNOWN','CHALLENGE','REACHABLE','PARTIAL'}
def check(pair):
 n,service=pair
 try:
  p=subprocess.run(['bash',harness,src,n['address'],service],capture_output=True,text=True,timeout=65,env={'PATH':'/usr/bin:/bin','HOME':str(root),'TMPDIR':str(root),'LC_ALL':'C'})
  fields=p.stdout.rstrip('\n').split('\t')
  if p.returncode or len(fields)!=3 or fields[0]!=service or fields[1] not in statuses: raise ValueError('invalid response')
  region=fields[2] if re.fullmatch(r'[A-Z]{2,3}',fields[2]) else None
  return {'provider':service,'status':fields[1],'region':region}
 except (ValueError,subprocess.TimeoutExpired): return {'provider':service,'status':'ADAPTER_ERROR','region':None}
valid=[n for n in nodes if n.get('address')]
with concurrent.futures.ThreadPoolExecutor(max_workers=16) as p:
 all_results=list(p.map(check,[(n,s) for n in valid for s in services]))
i=0; results=[]
for n in nodes:
 out={k:n[k] for k in ('index','name','server')}
 out['results']=all_results[i:i+len(services)] if n.get('address') else []
 if n.get('address'): i+=len(services)
 out['adapter_error']=not n.get('address') or any(x['status']=='ADAPTER_ERROR' for x in out['results'])
 results.append(out)
(root/'ipcheck-results.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
print('nodes',len(results),'records',sum(len(n['results']) for n in results),'node_adapter_errors',sum(n['adapter_error'] for n in results))
