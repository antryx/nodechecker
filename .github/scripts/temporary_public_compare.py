import collections, concurrent.futures, hashlib, json, os, re, subprocess, tempfile
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names, load_nodes
root=Path.cwd();out=root/'results';out.mkdir(exist_ok=True)
meta={'source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f/source/clash-meta-2.yaml','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee/nodes/cfmem.yaml','unlock_checker':'c964d8dfcc8316159200b52c3f3e18e2b832c864','proxykit':'ec7eeb934865e75634c6678d11e4ece2288ce411','proxykit_probe_library':'github.com/Au1rxx/free-vpn-subscriptions@v0.5.2','node_adapter':'a57a3407239c88030aa88a524d47da88110ed802','method':'unlock-checker original CLI using undici ProxyAgent preload; proxykit original unlock.Run library with adapter-provided HTTP proxy, not its normal sing-box sub CLI. node-checker not rerun; service support varies.'}
(out/'metadata.json').write_text(json.dumps(meta,indent=2))
(root/'adapter/preload.cjs').write_text("const {ProxyAgent,setGlobalDispatcher}=require('undici'); setGlobalDispatcher(new ProxyAgent(process.env.TEST_PROXY));\n")
def sanitize(s):
 s=re.sub(r'https?://[^\s)]+','[URL]',s);return re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP]',s)[:5000]
def run(cmd,work,env,timeout=50):
 try:
  p=subprocess.run(cmd,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=timeout,env=env)
  return {'exit':p.returncode,'stdout':sanitize(p.stdout),'stderr':sanitize(p.stderr)}
 except subprocess.TimeoutExpired:return {'exit':'timeout','stdout':'','stderr':'timeout'}
def task(item):
 name,port=item;proxy=f'http://127.0.0.1:{port}'; rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest(),'results':{}}
 env={k:v for k,v in os.environ.items() if k not in ('GH_TOKEN','GITHUB_TOKEN','NODE_OPTIONS')};env.update(TEST_PROXY=proxy,NODE_OPTIONS='--require '+str(root/'adapter/preload.cjs'),CHECK_TIMEOUT_MS='12000')
 with tempfile.TemporaryDirectory(prefix='check-') as work:
  for service in ('claude','bilibili','chatgpt','netflix','youtube','disneyplus','primevideo','spotify','gemini','tiktok'):
   rec['results']['unlock_checker_'+service]=run(['node',str(root/'unlock-checker/cli/check.js'),service],work,env,35)
  env.pop('NODE_OPTIONS');rec['results']['proxykit']=run([str(root/'proxykit-adapter'),proxy],work,env,55)
 return rec
summary=['Original unlock-checker CLI with forced HTTP proxy preload. proxykit uses original unlock.Run library with HTTP proxy adapter; not original subscription CLI.','Claude trace region is not proof of Claude webpage unlock; failures do not imply restrictions.']
for source in ('source1','source2'):
 try:
  nodes,_,_=load_nodes(source+'.yaml');dedupe_names(nodes)
  with MihomoRunner(nodes,iface='') as runner:
   items=list(runner.ports.items());rejected=len(runner.rejected)
   with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool: records=list(pool.map(task,items))
  (out/(source+'.json')).write_text(json.dumps({'parsed':len(nodes),'listeners':len(items),'rejected':rejected,'records':records},ensure_ascii=False,indent=2))
  counts=collections.Counter()
  for r in records:
   for key,v in r['results'].items():
    if v['exit']!=0:counts[(key,'error',str(v['exit']))]+=1;continue
    if key=='proxykit':
     try:
      for j in json.loads(v['stdout']):counts[(key,str(j.get('target',j.get('name','?'))),str(j.get('status','?')))]+=1
     except (ValueError,TypeError):counts[(key,'error','unparsed')]+=1
    else:
     # Keep the full original sanitized output; aggregate textual results separately.
     counts[(key,'result',v['stdout'].strip() or 'no_output')]+=1
  summary+=['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}'];summary.extend(f'{a} / {b} / {c}: {n}' for (a,b,c),n in sorted(counts.items()))
 except Exception as e:summary.append(f'{source}: adapter failed: {type(e).__name__}')
(out/'summary.txt').write_text('\n'.join(summary))
