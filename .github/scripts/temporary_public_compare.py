import collections,concurrent.futures,hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names,load_nodes
root=Path.cwd();out=root/'results';out.mkdir(exist_ok=True)
meta={'source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f/source/clash-meta-2.yaml','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee/nodes/cfmem.yaml','vpscheck':'d75f91b5d285db1f2bcfa4e7fba542b5715b8d7f','ipquality_worker':'6246de0465b8b434e4a117627bd2036277971eb4','node_adapter':'a57a3407239c88030aa88a524d47da88110ed802','method':'VPSCheck original sourced functions with proxy (not full CLI). IP quality original worker media functions exported and run on Node using ProxyAgent, not Cloudflare Worker environment. No IP-quality database or worker deployment; no node-checker. Errors/403 are not proof of region restriction.'}
(out/'metadata.json').write_text(json.dumps(meta,indent=2))
t=(root/'vpscheck/vpscheck.sh').read_text();assert t.rstrip().endswith('main "$@"');(root/'adapter/vps-functions.sh').write_text(t.rsplit('main "$@"',1)[0])
(root/'adapter/worker.ts').write_text((root/'ipquality/src/index.ts').read_text()+'\nexport { checkTikTok, checkYouTube, checkNetflix, checkChatGPT };\n')
(root/'adapter/worker-runner.mjs').write_text('''import {ProxyAgent,fetch as proxyFetch} from 'undici';
const agent=new ProxyAgent(process.argv[2]);
globalThis.fetch=(url,opts={})=>proxyFetch(url,{...opts,dispatcher:agent,signal:AbortSignal.timeout(12000)});
try {const m=await import('./worker.ts');const f=['checkTikTok','checkYouTube','checkNetflix','checkChatGPT'];const results=await Promise.all(f.map(async n=>[n,await m[n]()]));console.log(JSON.stringify(Object.fromEntries(results)));} catch(e) {console.error(e.name);process.exitCode=1;} finally {await agent.close();}
''')
ansi=re.compile(r'\x1b\[[0-9;]*m')
def clean(s):
 s=ansi.sub('',s);s=re.sub(r'https?://[^\s)]+','[URL]',s);return re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP]',s)[:5000]
def run(cmd,work,env,timeout):
 try:
  p=subprocess.run(cmd,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=timeout,env=env)
  return {'exit':p.returncode,'stdout':clean(p.stdout),'stderr_present':bool(p.stderr)}
 except subprocess.TimeoutExpired:return {'exit':'timeout','stdout':'','stderr_present':False}
def task(item):
 name,port=item;proxy=f'http://127.0.0.1:{port}';rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest(),'results':{}}
 env={k:v for k,v in os.environ.items() if k.lower() not in ('gh_token','github_token','http_proxy','https_proxy','all_proxy','no_proxy')};env['NO_PROXY']=''
 with tempfile.TemporaryDirectory(prefix='probe-') as work:
  shell='source "$1"; PROXY_OPTS="-x $2"; CURL_OPTS="--max-time 8 -sL"; check_bahamut; check_claude; check_openai; check_netflix; check_tiktok; check_youtube_premium; check_disney_plus'
  rec['results']['vpscheck']=run(['bash','-c',shell,'adapter',str(root/'adapter/vps-functions.sh'),proxy],work,env,120)
  rec['results']['worker_media']=run(['node','--disable-warning=ExperimentalWarning',str(root/'adapter/worker-runner.mjs'),proxy],work,env,35)
 return rec
summary=['VPSCheck original functions with proxy adapter, IP quality worker original media functions adapted to Node fetch with proxy. Worker IP database and original Cloudflare deployment not tested. Homepage/API checks and 403 are not definite unlock or geo-restriction.']
for source in ('source1','source2'):
 try:
  nodes,_,_=load_nodes(source+'.yaml');dedupe_names(nodes)
  with MihomoRunner(nodes,iface='') as runner:
   items=list(runner.ports.items());rejected=len(runner.rejected)
   with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:records=list(pool.map(task,items))
  (out/(source+'.json')).write_text(json.dumps({'parsed':len(nodes),'listeners':len(items),'rejected':rejected,'records':records},ensure_ascii=False,indent=2))
  counts=collections.Counter()
  for rec in records:
   for key,r in rec['results'].items():
    if r['exit']!=0:counts[(key,'process',str(r['exit']))]+=1;continue
    if key=='worker_media':
     try:
      for name,val in json.loads(r['stdout']).items():counts[(key,name,val['status'])]+=1
     except (ValueError,KeyError,TypeError):counts[(key,'parse','error')]+=1
    else:
     for line in r['stdout'].splitlines():
      m=re.match(r'\s*([✓✗~?])\s+(.+?)\s{2,}',line)
      if m:counts[(key,m.group(2),m.group(1))]+=1
  summary+=['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}'];summary.extend(f'{a} / {b} / {c}: {n}' for (a,b,c),n in sorted(counts.items()))
 except Exception as e:summary.append(f'{source}: adapter failed: {type(e).__name__}')
(out/'summary.txt').write_text('\n'.join(summary))
