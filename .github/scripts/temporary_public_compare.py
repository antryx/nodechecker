import collections,concurrent.futures,hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names,load_nodes
root=Path.cwd();out=root/'results';out.mkdir(exist_ok=True)
meta={'source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f/source/clash-meta-2.yaml','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee/nodes/cfmem.yaml','shadowrocket_repo':'yifanxz/shadowrocket-first@aac485aa97a85e77e1ffa2f444fd367494e17951','shadowrocket_referenced_module':'huskydsb/Shadowrocket@e9e7a069903d6021572b0c66c30e635492b39b9b','prism_repo':'mslxi/Liquid-Glass-Prism-dns@607e1c3860eb49f0d68741d15b719e12136f9cb7','prism_release':'v1.3','prism_agent_sha256':'1b6b545f2220c8c944128a17eb9a6c5cfc402c2faa931dc3c5e695a43d22d81f','prism_controller_sha256':'8090586138dfe5f70d177ca8eaaa92baa401b223a3e45697433888da0708e524','method':'Only the third-party module linked by the yifanxz README is run. Original scripts run with simulated Shadowrocket $httpClient/$done backed by undici HTTP proxy and per-script cookie jar, not actual iOS. Prism is closed-source controller/agent and only --help executed without subscription data; no node test. Two inaccessible repositories omitted. No node-checker.'}
(out/'metadata.json').write_text(json.dumps(meta,indent=2))
(root/'adapter/runner.cjs').write_text(r'''const fs=require('fs'),vm=require('vm');const {ProxyAgent,fetch}=require('undici');
const agent=new ProxyAgent(process.argv[2]),path=process.argv[3];
async function run(name){let cookies={};let finish;const done=new Promise(r=>finish=r);let count=0;
 const context={console:{log(){},error(){}},Date,Math,JSON,Promise,setTimeout,clearTimeout,
  $done:x=>finish(x),$httpClient:{get:(input,cb)=>{let o=typeof input==='string'?{url:input}:input;count++;
   const host=new URL(o.url).hostname;let headers={...(o.headers||{})};if(cookies[host])headers.Cookie=cookies[host];
   fetch(o.url,{headers,dispatcher:agent,signal:AbortSignal.timeout(12000)}).then(async r=>{const sc=r.headers.getSetCookie?.()||[];if(sc.length)cookies[host]=sc.map(v=>v.split(';')[0]).join('; ');const txt=await r.text();let h=Object.fromEntries(r.headers.entries());cb(null,{status:r.status,headers:h,url:r.url},txt)}).catch(e=>cb(e,null,''));}}};
 try {vm.runInNewContext(fs.readFileSync(path+'/'+name+'.js','utf8'),context,{timeout:3000});let r=await Promise.race([done,new Promise((_,rej)=>setTimeout(()=>rej(new Error('timeout')),55000))]);let b=JSON.parse(r.response.body);return {body:b,requests:count};}catch(e){return {error:e.message,requests:count}}}
(async()=>{try{let names=['bilibili','bahamuts','chatgpt'];let data=await Promise.all(names.map(run));console.log(JSON.stringify(Object.fromEntries(names.map((n,i)=>[n,data[i]]))));}finally {await agent.close();process.exit();}})();
''')
# Probe binary startup interface only. No subscriptions, tokens or application config are given.
env={'HOME':str(root/'adapter'),'PATH':os.environ.get('PATH','/usr/bin:/bin'),'LANG':'C'}
for binary in ('prism-agent_linux_amd64','prism-controller-linux-amd64'):
 try:
  p=subprocess.run([str(root/'prism-release'/binary),'--help'],cwd=root/'adapter',env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace',timeout=8)
  status=str(p.returncode);text=p.stdout
 except subprocess.TimeoutExpired as e:
  status='timeout';text=(e.stdout or b'').decode(errors='replace') if isinstance(e.stdout,bytes) else e.stdout or ''
 text=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP]',text);text=re.sub(r'https?://\S+','[URL]',text)
 (out/(binary+'-help.txt')).write_text('exit='+status+'\n'+text[:8000])

def task(item):
 name,port=item;proxy=f'http://127.0.0.1:{port}';rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest()}
 env={k:v for k,v in os.environ.items() if k.lower() not in ('gh_token','github_token','http_proxy','https_proxy','all_proxy','no_proxy')}
 with tempfile.TemporaryDirectory(prefix='probe-') as work:
  try:
   p=subprocess.run(['node',str(root/'adapter/runner.cjs'),proxy,str(root/'sage/Streaming/js')],cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=65,env=env)
   try:rec.update(exit=p.returncode,results=json.loads(p.stdout))
   except ValueError:rec.update(exit=p.returncode,error='json_parse',stderr_present=bool(p.stderr))
  except subprocess.TimeoutExpired:rec.update(exit='timeout')
 return rec
summary=['Shadowrocket repository links Sage module; selected original scripts executed through simulated client with per-script cookie jar. Not a real Shadowrocket runtime. Prism help-only; no Prism subscription test. CoiaPrant/MediaUnlock_Test and LovelyHaochi/StreamUnlockTest return 404.','Bahamut script checks homepage data-geo but does not verify token response animeSn; reported unlock is not verified video access. Failures are not geo-blocks.']
for source in ('source1','source2'):
 try:
  nodes,_,_=load_nodes(source+'.yaml');dedupe_names(nodes)
  with MihomoRunner(nodes,iface='') as runner:
   items=list(runner.ports.items());rejected=len(runner.rejected)
   with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:records=list(pool.map(task,items))
  (out/(source+'.json')).write_text(json.dumps({'parsed':len(nodes),'listeners':len(items),'rejected':rejected,'records':records},ensure_ascii=False,indent=2))
  counts=collections.Counter()
  for rec in records:
   if rec['exit']!=0:counts[('process',str(rec['exit']))]+=1;continue
   for k,v in rec.get('results',{}).items():
    if 'error' in v:counts[(k,'runtime_error')]+=1;continue
    body=v.get('body',{})
    if k=='bilibili':
     for region in ('mainland','hkMctw','tw'):
      text=body.get(region,'');st='yes' if '解锁成功' in text else 'no' if '未解锁' in text else 'network' if '网络连接失败' in text else 'other';counts[(k+'_'+region,st)]+=1
    elif k=='bahamuts':
     text=body.get('message','');st='yes' if '解锁 ✅' in text else 'no' if '未解锁' in text else 'failed';counts[(k,st)]+=1
    else:counts[(k,str(body.get('status','unknown')))]+=1
  summary+=['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}'];summary.extend(f'{a} / {b}: {n}' for (a,b),n in sorted(counts.items()))
 except Exception as e:summary.append(f'{source}: adapter failed: {type(e).__name__}')
(out/'summary.txt').write_text('\n'.join(summary))
