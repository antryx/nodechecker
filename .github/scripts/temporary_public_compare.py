import collections,concurrent.futures,hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names,load_nodes
root=Path.cwd();out=root/'results';out.mkdir(exist_ok=True)
meta={'source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f/source/clash-meta-2.yaml','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee/nodes/cfmem.yaml','gsnode':'410b2c92803ea6de3f3f064b997f8d513a969141','verge':'16ef6fbc34fb5e51d2b974c58f6530b63404f45d','komari':'8b4af6172376229d5fab46ed67bbfd2c656df455','komari_upstream':'dc6c6e6cc490315824d485c668f059535e97ea94','claw':'60bc896525a170f78759ba9e08a5872d731325a0','ecs':'v0.2.35 checksum verified','method':'GSNode original selected functions via injected proxy. Clash Verge original crate with same reqwest client settings. Komari original parser with its upstream Hsukqi CLI via node proxy, not Komari panel/agent. ClawChimera underlying official ECS binary with -ut-http-proxy and uploads disabled, not complete wrapper or network isolation. Other ECS preflights may use runner, not subscription node. No node-checker.'}
(out/'metadata.json').write_text(json.dumps(meta,indent=2))
(root/'komari/parse-bench.cjs').write_text('''const p=require('./plugin/lib/parser.js');let s='';process.stdin.setEncoding('utf8');process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{let x=p.parseUnlockTestOutput(s);console.log(JSON.stringify(x.services.map(y=>({name:y.name,ipv4:y.ipv4,auto:y.auto}))));});\n''')
ansi=re.compile(r'\x1b\[[0-9;]*m')
def run(cmd,work,env,timeout,stdin=None):
 try:
  p=subprocess.run(cmd,cwd=work,input=stdin,stdin=subprocess.DEVNULL if stdin is None else None,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=timeout,env=env)
  return p.returncode,ansi.sub('',p.stdout),bool(p.stderr)
 except subprocess.TimeoutExpired:return 'timeout','',False
def task(item):
 name,port=item;proxy=f'http://127.0.0.1:{port}';rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest(),'results':{}}
 env={k:v for k,v in os.environ.items() if k.lower() not in ('gh_token','github_token','http_proxy','https_proxy','all_proxy','no_proxy')};env['NO_PROXY']=''
 with tempfile.TemporaryDirectory(prefix='probe-') as work:
  code,text,err=run([str(root/'gsprobe-adapter'),proxy],work,env,100)
  try: rec['results']['gsnode']={'exit':code,'services':json.loads(text)}
  except ValueError:rec['results']['gsnode']={'exit':code,'parse':'error'}
  bin=root/'verge/target/debug/examples/benchmark'
  if bin.exists():
   code,text,err=run([str(bin),proxy],work,env,110)
   try:rec['results']['verge']={'exit':code,'services':json.loads(text)}
   except ValueError:rec['results']['verge']={'exit':code,'parse':'error'}
  else:rec['results']['verge']={'exit':'build_failed'}
  code,text,err=run([str(root/'mut-bin'),'-http-proxy',proxy,'-m','4','-region','0,1,11','-conc','20','-show-active=false'],work,env,85)
  if text:
   pc,pt,_=run(['node',str(root/'komari/parse-bench.cjs')],work,env,10,stdin=text)
   try:
    parsed=json.loads(pt); keep=[]
    for s in parsed:
     if re.search(r'Claude|Bilibili|Bahamut|ChatGPT',s.get('name',''),re.I):
      for k in ('ipv4','auto'):
       if s.get(k):s[k]={'status':s[k].get('status'),'region':s[k].get('region')}
      keep.append(s)
    rec['results']['komari']={'exit':code,'parser_exit':pc,'parsed_total':len(parsed),'services':keep}
   except ValueError:rec['results']['komari']={'exit':code,'parser_exit':pc,'parse':'error'}
  else:rec['results']['komari']={'exit':code,'parse':'no_output'}
  binaries=[p for p in (root/'ecs-release').rglob('goecs') if p.is_file()]
  if not binaries:rec['results']['claw_ecs']={'exit':'missing_binary'}
  else:
   cmd=[str(binaries[0]),'-menu=false','-upload=false','-log=false','-basic=false','-cpu=false','-memory=false','-disk=false','-ut=true','-security=false','-email=false','-backtrace=false','-nt3=false','-speed=false','-ping=false','-tgdc=false','-web=false','-utregion=1','-utipver=ipv4','-ut-http-proxy='+proxy,'-timeout=55s','-privacy=true','-json','-']
   code,text,err=run(cmd,work,env,70)
   # ECS output can contain IPs, proxy endpoints and metadata; do not save raw output.
   rec['results']['claw_ecs']={'exit':code,'bytes_output':len(text),'contains_bahamut':bool(re.search('bahamut',text,re.I)),'contains_bilibili':bool(re.search('bilibili',text,re.I)),'contains_unlock':bool(re.search('unlock|解锁',text,re.I))}
 return rec
summary=['Four project experiment: GSNode core functions, Clash Verge core crate, Komari parser + Hsukqi upstream, ClawChimera ECS release CLI. See metadata for adaptations. Neither Komari service nor Claw full wrapper is tested end-to-end. ECS non-unlock preflight may use runner network, not the subscription.']
for source in ('source1','source2'):
 try:
  nodes,_,_=load_nodes(source+'.yaml');dedupe_names(nodes)
  with MihomoRunner(nodes,iface='') as runner:
   items=list(runner.ports.items());rejected=len(runner.rejected)
   with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:records=list(pool.map(task,items))
  (out/(source+'.json')).write_text(json.dumps({'parsed':len(nodes),'listeners':len(items),'rejected':rejected,'records':records},ensure_ascii=False,indent=2))
  counts=collections.Counter()
  for rec in records:
   for key,r in rec['results'].items():
    counts[(key,'exit',str(r['exit']))]+=1
    if key=='gsnode':
     for n,v in r.get('services',{}).items():counts[(key,n,v.get('status','?'))]+=1
    if key=='verge':
     for v in r.get('services',[]):counts[(key,v.get('name','?'),v.get('status','?'))]+=1
    if key=='komari':
     for v in r.get('services',[]):
      status=(v.get('ipv4') or v.get('auto') or {}).get('status','missing');counts[(key,v.get('name','?'),status)]+=1
    if key=='claw_ecs':
     for k in ('contains_bahamut','contains_bilibili','contains_unlock'):
      if r.get(k):counts[(key,k,'true')]+=1
  summary+=['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}'];summary.extend(f'{a} / {b} / {c}: {n}' for (a,b,c),n in sorted(counts.items()))
 except Exception as e:summary.append(f'{source}: adapter failed: {type(e).__name__}')
(out/'summary.txt').write_text('\n'.join(summary))
