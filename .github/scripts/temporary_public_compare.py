import concurrent.futures,hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names,load_nodes
root=Path.cwd();out=root/'results';out.mkdir(exist_ok=True)
(root/'komari/parse-bench.cjs').write_text("const p=require('./plugin/lib/parser.js');let s='';process.stdin.setEncoding('utf8');process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{let x=p.parseUnlockTestOutput(s);console.log(JSON.stringify(x.services.map(y=>({name:y.name,ipv4:y.ipv4,auto:y.auto}))));});\n")
ansi=re.compile(r'\x1b\[[0-9;?]*[a-zA-Z]')
# No raw output is published: whitelist provider lines and redact addresses and URLs.
def clean(line):
 line=ansi.sub('',line).replace('\r','');line=re.sub(r'https?://\S+','[URL]',line);line=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP]',line);line=re.sub(r'(?i)(device|token|cookie|secret|key)\s*[=:]\s*\S+',r'\1=[redacted]',line);return line[:300]
def run(cmd,work,env,timeout,stdin=None):
 try:
  p=subprocess.run(cmd,cwd=work,input=stdin,stdin=subprocess.DEVNULL if stdin is None else None,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=timeout,env=env)
  return {'exit':p.returncode,'stdout':p.stdout,'stderr':p.stderr}
 except subprocess.TimeoutExpired as e:
  def d(x):return x.decode(errors='replace') if isinstance(x,bytes) else x or ''
  return {'exit':'timeout','stdout':d(e.stdout),'stderr':d(e.stderr)}
def task(item):
 name,port=item;proxy=f'http://127.0.0.1:{port}';rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest()}
 env={k:v for k,v in os.environ.items() if k.lower() not in ('gh_token','github_token','http_proxy','https_proxy','all_proxy','no_proxy')};env['NO_PROXY']=''
 with tempfile.TemporaryDirectory(prefix='probe-') as work:
  cmds={'komari_upstream':[str(root/'mut-bin'),'-http-proxy',proxy,'-m','4','-region','0,1,11','-conc','20','-show-active=false']}
  binary=next((root/'ecs-release').rglob('goecs'))
  cmds['claw_ecs']=[str(binary),'-menu=false','-upload=false','-log=false','-basic=false','-cpu=false','-memory=false','-disk=false','-ut=true','-security=false','-email=false','-backtrace=false','-nt3=false','-speed=false','-ping=false','-tgdc=false','-web=false','-utregion=1','-utipver=ipv4','-ut-http-proxy='+proxy,'-timeout=55s','-privacy=true','-json','-']
  for k,cmd in cmds.items():
   r=run(cmd,work,env,85);text=r['stdout']; rec[k]={'exit':r['exit'],'stdout_bytes':len(text),'stderr_bytes':len(r['stderr'])}
   if k=='komari_upstream':
    p=run(['node',str(root/'komari/parse-bench.cjs')],work,env,10,stdin=text)
    try:
     data=json.loads(p['stdout']);rec[k]['parsed_total']=len(data);rec[k]['parsed']=[{'name':v['name'],'ipv4':(v.get('ipv4') or {}).get('status'),'auto':(v.get('auto') or {}).get('status')} for v in data if re.search('Claude|Bilibili|Bahamut|ChatGPT',v['name'],re.I)]
    except ValueError:rec[k]['parse_error']=True
    lines=text.splitlines();rec[k]['provider_lines']=[clean(l) for l in lines if re.search('Bahamut|Bilibili|Claude|ChatGPT|\[\s*(?:Taiwan|AI|Globe)',l,re.I)][:30]
    rec[k]['diagnostic_lines']=[clean(l) for l in lines if re.search('failed|error|skip|unavailable|timeout|失败|跳过|不可用',l,re.I) and not re.search('(?:IPv4|IPv6|IP:|IP地址|GeoIP)',l,re.I)][:12]
   else:
    try:
     data=json.loads(text);rec[k]['json_keys']=sorted(data.keys()) if isinstance(data,dict) else [type(data).__name__]
     found=[]
     def walk(x,path='root'):
      if isinstance(x,dict):
       for kk,v in x.items(): walk(v,path+'.'+str(kk))
      elif isinstance(x,list):
       for v in x:walk(v,path+'[]')
      elif isinstance(x,str):
       for line in x.splitlines():
        if re.search(r'Bahamut|Bilibili|Claude|ChatGPT',line,re.I):found.append({'path':path,'line':clean(line)})
     walk(data);rec[k]['provider_lines']=found[:35]
    except ValueError:rec[k]['json_error']=True
 return rec
summary=['Diagnostic sample only; upstream Hsukqi CLI with Komari parser and ECS v0.2.35 via proxy. No node-checker rerun. Provider lines only, other raw data suppressed.']
allrecs=[]
for source in ('source1','source2'):
 nodes,_,_=load_nodes(source+'.yaml');dedupe_names(nodes)
 with MihomoRunner(nodes,iface='') as runner:
  allitems=list(runner.ports.items());items=allitems[:4]+allitems[-4:]
  with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:records=list(pool.map(task,items))
 allrecs.append({'source':source,'records':records})
 summary+=['',source+':']
 for idx,r in enumerate(records):
  summary.append(f"sample {idx+1}: komari exit={r['komari_upstream']['exit']} parsed={r['komari_upstream'].get('parsed_total','?')}; ECS exit={r['claw_ecs']['exit']} keys={r['claw_ecs'].get('json_keys','parse error')}")
  for k in ('komari_upstream','claw_ecs'):
   for v in r[k].get('provider_lines',[])[:6]:summary.append(k+' '+(v['path']+' '+v['line'] if isinstance(v,dict) else v))
  for v in r['komari_upstream'].get('diagnostic_lines',[])[:2]:summary.append('diagnostic '+v)
(out/'diagnostics.json').write_text(json.dumps(allrecs,ensure_ascii=False,indent=2))
(out/'summary.txt').write_text('\n'.join(summary))
