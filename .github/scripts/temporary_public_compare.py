import collections,concurrent.futures,hashlib,json,os,re,select,socket,socketserver,subprocess,tempfile,threading
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names,load_nodes
root=Path.cwd();out=root/'results';out.mkdir(exist_ok=True)
meta={'source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f/source/clash-meta-2.yaml','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee/nodes/cfmem.yaml','komari':'8b4af6172376229d5fab46ed67bbfd2c656df455','komari_upstream':'dc6c6e6cc490315824d485c668f059535e97ea94','claw':'60bc896525a170f78759ba9e08a5872d731325a0','ecs':'v0.2.35 checksum verified','node_adapter':'a57a3407239c88030aa88a524d47da88110ed802','method':'Komari parser applied to real upstream CLI output, proxy set; when no services parsed, direct upstream -test fallback is saved SEPARATELY, not claimed as plugin output. ECS official binary, ut HTTP proxy, region 1 and 21, privacy/no upload, per-service JSON captured; non-unlock preflights may use runner. Proxy relay connection counts demonstrate proxy use, not successful egress. No node-checker.'}
(out/'metadata.json').write_text(json.dumps(meta,indent=2))
(root/'komari/parse-bench.cjs').write_text("const p=require('./plugin/lib/parser.js');let s='';process.stdin.setEncoding('utf8');process.stdin.on('data',d=>s+=d);process.stdin.on('end',()=>{let x=p.parseUnlockTestOutput(s);console.log(JSON.stringify(x.services.map(y=>({name:y.name,regionId:y.regionId,ipv4:y.ipv4,auto:y.auto}))));});\n")
ansi=re.compile(r'\x1b\[[0-9;?]*[a-zA-Z]')
def clean(line):
 line=ansi.sub('',line).replace('\r','');line=re.sub(r'https?://\S+','[URL]',line);line=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP]',line);line=re.sub(r'(?i)(device|token|cookie|secret|key)\s*[=:]\s*\S+',r'\1=[redacted]',line);return line[:300]
def run(cmd,work,env,timeout,stdin=None):
 try:
  p=subprocess.run(cmd,cwd=work,input=stdin,stdin=subprocess.DEVNULL if stdin is None else None,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=timeout,env=env)
  return {'exit':p.returncode,'stdout':p.stdout,'stderr':p.stderr}
 except subprocess.TimeoutExpired as e:
  def d(x):return x.decode(errors='replace') if isinstance(x,bytes) else x or ''
  return {'exit':'timeout','stdout':d(e.stdout),'stderr':d(e.stderr)}
class Relay(socketserver.ThreadingTCPServer):
 allow_reuse_address=True;daemon_threads=True
 def __init__(self,port):self.dest=port;self.count=0;super().__init__(('127.0.0.1',0),Handler)
class Handler(socketserver.BaseRequestHandler):
 def handle(self):
  self.server.count+=1
  try:
   other=socket.create_connection(('127.0.0.1',self.server.dest),timeout=8);self.request.setblocking(False);other.setblocking(False)
   with other:
    pair=[self.request,other]
    while True:
     ready,_,_=select.select(pair,[],[],25)
     if not ready:break
     for s in ready:
      b=s.recv(65536)
      if not b:return
      target=other if s is self.request else self.request;target.setblocking(True);target.sendall(b);target.setblocking(False)
  except (OSError,ValueError):return
binary=next((root/'ecs-release').rglob('goecs'))
def task(item):
 name,port=item; rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest()};server=Relay(port);threading.Thread(target=server.serve_forever,daemon=True).start();proxy=f'http://127.0.0.1:{server.server_address[1]}'
 env={k:v for k,v in os.environ.items() if k.lower() not in ('gh_token','github_token','http_proxy','https_proxy','all_proxy','no_proxy')};env['NO_PROXY']=''
 try:
  with tempfile.TemporaryDirectory(prefix='probe-') as work:
   before=server.count
   cmd=[str(root/'mut-bin'),'-http-proxy',proxy,'-m','4','-region','0,1,11','-conc','20','-show-active=false']
   r=run(cmd,work,env,85);p=run(['node',str(root/'komari/parse-bench.cjs')],work,env,10,stdin=r['stdout'])
   kr={'exit':r['exit'],'proxy_connections':server.count-before,'stdout_bytes':len(r['stdout']),'stderr_bytes':len(r['stderr']),'parser_exit':p['exit'],'ip_precheck_failed':('无法获取 IPv4 地址' in ansi.sub('',r['stdout']))}
   try:
    parsed=json.loads(p['stdout']);kr['parsed_count']=len(parsed);kr['services']=[{'name':v['name'],'region_id':v['regionId'],'ipv4':{kk:v['ipv4'].get(kk) for kk in ('status','region','info')} if v.get('ipv4') else None,'auto':{kk:v['auto'].get(kk) for kk in ('status','region','info')} if v.get('auto') else None} for v in parsed]
   except (ValueError,KeyError,TypeError):kr['parse_error']=True
   kr['source_provider_lines']=[clean(l) for l in r['stdout'].splitlines() if re.search('Bahamut|Bilibili|Claude|ChatGPT',l,re.I)][:25]
   rec['komari_plugin_adapter']=kr
   if kr.get('parsed_count',0)==0:
    before=server.count
    f=run([str(root/'mut-bin'),'-http-proxy',proxy,'-m','4','-test','Claude,BahamutAnime,BilibiliAnime'],work,env,55)
    rec['hsukqi_fallback_not_plugin']={'exit':f['exit'],'proxy_connections':server.count-before,'lines':[clean(l) for l in f['stdout'].splitlines() if re.search('Bahamut|Bilibili|Claude',l,re.I)][:10]}
   rec['claw_ecs']={}
   for region in ('1','21'):
    before=server.count
    cmd=[str(binary),'-menu=false','-upload=false','-log=false','-basic=false','-cpu=false','-memory=false','-disk=false','-ut=true','-security=false','-email=false','-backtrace=false','-nt3=false','-speed=false','-ping=false','-tgdc=false','-web=false','-utregion='+region,'-utipver=ipv4','-ut-http-proxy='+proxy,'-timeout=55s','-privacy=true','-json','-']
    r=run(cmd,work,env,70);result={'exit':r['exit'],'proxy_connections':server.count-before,'stdout_bytes':len(r['stdout']),'stderr_bytes':len(r['stderr'])}
    try:
     data=json.loads(r['stdout']);result['report_status']=data.get('status');result['components']=[]
     for c in data.get('components',[]):
      payload=c.get('payload') or {};rows=payload.get('results') if isinstance(payload,dict) else None
      if isinstance(rows,list):
       result['components'].append({'id':c.get('id',c.get('name','')),'status':c.get('status'),'results':[{'name':v.get('name'),'status':v.get('status'),'region':v.get('region'),'ip_version':v.get('ip_version')} for v in rows if isinstance(v,dict)]})
     result['raw_provider_lines']=[clean(line) for line in str(data.get('text','')).splitlines() if re.search('Bahamut|Bilibili|Claude|ChatGPT',line,re.I)][:20]
    except (ValueError,TypeError,AttributeError):result['parse_error']=True
    rec['claw_ecs'][region]=result
 finally:server.shutdown();server.server_close()
 return rec
summary=['Rerun of Komari parser + upstream and ClawChimera ECS. Separate fallback is not plugin result. ECS structured results saved; preflight may use runner network. Proxy relay count records connection attempts only. Failures and skipped are not geo-blocks.']
for source in ('source1','source2'):
 try:
  nodes,_,_=load_nodes(source+'.yaml');dedupe_names(nodes)
  with MihomoRunner(nodes,iface='') as runner:
   items=list(runner.ports.items());rejected=len(runner.rejected)
   with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:records=list(pool.map(task,items))
  (out/(source+'.json')).write_text(json.dumps({'parsed':len(nodes),'listeners':len(items),'rejected':rejected,'records':records},ensure_ascii=False,indent=2))
  counts=collections.Counter()
  for rec in records:
   k=rec['komari_plugin_adapter'];counts[('komari','parsed' if k.get('parsed_count',0)>0 else 'no_service_results')]+=1
   if k['ip_precheck_failed']:counts[('komari','ip_precheck_failed')]+=1
   if not k['proxy_connections']:counts[('komari','no_proxy_connection')]+=1
   for v in k.get('services',[]):
    if re.search('Claude|Bilibili|Bahamut|ChatGPT',v['name'],re.I):counts[('komari '+v['name'],(v.get('ipv4') or v.get('auto') or {}).get('status','missing'))]+=1
   if 'hsukqi_fallback_not_plugin' in rec:
    f=rec['hsukqi_fallback_not_plugin'];counts[('fallback','exit_'+str(f['exit']))]+=1
    for line in f['lines']:
     m=re.match(r'\s*(Anthropic Claude|Bahamut Anime|Bilibili Anime)\s+(.+)',line,re.I)
     if m:
      st=re.match(r'(YES|NO|ERR|Restricted|Banned|Failed|Unexpected)\b',m.group(2),re.I);counts[('fallback '+m.group(1),st.group(1).upper() if st else 'unparsed')]+=1
   for region,e in rec['claw_ecs'].items():
    counts[('ecs '+region,'exit_'+str(e['exit']))]+=1
    if not e['proxy_connections']:counts[('ecs '+region,'no_proxy_connection')]+=1
    for c in e.get('components',[]):
     for v in c['results']:
      if re.search('Claude|Bilibili|Bahamut|ChatGPT',v.get('name') or '',re.I):counts[('ecs '+region+' '+v['name'],str(v.get('status')))]+=1
  summary+=['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}'];summary.extend(f'{a} / {b}: {n}' for (a,b),n in sorted(counts.items()))
 except Exception as e:summary.append(f'{source}: adapter failed: {type(e).__name__}')
(out/'summary.txt').write_text('\n'.join(summary))
