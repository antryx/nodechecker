import collections,concurrent.futures,hashlib,json,os,re,select,socket,socketserver,subprocess,tempfile,threading
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names,load_nodes
root=Path.cwd();out=root/'results';out.mkdir(exist_ok=True)
meta={'source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f/source/clash-meta-2.yaml','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee/nodes/cfmem.yaml','nyan':'402cb2dad86c95f23b3376d95b67fb613e451bd2','egern':'32c810f9a31cf451810af3e001a831b988211ff8','jms':'92155fa4a148c33fc4e8595483622b794d2764a3','node_adapter':'a57a3407239c88030aa88a524d47da88110ed802','method':'nyan unchanged check functions with per-host TLS TCP relay into node HTTP CONNECT; Egern widget unchanged script via simulated ctx.http backed by undici ProxyAgent; JMS unchanged test_ai_unlock function with urllib ProxyHandler. All are adapted entrypoints, not original full app. Failed != blocked.'}
(out/'metadata.json').write_text(json.dumps(meta,indent=2))
(root/'adapter/unlock.mjs').write_text((root/'egern/scripts/unlock.js').read_text())
(root/'adapter/egern.mjs').write_text('''import run from './unlock.mjs';
import {ProxyAgent,fetch} from 'undici';
const agent=new ProxyAgent(process.argv[2]);
const ctx={env:{TIMEOUT_MS:'9000'},widgetFamily:'systemLarge',http:{get:(url)=>fetch(url,{dispatcher:agent})}};
try {const widget=await run(ctx); const rows=widget.children.slice(1).map(row=>row.children.filter(x=>x.type==='text').map(x=>x.text)); console.log(JSON.stringify(rows));} catch(e) {console.error(e.name);process.exitCode=1;} finally {await agent.close();}
''')
(root/'adapter/jms.py').write_text('''import sys,urllib.request,runpy
p=sys.argv[1]; urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({'http':p,'https':p})))
r=runpy.run_path(sys.argv[2]);r['test_ai_unlock']()
''')
class Relay(socketserver.ThreadingTCPServer):
 allow_reuse_address=True;daemon_threads=True
 def __init__(self,port,host):self.proxy_port=port;self.dest=host;self.accepted=0;self.connections=0;super().__init__(('127.0.0.1',0),Handler)
class Handler(socketserver.BaseRequestHandler):
 def handle(self):
  srv=self.server;srv.connections+=1
  try:
   upstream=socket.create_connection(('127.0.0.1',srv.proxy_port),timeout=12);upstream.settimeout(12)
   upstream.sendall(('CONNECT '+srv.dest+':443 HTTP/1.1\r\nHost: '+srv.dest+':443\r\n\r\n').encode());head=b''
   while b'\r\n\r\n' not in head and len(head)<8192: head+=upstream.recv(1)
   if b' 200 ' not in head.split(b'\r\n')[0]:upstream.close();return
   srv.accepted+=1;self.request.setblocking(False);upstream.setblocking(False)
   with upstream:
    sockets=[self.request,upstream]
    while True:
     readable,_,_=select.select(sockets,[],[],15)
     if not readable:break
     for s in readable:
      data=s.recv(65536)
      if not data:return
      dest=upstream if s is self.request else self.request;dest.setblocking(True);dest.sendall(data);dest.setblocking(False)
  except (OSError,ValueError):return
def run(cmd,work,env,timeout):
 try:
  p=subprocess.run(cmd,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=timeout,env=env)
  return {'exit':p.returncode,'stdout':re.sub(r'\x1b\[[0-9;]*m','',p.stdout)[:3000],'stderr_class':bool(p.stderr)}
 except subprocess.TimeoutExpired:return {'exit':'timeout','stdout':'','stderr_class':False}
def task(item):
 name,port=item;proxy=f'http://127.0.0.1:{port}';rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest(),'results':{}}
 env={k:v for k,v in os.environ.items() if k.lower() not in ('gh_token','github_token','http_proxy','https_proxy','all_proxy','no_proxy')};env['NO_PROXY']=''
 with tempfile.TemporaryDirectory(prefix='probe-') as work:
  for f,host in [('hmt','api.bilibili.com'),('tw','api.bilibili.com'),('bahamut','ani.gamer.com.tw')]:
   server=Relay(port,host);th=threading.Thread(target=server.serve_forever,daemon=True);th.start()
   r=run([str(root/'nyan-adapter'),f'127.0.0.1:{server.server_address[1]}',f],work,env,18)
   server.shutdown();server.server_close();r['relay_connects']=server.connections;r['relay_accepted']=server.accepted
   try:
    j=json.loads(r['stdout']);r['stdout']=json.dumps({'result':j.get('result'),'message':re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP]',j.get('message',''))},ensure_ascii=False)
   except ValueError:r['stdout']=''
   rec['results']['nyan_'+f]=r
  rec['results']['egern']=run(['node',str(root/'adapter/egern.mjs'),proxy],work,env,30)
  rec['results']['jms']=run(['python3',str(root/'adapter/jms.py'),proxy,str(root/'jms/check.py')],work,env,25)
 return rec
summary=['Nyan regional checker unchanged functions via CONNECT relay; Egern original widget via simulated ctx.http; JMS original AI function via proxy. No node-checker rerun. Nyan Bilibili interprets HTTP 200 as yes, not JSON code; JMS HTTP status is not proof of unlock.']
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
    if r['exit']!=0: counts[(key,'process',str(r['exit']))]+=1;continue
    if key.startswith('nyan_'):
     try: j=json.loads(r['stdout']);counts[(key,'result',j['result'])]+=1;counts[(key,'relay','accepted' if r['relay_accepted'] else 'not_accepted')]+=1
     except (ValueError,KeyError):counts[(key,'result','unparsed')]+=1
    elif key=='egern':
     try:
      for row in json.loads(r['stdout']):counts[(key,row[0],row[-1])]+=1
     except (ValueError,IndexError):counts[(key,'result','unparsed')]+=1
    else:
     for line in r['stdout'].splitlines():
      for label in ('OpenAI / ChatGPT','Anthropic / Claude','Google Gemini'):
       if label in line:
        status=('reported_unlocked' if 'Unlocked' in line else 'reported_403' if '403' in line else 'network_or_http_error')
        counts[(key,label,status)]+=1
  summary+=['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}'];summary.extend(f'{a} / {b} / {c}: {n}' for (a,b,c),n in sorted(counts.items()))
 except Exception as e:summary.append(f'{source}: adapter failed: {type(e).__name__}')
(out/'summary.txt').write_text('\n'.join(summary))
