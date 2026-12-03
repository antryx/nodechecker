import collections,concurrent.futures,hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names,load_nodes
root=Path.cwd();out=root/'results';out.mkdir(exist_ok=True)
meta={'source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f/source/clash-meta-2.yaml','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee/nodes/cfmem.yaml','netflix_verify':'3f6643fc7fb142e1b9ac28a551197e2564677bb3','tiktok_check':'59618ac063d531aa0b22a8a95cd110bf3dc376d4','openai_checker':'8de1798552ab44a9a2074cdb7ebbed1b42915e52','node_adapter':'a57a3407239c88030aa88a524d47da88110ed802','method':'netflix original CLI -proxy; TikTok original function through proxy adapter; OpenAI original script with curl proxy environment. Netflix resolves DNS locally, OpenAI does host ping and third-party IP lookup, empty country may be misclassified. Only node IDs and output with addresses sanitized are saved.'}
(out/'metadata.json').write_text(json.dumps(meta,indent=2))
t=(root/'tiktok/tiktok.sh').read_text();m=re.search(r'^function MediaUnlockTest_Tiktok_Region\(\) \{\n.*?^\}',t,re.M|re.S);assert m
(root/'tiktok-function.sh').write_text(m.group())
ansi=re.compile(r'\x1b\[[0-9;]*m')
def sanitize(s):
 s=ansi.sub('',s).replace('\r','\n');s=re.sub(r'https?://[^\s)]+','[URL]',s)
 s='\n'.join(line for line in s.splitlines() if not re.search(r'Your IPv[46]:|curl:|ping',line,re.I))
 s=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP]',s);s=re.sub(r'\b(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:]+\b','[IPv6]',s);return s[:3000]
def run(cmd,work,env,timeout):
 try:
  p=subprocess.run(cmd,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=timeout,env=env)
  return {'exit':p.returncode,'stdout':sanitize(p.stdout),'stderr':sanitize(p.stderr)}
 except subprocess.TimeoutExpired:return {'exit':'timeout','stdout':'','stderr':'timeout'}
def task(item):
 name,port=item;proxy=f'http://127.0.0.1:{port}';rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest(),'results':{}}
 env={k:v for k,v in os.environ.items() if k.lower() not in ('http_proxy','https_proxy','all_proxy','no_proxy','gh_token','github_token')};env.update(https_proxy=proxy,http_proxy=proxy,HTTPS_PROXY=proxy,HTTP_PROXY=proxy,NO_PROXY='',no_proxy='')
 with tempfile.TemporaryDirectory(prefix='probe-') as work:
  rec['results']['netflix_verify']=run([str(root/'netflix-bin'),'-proxy',proxy],work,env,25)
  shell='source "$1"; useNIC="-x $2"; UA_Browser="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/80.0.3987.87 Safari/537.36"; MediaUnlockTest_Tiktok_Region'
  rec['results']['tiktok_check']=run(['bash','-c',shell,'adapter',str(root/'tiktok-function.sh'),proxy],work,env,25)
  rec['results']['openai_checker']=run(['bash',str(root/'openai/openai.sh')],work,env,45)
 return rec
summary=['Original Netflix CLI, TikTok original function via adapter, OpenAI original CLI with proxy env. Netflix uses runner local DNS; OpenAI host ping may skip. Empty OpenAI region can incorrectly match the supported list. Errors are not blocks.']
for source in ('source1','source2'):
 try:
  nodes,_,_=load_nodes(source+'.yaml');dedupe_names(nodes)
  with MihomoRunner(nodes,iface='') as runner:
   items=list(runner.ports.items()); rejected=len(runner.rejected)
   with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:records=list(pool.map(task,items))
  (out/(source+'.json')).write_text(json.dumps({'parsed':len(nodes),'listeners':len(items),'rejected':rejected,'records':records},ensure_ascii=False,indent=2))
  counts=collections.Counter()
  for r in records:
   for k,v in r['results'].items():
    text=v['stdout'];status='unparsed'
    if v['exit']!=0:status='exit_'+str(v['exit'])
    elif k=='netflix_verify':
     v4=text.split('[IPv4]')[-1].split('[IPv6]')[0]
     if '完整解锁' in v4:status='full'
     elif '仅可看' in v4:status='originals_only'
     elif '疑似代理' in v4:status='suspected_proxy'
     elif '不提供服务' in v4:status='unavailable'
     elif '没有正常配置' in v4:status='network_error'
    elif k=='tiktok_check':
     if 'Failed' in text: status='failed'
     elif '【' in text:status='region_found'
    else:
     ipv4=text.split('[IPv4]')[-1].split('[IPv6]')[0]
     if 'IP is BLOCKED' in text:status='blocked'
     elif 'Skip...' in ipv4:status='host_ipv4_skipped'
     elif re.search(r'supports access to OpenAI\. Region:\s*[A-Z]{2}',ipv4):status='supported_region'
     elif 'supports access to OpenAI' in ipv4:status='supported_empty_region_invalid'
     elif 'Not support OpenAI' in ipv4:status='unsupported_region'
    counts[(k,status)]+=1
  summary+=['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}'];summary.extend(f'{a} / {b}: {n}' for (a,b),n in sorted(counts.items()))
 except Exception as e:summary.append(f'{source}: adapter failed: {type(e).__name__}')
(out/'summary.txt').write_text('\n'.join(summary))
