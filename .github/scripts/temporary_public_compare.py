import collections, concurrent.futures, hashlib, json, os, re, subprocess, tempfile
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names, load_nodes
root=Path.cwd(); out=root/'results';out.mkdir(exist_ok=True)
meta={'source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f/source/clash-meta-2.yaml','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee/nodes/cfmem.yaml','nodepilot':'2bcb0afbcabaad9b3c05e0f329bb78146985607b','johnhsing':'93c6019bd9c90f9a4bc5a2b4623c9c25b8312ec4','node_adapter':'a57a3407239c88030aa88a524d47da88110ed802','method':'nodepilot original exported checkService; johnhsing original extracted Bilibili functions; IPv4 per-node proxy. node-checker not rerun; Bahamut omitted because original DNS detection dependencies not yet adapted. Nodepilot Claude trace and Bilibili reachability are not proof of service access.'}
(out/'metadata.json').write_text(json.dumps(meta,indent=2))
text=(root/'john/check.sh').read_text();funcs=['MediaUnlockTest_BilibiliChinaMainland','MediaUnlockTest_BilibiliHKMCTW','MediaUnlockTest_BilibiliTW']
parts=[]
for f in funcs:
 m=re.search(r'^function '+f+r'\(\) \{\n.*?^\}',text,re.M|re.S);assert m;parts.append(m.group())
(root/'john-functions.sh').write_text('\n'.join(parts))
(root/'nodepilot/runner.mjs').write_text('''import { UNLOCK_SERVICES,checkService } from './src/core/unlock.mjs';
const port=Number(process.argv[2]);
for (const service of UNLOCK_SERVICES.filter(s=>['claude','bilibili-hk','chatgpt','netflix','youtube'].includes(s.id))) {
 const v=await checkService(service,port,{timeoutMs:15000});
 console.log(JSON.stringify({id:v.id,status:v.status,region:v.region,detail:v.detail}));
}
''')
ansi=re.compile(r'\x1b\[[0-9;]*m')
def sanitize(s):
 s=ansi.sub('',s).replace('\r','\n');s=re.sub(r'https?://[^\s)]+','[URL]',s);s=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP]',s);return s[:4000]
def run(cmd,work,timeout=100):
 try:
  p=subprocess.run(cmd,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=timeout,env={k:v for k,v in os.environ.items() if k not in ('GH_TOKEN','GITHUB_TOKEN')})
  return {'exit':p.returncode,'stdout':sanitize(p.stdout),'stderr':sanitize(p.stderr)}
 except subprocess.TimeoutExpired:return {'exit':'timeout','stdout':'','stderr':'timeout'}
def task(item):
 name,port=item; proxy=f'http://127.0.0.1:{port}'; rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest(),'results':{}}
 with tempfile.TemporaryDirectory(prefix='check-') as work:
  rec['results']['nodepilot']=run(['node',str(root/'nodepilot/runner.mjs'),str(port)],work)
  for func in funcs:
   shell='source "$1"; usePROXY="-x $2"; UA_Browser="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"; "$3" 4'
   rec['results']['john_'+func]=run(['bash','-c',shell,'adapter',str(root/'john-functions.sh'),proxy,func],work,20)
 return rec
summary=['nodepilot original exported service function; johnhsing unchanged Bilibili functions via adapter; same pinned snapshots; node-checker not rerun.','Nodepilot Claude uses trace and Bilibili uses a different ep; HTTP reachability or region is not proof of unlock. John Bahamut is not tested. Unknown/errors are not restriction.']
for source in ('source1','source2'):
 try:
  nodes,warns,_=load_nodes(source+'.yaml');dedupe_names(nodes)
  with MihomoRunner(nodes,iface='') as runner:
   items=list(runner.ports.items()); rejected=len(runner.rejected)
   with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool: records=list(pool.map(task,items))
  (out/(source+'.json')).write_text(json.dumps({'parsed':len(nodes),'listeners':len(items),'rejected':rejected,'records':records},ensure_ascii=False,indent=2))
  counts=collections.Counter()
  for r in records:
   for key,v in r['results'].items():
    if v['exit']!=0: counts[(key,'error',str(v['exit']))]+=1;continue
    if key=='nodepilot':
     try:
      for line in v['stdout'].splitlines():
       j=json.loads(line);counts[(key,j['id'],j['status'])]+=1
     except (ValueError,KeyError): counts[(key,'error','unparsed')]+=1
    else:
     m=re.search(r'\b(Yes|No|Failed|Unknown)\b',v['stdout'],re.I); counts[(key,'result',m.group(1).lower() if m else 'unparsed')]+=1
  summary+=['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}'];summary.extend(f'{a} / {b} / {c}: {n}' for (a,b,c),n in sorted(counts.items()))
 except Exception as e: summary.append(f'{source}: adapter failed: {type(e).__name__}')
(out/'summary.txt').write_text('\n'.join(summary))
