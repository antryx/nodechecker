import collections,concurrent.futures,hashlib,importlib.util,json,os,re,subprocess,tempfile
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names,load_nodes
root=Path.cwd();out=root/'results';out.mkdir(exist_ok=True)
meta={'source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f/source/clash-meta-2.yaml','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee/nodes/cfmem.yaml','netpulse':'da780b9cb17d4c50c6816dcc67699510998da8af','ipcheck_plus':'a4cddbb57103c1e948bf281fd15c73af1fc04334','node_adapter':'a57a3407239c88030aa88a524d47da88110ed802','method':'NetPulse original check_unlock with requests session forced to node proxy; ipcheck-plus original functions sourced without main, supplied proxy, localhost DNS diagnostics omitted from saved rows; API != website; homepage != content unlock.'}
(out/'metadata.json').write_text(json.dumps(meta,indent=2))
spec=importlib.util.spec_from_file_location('netpulse',root/'netpulse/netpulse.py'); netpulse=importlib.util.module_from_spec(spec);spec.loader.exec_module(netpulse)
t=(root/'ipcheck/ipcheck-plus.sh').read_text();assert t.endswith('\nmain\n');(root/'ipcheck-functions.sh').write_text(t[:-6])
ansi=re.compile(r'\x1b\[[0-9;]*m')
def task(item):
 name,port=item;proxy=f'http://127.0.0.1:{port}';rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest(),'results':{}}
 try:
  session=netpulse._session();session.proxies={'http':proxy,'https':proxy}
  raw=netpulse.check_unlock(session)
  rec['results']['netpulse']={'status':raw['status'],'duration_ms':raw['duration_ms'],'services':{k:{'status':v['status'],'value':v['value'],'http_code':v.get('evidence',{}).get('http_code'),'error':(v.get('error') or '').split(':')[0]} for k,v in (raw.get('value') or {}).items()}}
 except Exception as e:rec['results']['netpulse']={'error':type(e).__name__}
 with tempfile.TemporaryDirectory(prefix='probe-') as work:
  shell='source "$1" --proxy "$2" --timeout 8; check_netflix; check_disney; check_youtube; check_tiktok; check_chatgpt; check_trace_ai Claude claude.ai; check_http_service STREAM Bilibili www.bilibili.com /; check_http_service STREAM Bahamut gamer.com.tw /; awk -F "\\t" \'{print $2 "\\t" $4 "\\t" $5}\' "$ROWS_FILE"'
  env={k:v for k,v in os.environ.items() if k not in ('GH_TOKEN','GITHUB_TOKEN')}
  try:
   p=subprocess.run(['bash','-c',shell,'adapter',str(root/'ipcheck-functions.sh'),proxy],cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=145,env=env)
   rec['results']['ipcheck_plus']={'exit':p.returncode,'rows':ansi.sub('',p.stdout).splitlines(),'stderr_present':bool(p.stderr)}
  except subprocess.TimeoutExpired:rec['results']['ipcheck_plus']={'exit':'timeout','rows':[]}
 return rec
summary=['NetPulse check_unlock and ipcheck-plus selected original functions with proxy adapters; no node-checker. NetPulse Claude/ChatGPT/Gemini use APIs; ipcheck-plus Bilibili/Bahamut test homepage reachability, not videos. No result is ground truth.']
for source in ('source1','source2'):
 try:
  nodes,_,_=load_nodes(source+'.yaml');dedupe_names(nodes)
  with MihomoRunner(nodes,iface='') as runner:
   items=list(runner.ports.items());rejected=len(runner.rejected)
   with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:records=list(pool.map(task,items))
  (out/(source+'.json')).write_text(json.dumps({'parsed':len(nodes),'listeners':len(items),'rejected':rejected,'records':records},ensure_ascii=False,indent=2))
  counts=collections.Counter()
  for r in records:
   net=r['results']['netpulse'];
   if 'error' in net:counts[('netpulse','adapter',net['error'])]+=1
   for name,v in net.get('services',{}).items(): counts[('netpulse',name,v['status'])]+=1
   ipc=r['results']['ipcheck_plus'];
   if ipc['exit']!=0:counts[('ipcheck_plus','process',str(ipc['exit']))]+=1
   for line in ipc['rows']:
    fields=line.split('\t')
    if len(fields)>=2:counts[('ipcheck_plus',fields[0],fields[1])]+=1
  summary+=['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}'];summary.extend(f'{a} / {b} / {c}: {n}' for (a,b,c),n in sorted(counts.items()))
 except Exception as e:summary.append(f'{source}: adapter failed: {type(e).__name__}')
(out/'summary.txt').write_text('\n'.join(summary))
