import collections,concurrent.futures,hashlib,json,os,re,subprocess,tempfile
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names,load_nodes
root=Path.cwd();out=root/'results';out.mkdir(exist_ok=True)
script=(root/'mirror/media_test.sh').read_text(); funcs=['PharseJSON','MediaUnlockTest_BahamutAnime','MediaUnlockTest_BilibiliChinaMainland','MediaUnlockTest_BilibiliHKMCTW','MediaUnlockTest_BilibiliTW']
chunks=[]
for f in funcs:
 m=re.search(r'^function '+f+r'\(\) \{.*?^\}',script,re.M|re.S)
 if not m:raise RuntimeError(f)
 chunks.append(m.group())
(root/'adapted.sh').write_text('UA_Browser="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/80.0.3987.87 Safari/537.36"\n'+'\n'.join(chunks)+'\n'+ '\n'.join(f'{f} 4' for f in funcs[1:])+'\n')
(out/'metadata.json').write_text(json.dumps({'mirror':'xsidc/StreamUnlockTest@3fa0e3187ce5bf7a2aba4622b52ec5ef90459b81','provenance':'README references original repository; commit author LovelyHaochi; historical snapshot, not proof of latest source','source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee','method':'Extracted unmodified original four functions and JSON helper; IPv4 and HTTPS proxy through per-node Mihomo; no full interactive script, no node-checker. No Claude function. Bahamut any error code No is not reliable region evidence.'},indent=2))
def task(item):
 name,port=item; env={k:v for k,v in os.environ.items() if k.lower() not in ('gh_token','github_token','http_proxy','https_proxy','all_proxy','no_proxy')};env.update({'https_proxy':f'http://127.0.0.1:{port}','NO_PROXY':''})
 try:
  with tempfile.TemporaryDirectory() as work:r=subprocess.run(['bash',str(root/'adapted.sh')],cwd=work,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=48)
  lines=r.stdout.replace('\r','').splitlines();statuses=[]
  for line in lines:
   if 'Network Connection' in line:statuses.append('network_error')
   elif 'Parse Json' in line:statuses.append('parse_error')
   elif re.search(r'\bYes\b',line):statuses.append('yes')
   elif re.search(r'\bNo\b',line):statuses.append('no')
   elif 'Failed' in line:statuses.append('other_failure')
  return {'node_sha256':hashlib.sha256(name.encode()).hexdigest(),'exit':r.returncode,'statuses':statuses}
 except subprocess.TimeoutExpired:return {'node_sha256':hashlib.sha256(name.encode()).hexdigest(),'exit':'timeout','statuses':[]}
summary=['Historical mirror of LovelyHaochi StreamUnlockTest, author-confirmed commit, not original full interactive app. Extracted original functions through proxies. No Claude support. Bahamut No is any error code, not necessarily geographic restriction. Failed is not blocked.']
for source in ('source1','source2'):
 nodes,_,_=load_nodes(source+'.yaml');dedupe_names(nodes)
 with MihomoRunner(nodes,iface='') as runner:
  items=list(runner.ports.items());rejected=len(runner.rejected)
  with concurrent.futures.ThreadPoolExecutor(max_workers=16) as p:records=list(p.map(task,items))
 (out/(source+'.json')).write_text(json.dumps({'parsed':len(nodes),'listeners':len(items),'rejected':rejected,'records':records},indent=2))
 summary+=['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}']
 for i,f in enumerate(funcs[1:]):
  c=collections.Counter(r['statuses'][i] if len(r['statuses'])>i else 'missing_or_timeout' for r in records)
  summary.append(f'{f}: {dict(c)}')
(out/'summary.txt').write_text('\n'.join(summary))
