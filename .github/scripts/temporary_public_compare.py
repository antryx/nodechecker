import collections, concurrent.futures, hashlib, json, os, re, subprocess, tempfile
from pathlib import Path
from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names, load_nodes
root=Path.cwd(); out=root/'results'; out.mkdir(exist_ok=True)
meta={'source1':'snakem982/proxypool@ac4052aeae37365a6655ea75a80492a98a49cc3f/source/clash-meta-2.yaml','source2':'Barabama/FreeNodes@092bf6ce3ec28dd8cd3c46890d434387134ff5ee/nodes/cfmem.yaml','streamprobe':'ea79a0531ce88ba33c84ef222aeb6fd7a44196c6','1-stream':'ef841d0a2910a44a6ca565e3a03de0f2282d83b3','lmc999':'b6d4a6f9a87fc6eae6d3e62d0092ececcec8e844','node_adapter':'a57a3407239c88030aa88a524d47da88110ed802','method':'1-stream original CLI; streamprobe original CLI; lmc999 sourced unchanged functions with adapter initialization; IPv4 only. node-checker not rerun. URL/IP/address values in outputs are redacted.'}
(out/'metadata.json').write_text(json.dumps(meta,indent=2))
# Avoid original script's interactive main and dynamically downloaded executable ads.
lmc=(root/'lmc999/check.sh').read_text(); marker='\ncolor_print\n\ncheck_os_type\n'; assert lmc.count(marker)==1
(root/'lmc-functions.sh').write_text(lmc.split(marker)[0])
ansi=re.compile(r'\x1b\[[0-9;]*m')
def sanitize(s):
 s=ansi.sub('',s).replace('\r','\n')
 s=re.sub(r'https?://[^\s)]+','[URL]',s)
 s=re.sub(r'\b(?:\d{1,3}\.){3}\d{1,3}\b','[IP]',s)
 return s[:3000]
def run(cmd,work,timeout=65):
 try:
  p=subprocess.run(cmd,cwd=work,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,errors='replace',timeout=timeout,env={k:v for k,v in os.environ.items() if k not in ('GH_TOKEN','GITHUB_TOKEN')})
  return {'exit':p.returncode,'stdout':sanitize(p.stdout),'stderr':sanitize(p.stderr)}
 except subprocess.TimeoutExpired as e:
  return {'exit':'timeout','stdout':sanitize((e.stdout or b'').decode(errors='replace') if isinstance(e.stdout,bytes) else e.stdout or ''),'stderr':'timeout'}
def task(item):
 name,port=item; proxy=f'http://127.0.0.1:{port}'
 rec={'node_sha256':hashlib.sha256(name.encode()).hexdigest(),'results':{}}
 with tempfile.TemporaryDirectory(prefix='check-') as work:
  for func in ('MediaUnlockTest_BilibiliHKMCTW','MediaUnlockTest_BilibiliTW'):
   rec['results']['1stream_'+func]=run(['bash',str(root/'one-stream/check.sh'),'-P',proxy,'-F',func],work,45)
  rec['results']['streamprobe_tw']=run([str(root/'streamprobe-bin'),'-p',proxy,'media','tw','--json'],work,35)
  for func in ('MediaUnlockTest_BahamutAnime','MediaUnlockTest_BilibiliChinaMainland','MediaUnlockTest_BilibiliHKMCTW','MediaUnlockTest_BilibiliTW','WebTest_Claude'):
   # The original definitions are sourced unchanged. Skip startup menus, statistics and ads.
   shell='source "$1"; color_print; CURL_DEFAULT_OPTS="-4 -x $2 --max-time 10"; USE_IPV6=0; "$3"'
   rec['results']['lmc_'+func]=run(['bash','-c',shell,'adapter',str(root/'lmc-functions.sh'),proxy,func],work,45)
 return rec
summary=['Original project checks; lmc999 functions sourced without interactive startup/ads. IPv4 via per-node proxy.','Source snapshots and project commits pinned; node-checker not rerun.','Do not equate network errors or unknown with geo-restriction. Streamprobe Bilibili Taiwan is bilibili.tv homepage, not Bilibili CN video.']
for source in ('source1','source2'):
 try:
  nodes,warns,_=load_nodes(source+'.yaml'); dedupe_names(nodes)
  with MihomoRunner(nodes,iface='') as runner:
   items=list(runner.ports.items()); rejected=len(runner.rejected)
   with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool: records=list(pool.map(task,items))
  (out/(source+'.json')).write_text(json.dumps({'parsed':len(nodes),'listeners':len(items),'rejected':rejected,'records':records},ensure_ascii=False,indent=2))
  counts=collections.Counter()
  for r in records:
   for key,v in r['results'].items():
    text=v['stdout']; status='unparsed'
    if v['exit']=='timeout': status='timeout'
    elif v['exit']!=0: status='exit_error'
    elif key=='streamprobe_tw':
     try:
      data=json.loads(text[text.index('{'):]);
      for result in data['results']:
       if result['name'] in ('Bahamut Anime','Bilibili Taiwan'): counts[(key,result['name'],result['status'])]+=1
      continue
     except (ValueError,KeyError,TypeError): status='unparsed'
    else:
     # Only IPv4 result from 1-stream; capture the original line in artifact.
     lines=[line.strip() for line in text.splitlines() if re.search('Bilibili|Bahamut Anime|Claude:',line,re.I)]
     if lines:
      m=re.search(r'\b(Yes|No|Failed|Unknown)\b',lines[0],re.I)
      if m: status=m.group(1).lower()
    counts[(key,'result',status)]+=1
  summary += ['',f'{source}: parsed={len(nodes)}, listeners={len(items)}, rejected={rejected}']
  summary.extend(f'{a} / {b} / {c}: {n}' for (a,b,c),n in sorted(counts.items()))
 except Exception as e:
  summary.append(f'{source}: adapter failed: {type(e).__name__}')
(out/'summary.txt').write_text('\n'.join(summary))
