"""Run real web API via ASGI transport against a local real MiaoSpeed backend.
Private subscriptions, raw node information, trace printouts and backend output
stay in RUNNER_TEMP; annotations contain only indexed sanitized results.
"""
import asyncio, collections, contextlib, json, os, re, sys, time
from pathlib import Path
import httpx
root=Path(os.environ['RUNNER_TEMP']); web=Path(os.environ['GITHUB_WORKSPACE'])/'miaospeed-web'
sys.path.insert(0,str(web)); os.chdir(web)
# Don't print upstream service diagnostics, which can include sensitive node data.
with open(os.devnull,'w') as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
 import main
 main.speed_test_service.client.config.token='arena-test-runtime'
 main.speed_test_service.client.config.buildtoken='arena|test|only'

scripts=['Youtube','Disney+','OpenAI','Claude','Netflix','Bilibili','Copilot','TikTok','Viu']
tests=[{'name':'TEST_SCRIPT','title':name,'kind':'script','script_name':name} for name in scripts]
mapping={'Youtube':'youtube','Disney+':'disney','OpenAI':'chatgpt_web','Claude':'claude','Netflix':'netflix','Bilibili':'bilibili_hkmctw','Copilot':'copilot','TikTok':'tiktok','Viu':'viu'}
valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'}
identities=json.loads((root/'identities.json').read_text()); lookup=collections.defaultdict(collections.deque)
for e in identities: lookup[(e['name'].strip(),e['server'])].append(e['index'])
traces=[json.loads(p.read_text()) for p in (root/'diagnostics').glob('**/node-traces/*.json')]
base={r['index']:r for r in traces}; assert len(base)==len(traces)

def clean(value):
 if value is None: return 'MISSING'
 value=str(value).strip()
 # Avoid exposing arbitrary response content or unexpected output.
 if len(value)>45 or not re.fullmatch(r'[\w\s\-+/.():（）🇦-🇿\u4e00-\u9fff]*', value): return 'OTHER'
 return value or 'EMPTY'

async def main_async():
 transport=httpx.ASGITransport(app=main.app)
 async with httpx.AsyncClient(transport=transport,base_url='http://local-test',timeout=30) as client:
  # A real API+backend run with an unusable HTTP proxy tests that selected
  # scripts do not silently fall back to a direct connection.
  bad=root/'bad-node.json'
  bad.write_text(json.dumps({'proxies':[{'name':'synthetic-bad-proxy','type':'http','server':'127.0.0.1','port':1}]}))
  check=await client.post('/api/speedtest',json={'subscription':str(bad),'node_indices':[0],'sort_by':'subscription_order','tests':tests})
  if check.status_code!=200: raise RuntimeError('fail-closed task submission failed')
  taskid=check.json()['task_id']; until=time.monotonic()+90; data={}
  while time.monotonic()<until:
   response=await client.get('/api/speedtest/'+taskid);data=response.json()
   if data.get('status') in ('completed','failed'):break
   await asyncio.sleep(.5)
  if data.get('status')!='completed' or len(data.get('results',[]))!=1: raise RuntimeError('fail-closed task did not complete')
  v=data['results'][0].get('values',{})
  texts=[clean(v.get(k,{}).get('display')) for k in scripts]
  if any(('解锁' in t or t in ('YES','Yes')) for t in texts): raise RuntimeError('unavailable proxy produced a positive script result')
  print('::notice::MIAOWEB_NEGATIVE '+json.dumps({'bad_proxy_task':data.get('status'),'values':texts},ensure_ascii=False,separators=(',',':')))
  native=await client.post('/api/speedtest/parse',json={'subscription':str(root/'snapshot')})
  native_status=native.status_code
  if native_status==200:
   native_nodes=native.json()['nodes']; source=root/'snapshot'; mode='native'
  else:
   native_nodes=[]; source=root/'converted-clash.json'; mode='converted'
  parsed=await client.post('/api/speedtest/parse',json={'subscription':str(source)})
  if parsed.status_code!=200:
   out={'subscription':os.environ['SUBSCRIPTION_NAME'],'native_status':native_status,'mode':mode,'parse_status':parsed.status_code,'parse_failed':True}
   (root/'miao-web-summary.json').write_text(json.dumps(out));print('::notice::MIAOWEB_SUMMARY '+json.dumps(out));return
  nodes=parsed.json()['nodes']; indexed=[]
  for row in nodes:
   key=(row['name'].strip(),row['address']); q=lookup[key]; idx=q.popleft() if q else None
   indexed.append({'web_index':row['index'],'baseline_index':idx,'row':row})
  sem=asyncio.Semaphore(4)
  async def task(entry):
   async with sem:
    row=entry['row']; idx=entry['baseline_index']
    req={'subscription':str(source),'node_indices':[row['index']],'sort_by':'subscription_order','tests':tests}
    try:
     response=await client.post('/api/speedtest',json=req)
     if response.status_code!=200:return {'index':idx,'state':'submit_http_'+str(response.status_code),'values':{}}
     task_id=response.json()['task_id']
     until=time.monotonic()+150
     while time.monotonic()<until:
      poll=await client.get('/api/speedtest/'+task_id); data=poll.json();state=data.get('status')
      if state in ('completed','failed'):
       result=data.get('results',[])
       identity=bool(len(result)==1 and result[0].get('name')==row['name'] and result[0].get('address')==row['address'])
       v=result[0].get('values',{}) if identity else {}
       return {'index':idx,'state':state,'identity':identity,'values':{k:clean(v.get(k,{}).get('display')) for k in scripts},'error_present':bool(data.get('error'))}
      await asyncio.sleep(.5)
     return {'index':idx,'state':'timeout','values':{}}
    except (httpx.HTTPError,ValueError,KeyError):return {'index':idx,'state':'adapter_error','values':{}}
  rows=await asyncio.gather(*(task(e) for e in indexed))
  counts=collections.Counter(x['state'] for x in rows); targets={k:[] for k in scripts}
  for r in rows:
   idx=r['index']; trace=base.get(idx); checks={c['platform']:valid.get(c.get('outcome')) for c in (trace or {}).get('unlock',[])}
   for k in scripts: targets[k].append([idx,checks.get(mapping[k]),r['values'].get(k,'MISSING'),r['state'],bool(r.get('identity'))])
  summary={'subscription':os.environ['SUBSCRIPTION_NAME'],'native_parse_status':native_status,'native_nodes':len(native_nodes),'mode':mode,'web_nodes':len(nodes),'matched':sum(r['index'] is not None for r in rows),'baseline_nodes':len(base),'identity_confirmed':sum(bool(r.get('identity')) for r in rows),'task_states':dict(counts),'records':sum(sum(v!='MISSING' for v in r['values'].values()) for r in rows),'scripts':len(scripts)}
  out={'summary':summary,'fields':['baseline_index','nodechecker','web_text','task_state','identity_confirmed'],'targets':targets}
  (root/'miao-web-summary.json').write_text(json.dumps(out,ensure_ascii=False,indent=2))
  print('::notice::MIAOWEB_SUMMARY '+json.dumps(summary,separators=(',',':')))
  for i in range(0,len(scripts),3):
   payload=json.dumps({'subscription':summary['subscription'],'targets':{k:targets[k] for k in scripts[i:i+3]}},ensure_ascii=False,separators=(',',':'))
   assert len(payload)<3900
   print('::notice::MIAOWEB_EVIDENCE '+payload)
# Suppress all upstream diagnostic prints; then print only generated safe notices.
from io import StringIO
buf=StringIO()
with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
 asyncio.run(main_async())
for line in buf.getvalue().splitlines():
 if line.startswith('::notice::MIAOWEB_'): print(line)
