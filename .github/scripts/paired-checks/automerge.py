"""Call upstream _check_unlocks unchanged, via nodechecker's SOCKS bridge."""
import asyncio,json,os,sys
from pathlib import Path
import aiohttp
from aiohttp_socks import ProxyConnector
from core.tester import SingBoxTester,TestResult
from core.parser import Node
root=Path(os.environ['RUNNER_TEMP'])
rows=json.loads((root/'socks-manifest.json').read_text())
sem=asyncio.Semaphore(8)
async def node(row):
    out={k:row.get(k) for k in ('index','name','server')}
    if not row.get('socks_port'):
        out['adapter_error']=True;return out
    async with sem:
        event=[];trace=aiohttp.TraceConfig()
        async def ended(session,ctx,p): event.append({'host':p.url.host,'status':p.response.status})
        async def failed(session,ctx,p): event.append({'host':p.url.host,'error':type(p.exception).__name__})
        trace.on_request_end.append(ended);trace.on_request_exception.append(failed)
        tester=SingBoxTester(sb_path='/usr/bin/true',unlock_budget_sec=4.0)
        result=TestResult(Node(type='',tag='',server='',server_port=0))
        connector=ProxyConnector.from_url(f"socks5://127.0.0.1:{row['socks_port']}")
        try:
            async with aiohttp.ClientSession(connector=connector,trace_configs=[trace],trust_env=False) as session:
                await asyncio.wait_for(tester._check_unlocks(session,result),timeout=4)
        except asyncio.TimeoutError: out['overall_timeout']=True
        out.update(netflix=result.netflix_ok,chatgpt=result.chatgpt_ok,events=event)
        print('node='+str(row['index'])+' '+json.dumps(event,ensure_ascii=True),flush=True)
        return out
async def main():
    values=await asyncio.gather(*(node(row) for row in rows))
    (root/'automerge-results.json').write_text(json.dumps(values,ensure_ascii=False,indent=2),encoding='utf8')
asyncio.run(main())
