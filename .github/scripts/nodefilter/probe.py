import concurrent.futures,json,os,re,subprocess
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']); source=os.environ['NODEFILTER_SRC']; script=os.environ['NODEFILTER_HARNESS'];rows=json.loads((root/'bridge-manifest.json').read_text());logs=root/'nodefilter-logs';logs.mkdir()
def run(row):
    out={k:row[k] for k in ('index','name','server')};out['results']=[]
    if not row.get('address'):out['adapter_error']=True;return out
    try:
        cp=subprocess.run([str(root/'venv/bin/python'),script,row['address']],capture_output=True,text=True,timeout=140,env={'PATH':'/usr/bin:/bin','HOME':str(root),'PYTHONPATH':source})
        if cp.returncode:out.update(adapter_error=True,exit_code=cp.returncode)
        else:out['results']=json.loads(cp.stdout)
        safe=[l for l in cp.stderr.splitlines() if re.fullmatch(r'(HTTP method=GET host=[A-Za-z0-9.\-]+ (result=error|status=\d{3})|CHECK provider=[a-z_]+ status=(true|false))',l)]
        (logs/f'{row["index"]:03}.log').write_text('\n'.join(safe)+'\n')
    except (ValueError,subprocess.TimeoutExpired):out.update(adapter_error=True,exit_code=124)
    return out
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(run,rows))
(root/'nodefilter-results.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
print('nodes',len(results),'records',sum(len(r['results']) for r in results),'errors',sum(bool(r.get('adapter_error')) for r in results))
