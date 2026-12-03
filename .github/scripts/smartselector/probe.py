import concurrent.futures,json,os,re,subprocess
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']); rows=json.loads((root/'bridge-manifest.json').read_text());logs=root/'selector-logs';logs.mkdir()
def run(row):
    ret={k:row[k] for k in ('index','name','server')};ret['results']=[]
    if not row.get('address'):ret['adapter_error']=True;return ret
    try:
        cp=subprocess.run([str(root/'selector-probe'),'http://'+row['address']],timeout=80,capture_output=True,text=True,env={'PATH':'/usr/bin:/bin','HOME':str(root)})
        if cp.returncode:ret.update(adapter_error=True,exit_code=cp.returncode)
        else:ret['results']=json.loads(cp.stdout)
        safe=[l for l in cp.stderr.splitlines() if re.fullmatch(r'(HTTP method=GET host=[A-Za-z0-9.\-]+ (result=error|status=\d{3})|CHECK profile=[a-z-]+ kind=(native_strict|adapted_reachability) status=(passed|failed|restricted) http=\d{1,3})',l)]
        (logs/f'{row["index"]:03}.log').write_text('\n'.join(safe)+'\n')
    except (ValueError,subprocess.TimeoutExpired):ret.update(adapter_error=True,exit_code=124)
    return ret
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:results=list(pool.map(run,rows))
(root/'selector-results.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
print('nodes=',len(results),'records=',sum(len(r['results']) for r in results),'errors=',sum(bool(r.get('adapter_error')) for r in results))
