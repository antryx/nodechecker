import concurrent.futures,json,os,re,subprocess
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP'])
manifest=json.loads((root/'bridge-manifest.json').read_text())
logs=root/'streamprobe-logs';logs.mkdir()
valid={'Yes','No','Web Only','App Only','Originals Only','Failed','Network Error'}
def node(row):
    r={k:row[k] for k in ('index','name','server')};r['results']=[]
    if not row.get('address'):r['adapter_error']=True;return r
    try:
        cp=subprocess.run([str(root/'streamprobe-probe'),'http://'+row['address']],text=True,capture_output=True,timeout=200,env={'PATH':'/usr/bin:/bin','HOME':str(root)})
        if cp.returncode:
            r['adapter_error']=True;r['exit_code']=cp.returncode
        else:
            items=json.loads(cp.stdout)
            for item in items:
                reg=item.get('region','')
                # Preserve only conservative region labels, not arbitrary server content.
                if not re.fullmatch(r'[A-Za-z]{2,3}',reg):item.pop('region',None)
                if not isinstance(item['status'],str) or not (item['status'] in valid or re.fullmatch(r'HTTP \d{3}',item['status'])):item['status']='unrecognized'
            r['results']=items
        safe=[s for s in cp.stderr.splitlines() if re.fullmatch(r'\d{4}/\d\d/\d\d \d\d:\d\d:\d\d (HTTP method=(GET|POST) host=[A-Za-z0-9.\-]+ (result=error|status=\d{3})|group=[a-z]+ (start|complete count=\d+))',s)]
        (logs/f'{row["index"]:03}.log').write_text('\n'.join(safe)+'\n')
    except (subprocess.TimeoutExpired,ValueError,KeyError):r['adapter_error']=True;r['exit_code']=124
    return r
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:rows=list(pool.map(node,manifest))
(root/'streamprobe-results.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2))
print(f'complete nodes={len(rows)} entries={sum(len(r["results"]) for r in rows)} errors={sum(bool(r.get("adapter_error")) for r in rows)}')
