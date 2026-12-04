import concurrent.futures, json, os, re, subprocess, tempfile
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP'])
script=Path(os.environ['GITHUB_WORKSPACE'])/'nodechecker/.github/scripts/lmc999/one.sh'
manifest=json.loads((root/'bridge-manifest.json').read_text())
targets={
 'ChatGPT':'WebTest_OpenAI','Gemini':'WebTest_Gemini','Claude':'WebTest_Claude',
 'Prime Video':'MediaUnlockTest_PrimeVideo','Viu.com':'MediaUnlockTest_ViuCom','Dazn':'MediaUnlockTest_Dazn',
 'Bilibili HKMCTW':'MediaUnlockTest_BilibiliHKMCTW','Abema':'MediaUnlockTest_AbemaTV',
 'Hami Video':'MediaUnlockTest_HamiVideo','4GTV':'MediaUnlockTest_4GTV','KKTV':'MediaUnlockTest_KKTV',
 'Paramount+':'MediaUnlockTest_ParamountPlus','Peacock':'MediaUnlockTest_PeacockTV','Hotstar':'MediaUnlockTest_HotStar',
 'U-NEXT':'MediaUnlockTest_unext','LineTV':'MediaUnlockTest_LineTVTW'}
logs=root/'lmc999-logs'; logs.mkdir()
def run(row, item):
    name, fn=item
    result={'name':name}
    with tempfile.TemporaryDirectory(dir=root,prefix='lmc-work-') as cwd:
        try:
            p=subprocess.run(['bash',str(script),str(root/'lmc-functions.sh'),'http://'+row['address'],fn],cwd=cwd,text=True,capture_output=True,timeout=50,
                env={'PATH':'/usr/bin:/bin','HOME':str(root),'TMPDIR':cwd})
            diagnostic=[x for x in p.stderr.splitlines() if re.fullmatch(r'CURL host=[A-Za-z0-9.\-]+ exit=\d+ http=(?:none|[\d,]+)',x)]
            (logs/f'{row["index"]:03d}-{fn}.log').write_text('\n'.join(diagnostic)+'\n')
            out=re.sub(r'\x1b\[[0-9;]*m','',p.stdout).strip()
            # Classify the displayed upstream text, without copying arbitrary content.
            text=out.split(':',1)[1].strip() if ':' in out else ''
            if re.match(r'Yes\b',text,re.I): status='YES'
            elif re.match(r'No\b',text,re.I): status='NO'
            elif re.match(r'Oversea Only\b',text,re.I): status='OVERSEA_ONLY'
            elif re.search(r'Banned',text,re.I): status='BANNED'
            elif re.match(r'Unknown\b',text,re.I): status='UNKNOWN'
            elif re.match(r'Failed\b',text,re.I): status='FAILED'
            else: status='UNRECOGNIZED'
            if 'Only Available with Web Browser' in text: status='WEB_ONLY'
            if 'Only Available with Mobile APP' in text: status='APP_ONLY'
            region=re.search(r'\(Region:\s*([A-Za-z]{2,3})\)',text)
            result.update(status=status,region=region.group(1).upper() if region else '',
                          curl_failures=sum(not x.startswith('CURL host=') or int(re.search(r' exit=(\d+)',x).group(1))!=0 for x in diagnostic),
                          curl_calls=len(diagnostic),exit_code=p.returncode)
        except subprocess.TimeoutExpired:
            result.update(status='TIMEOUT',curl_calls=0,curl_failures=0,exit_code=124)
    return result
def node(row):
    out={k:row[k] for k in ('index','name','server')}; out['results']=[]
    if not row.get('address'):out['adapter_error']=True; return out
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:out['results']=list(pool.map(lambda x:run(row,x),targets.items()))
    return out
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool: nodes=list(pool.map(node,manifest))
(root/'lmc999-results.json').write_text(json.dumps(nodes,ensure_ascii=False,indent=2))
print('nodes',len(nodes),'targets',len(targets),'records',sum(len(x['results']) for x in nodes),'adapter_errors',sum(bool(x.get('adapter_error')) for x in nodes))
