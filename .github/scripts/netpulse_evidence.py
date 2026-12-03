"""Extract compact, indexed evidence from the previous run's diagnostics."""
import json, os
from pathlib import Path
root=Path('downloaded')
mapping={'Netflix':'netflix','Disney+':'disney','YouTube Premium':'youtube','HBO Max':'hbomax', 'Hulu':'hulu','Prime Video':'prime_video','TikTok':'tiktok','Spotify':'spotify','ChatGPT':'chatgpt_web','Claude':'claude','Gemini':'gemini'}
for sub in ('v2rayfree','shaoyouvip'):
    folder=root / ('netpulse-comparison-'+sub)
    result_files=list(folder.rglob('netpulse-results.json'))
    if len(result_files)!=1: raise ValueError(f'{sub}: expected exactly one result file, got {len(result_files)}')
    results=json.loads(result_files[0].read_text())
    traces={}
    for p in folder.rglob('node-traces/*.json'):
        tr=json.loads(p.read_text())
        if tr['index'] in traces: raise ValueError('duplicate index')
        traces[tr['index']]=tr
    values={target:[] for target in mapping}
    for row in sorted(results,key=lambda r:r['index']):
        tr=traces.get(row['index'])
        if not tr or tr.get('name')!=row.get('name') or tr.get('server')!=row.get('server'): continue
        baseline={c.get('platform'):c.get('outcome') for c in tr.get('unlock',[])}
        for target, check in (row.get('unlock',{}).get('value') or {}).items():
            if target not in mapping: continue
            status=check.get('status')
            if status not in {'ok','negative','unknown','error','skipped'}: status='unknown'
            outcome=baseline.get(mapping[target])
            if outcome not in {'unlocked','restricted','network_error','unknown','observed','skipped'}: outcome=None
            code=check.get('evidence',{}).get('http_code')
            if not isinstance(code,int) or not 100 <= code <= 599: code=None
            values[target].append([row['index'],outcome,status,code])
    # GitHub truncates an individual annotation at 4096 characters.
    keys=list(mapping)
    for group in (keys[:6],keys[6:]):
        text=json.dumps({'subscription':sub,'fields':['index','nodechecker_outcome','netpulse_status','netpulse_http_code'],'targets':{k:values[k] for k in group}},ensure_ascii=False,separators=(',',':'))
        if len(text)>4000: raise ValueError('evidence annotation would be truncated')
        print('::notice::NETPULSE_EVIDENCE '+text)
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf8') as f: f.write(f'## {sub}\n```json\n{text}\n```\n')
