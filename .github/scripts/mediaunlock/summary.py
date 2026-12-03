import collections, hashlib, json, os
from pathlib import Path
from urllib.parse import quote
root=Path(os.environ['RUNNER_TEMP'])
nodes=json.loads((root/'mediaunlock-results.json').read_text())
traces=[json.loads(p.read_text()) for p in (root/'diagnostics').glob('**/node-traces/*.json')]
base={r['index']:r for r in traces}
assert len(base)==len(traces)
assert len({r['index'] for r in nodes})==len(nodes)
mapping={
 'Netflix':'netflix','Disney+':'disney','Youtube Premium':'youtube','TikTok':'tiktok',
 'Amazon Prime Video':'prime_video','Dazn':'dazn','Bilibili Anime':'bilibili_hkmctw','Viu.com':'viu',
 '4GTV':'4gtv','Bahamut Anime':'bahamut','CatchPlay+':'catchplay','Hami Video':'hamivideo',
 'KKTV':'kktv','LineTV':'linetv','MyTVSuper':'tvb','Abema':'abema','DMM':'dmm',
 'Telasa':'telasa','TVer':'tver','U-NEXT':'unext','Radiko':'radiko','Discovery+':'discovery',
 'ESPN+':'espn','Hotstar':'hotstar','Max':'hbomax','ParamountPlus':'paramount','Peacock TV':'peacock',
 'OpenAI ChatGPT':'chatgpt_web','Anthropic Claude':'claude','Microsoft Copilot':'copilot','Google Gemini':'gemini',
}
valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'}
statuses=collections.Counter(); values=collections.defaultdict(list); matched=0; mismatched=0
for row in sorted(nodes,key=lambda x:x['index']):
    trace=base.get(row['index'])
    same=bool(trace and trace.get('name')==row.get('name') and trace.get('server')==row.get('server'))
    matched+=int(same); mismatched+=int(bool(trace) and not same)
    checks={c['platform']:valid.get(c.get('outcome')) for c in (trace if same else {}).get('unlock',[])}
    for result in row['results']:
        statuses[str(result.get('status'))]+=1
        name=result['name']
        values[name].append([row['index'],checks.get(mapping.get(name)),result.get('status'),result.get('region') or None])
summary={'subscription':os.environ['SUBSCRIPTION_NAME'],
    'snapshot_sha256':hashlib.sha256((root/'snapshot').read_bytes()).hexdigest(),
    'baseline_exit_code':int((root/'baseline-exit').read_text()),
    'mediaunlock_exit_code':int((root/'mediaunlock-exit').read_text()),
    'baseline_nodes':len(traces),'mediaunlock_nodes':len(nodes),'matched_identity':matched,
    'identity_mismatches':mismatched,'adapter_errors':sum(bool(r.get('adapter_error')) for r in nodes),
    'provider_count':len(values),'provider_records':sum(len(n['results']) for n in nodes),
    'status_counts':dict(statuses)}
(root/'mediaunlock-summary.json').write_text(json.dumps({'summary':summary,'mapping':mapping,'targets':values},ensure_ascii=False,indent=2))
print('::notice::MEDIAUNLOCK_SUMMARY '+json.dumps(summary,ensure_ascii=False,separators=(',',':')))
keys=sorted(values)
for start in range(0,len(keys),8):
    group={key:values[key] for key in keys[start:start+8]}
    text=json.dumps({'subscription':summary['subscription'],'fields':['index','nodechecker','mediaunlock_status','region'],'targets':group},ensure_ascii=False,separators=(',',':'))
    assert len(text)<3900
    print('::notice::MEDIAUNLOCK_EVIDENCE '+text)
with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf8') as f:
    f.write('## MediaUnlockTest comparison\n```json\n'+json.dumps(summary,ensure_ascii=False,indent=2)+'\n```\n')
