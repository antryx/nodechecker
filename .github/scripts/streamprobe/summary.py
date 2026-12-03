import collections,hashlib,json,os
from pathlib import Path
root=Path(os.environ['RUNNER_TEMP']);nodes=json.loads((root/'streamprobe-results.json').read_text())
traces=[json.loads(p.read_text()) for p in (root/'diagnostics').glob('**/node-traces/*.json')];base={r['index']:r for r in traces}
assert len(base)==len(traces)
mapping={
'global/Netflix':'netflix','global/Disney+':'disney','global/YouTube Premium':'youtube','global/Amazon Prime Video':'prime_video','global/Spotify':'spotify','global/TikTok':'tiktok','global/Dazn':'dazn',
'na/ESPN+':'espn','na/HBO Max / Max':'hbomax','na/Peacock TV':'peacock','na/Paramount+':'paramount','na/Hulu':'hulu',
'jp/DMM TV':'dmm','jp/AbemaTV':'abema','jp/U-NEXT':'unext','jp/TVer':'tver',
'hk/MyTVSuper':'tvb','hk/HBO GO Asia':'hbogo_asia','tw/KKTV':'kktv','tw/CatchPlay+':'catchplay','tw/Hami Video':'hamivideo','tw/Bahamut Anime':'bahamut','tw/Bilibili Taiwan':'bilibili_tw',
'sa/HBO Max / Max':'hbomax','sea/HBO GO Asia':'hbogo_asia','sea/CatchPlay+':'catchplay', 'openai/OpenAI (ChatGPT)':'chatgpt_web'}
valid={'unlocked':'U','restricted':'R','unknown':'?','network_error':'E','skipped':'S','observed':'O'}
values=collections.defaultdict(list);statuses=collections.Counter(); matched=0
for row in sorted(nodes,key=lambda x:x['index']):
    trace=base.get(row['index']);same=bool(trace and trace.get('name')==row['name'] and trace.get('server')==row['server']);matched+=int(same)
    checks={c['platform']:valid.get(c.get('outcome')) for c in (trace if same else {}).get('unlock',[])}
    for x in row['results']:
        key=x['group']+'/'+x['name'].strip();statuses[x['status']]+=1
        values[key].append([row['index'],checks.get(mapping.get(key)),x['status'],x.get('region') or None])
summary={'subscription':os.environ['SUBSCRIPTION_NAME'],'sha256':hashlib.sha256((root/'snapshot').read_bytes()).hexdigest(),
 'baseline_exit':int((root/'baseline-exit').read_text()),'probe_exit':int((root/'streamprobe-exit').read_text()),'baseline_nodes':len(traces),'probe_nodes':len(nodes),'identity_matched':matched,
 'adapter_errors':sum(bool(n.get('adapter_error')) for n in nodes),'target_count':len(values),'records':sum(map(len,values.values())),'status_counts':dict(statuses)}
(root/'streamprobe-summary.json').write_text(json.dumps({'summary':summary,'mapping':mapping,'targets':values},ensure_ascii=False,indent=2))
print('::notice::STREAM_SUMMARY '+json.dumps(summary,ensure_ascii=False,separators=(',',':')))
keys=sorted(values)
# Two targets per annotation avoids truncation even for 16 nodes with longer statuses.
for start in range(0,len(keys),2):
    d={k:values[k] for k in keys[start:start+2]}
    text=json.dumps({'subscription':summary['subscription'],'fields':['index','nodechecker','streamprobe','region'],'targets':d},ensure_ascii=False,separators=(',',':'))
    assert len(text.encode('utf-8'))<3800
    print('::notice::STREAM_EVIDENCE '+text)
with open(os.environ['GITHUB_STEP_SUMMARY'],'a') as f:f.write('## StreamProbe comparison\n```json\n'+json.dumps(summary,ensure_ascii=False,indent=2)+'\n```\n')
