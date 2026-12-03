import json,os
from pathlib import Path
files=list(Path('download').rglob('streamprobe-summary.json'));assert len(files)==1,files
obj=json.loads(files[0].read_text()); summary=obj['summary'];values=obj['targets'];keys=sorted(values)
shard=int(os.environ['SHARD']); pairs=[keys[i:i+2] for i in range(0,len(keys),2)]
assert len(pairs)==32 and len(values)==64
for i,pair in enumerate(pairs):
    if i%4!=shard:continue
    text=json.dumps({'subscription':summary['subscription'],'fields':['index','nodechecker','streamprobe','region'],'targets':{k:values[k] for k in pair}},ensure_ascii=False,separators=(',',':'))
    assert len(text.encode())<3800
    print('::notice::STREAM_FULL '+text)
