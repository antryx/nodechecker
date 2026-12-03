import collections
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names, load_nodes

root = Path.cwd()
out = root / 'results'
out.mkdir(exist_ok=True)
meta = {
    'source1': {'repo':'snakem982/proxypool','commit':'ac4052aeae37365a6655ea75a80492a98a49cc3f','path':'source/clash-meta-2.yaml'},
    'source2': {'repo':'Barabama/FreeNodes','commit':'092bf6ce3ec28dd8cd3c46890d434387134ff5ee','path':'nodes/cfmem.yaml'},
    'streamprobe': 'ea79a0531ce88ba33c84ef222aeb6fd7a44196c6',
    '1-stream': 'ef841d0a2910a44a6ca565e3a03de0f2282d83b3',
    'node_adapter': 'a57a3407239c88030aa88a524d47da88110ed802',
    'warning': 'The two projects use different probes and definitions. Unknown, timeout and unsupported must not be treated as locked. Names are SHA-256 hashes, matched within the same pinned source and parser.',
}
(out/'metadata.json').write_text(json.dumps(meta,ensure_ascii=False,indent=2))
ansi = re.compile(r'\x1b\[[0-9;]*m')
summary = ['Same pinned public subscription snapshots; node-checker was not rerun.',
           'Output artifact contains per-node name hashes and sanitized tool statuses.',
           'A project failure, HTTP error or unknown must not be assumed to prove geo-restriction.']

for source in ('source1', 'source2'):
    try:
        nodes, warns, _ = load_nodes(f'{source}.yaml')
        original_count = len(nodes)
        dedupe_names(nodes)
        with MihomoRunner(nodes, iface='') as runner:
            items = list(runner.ports.items())
            rejected = len(runner.rejected)
            def execute(item):
                name, port = item
                proxy = f'http://127.0.0.1:{port}'
                record = {'name_sha256':hashlib.sha256(name.encode()).hexdigest(), 'results':{}}
                commands = {
                    'streamprobe_tw': [str(root/'streamprobe-bin'), '-p', proxy, 'media', 'tw', '--json'],
                    '1stream_claude': ['bash', str(root/'one-stream/check.sh'), '-P', proxy, '-F', 'AIUnlockTest_Claude'],
                    '1stream_bahamut': ['bash', str(root/'one-stream/check.sh'), '-P', proxy, '-F', 'MediaUnlockTest_BahamutAnime'],
                    '1stream_bilibili_hkmctw': ['bash', str(root/'one-stream/check.sh'), '-P', proxy, '-F', 'MediaUnlockTest_BilibiliHKMCTW'],
                }
                for key, cmd in commands.items():
                    try:
                        # Each 1-stream process has its own cookie file; no shared cwd.
                        with tempfile.TemporaryDirectory(prefix='probe-') as work:
                            p = subprocess.run(cmd, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=45, env={k:v for k,v in os.environ.items() if k not in ('GH_TOKEN','GITHUB_TOKEN')})
                        text = ansi.sub('',p.stdout).replace('\r','\n')
                        if key == 'streamprobe_tw':
                            start = text.find('{')
                            data = json.loads(text[start:]) if start >= 0 else {}
                            selected = [r for r in data.get('results',[]) if r.get('name') in ('Bahamut Anime','Bilibili')]
                            record['results'][key] = [{'name':r['name'],'status':r.get('status','unknown')} for r in selected] or [{'name':'none','status':'no_result'}]
                        else:
                            relevant = [line for line in text.splitlines() if ('Claude:' in line or 'Bahamut Anime:' in line or 'Bilibili' in line)]
                            line = relevant[0] if relevant else ''
                            match = re.search(r'\b(Yes|No|Failed|Error|Unknown)\b',line,re.I)
                            record['results'][key] = match.group(1).lower() if match else 'unparsed'
                    except subprocess.TimeoutExpired:
                        record['results'][key] = 'timeout'
                    except (OSError,ValueError,KeyError):
                        record['results'][key] = 'error'
                return record
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                records = list(pool.map(execute,items))
        (out/f'{source}.json').write_text(json.dumps({'source':source,'parsed':original_count,'listeners':len(items),'rejected':rejected,'records':records},ensure_ascii=False,indent=2))
        summary += ['',f'{source}: parsed={original_count}, proxy listeners={len(items)}, rejected={rejected}']
        counts = collections.Counter()
        for rec in records:
            for key,val in rec['results'].items():
                if isinstance(val,list):
                    for row in val: counts[(key,row['name'],row['status'])]+=1
                else: counts[(key,'result',val)]+=1
        summary.extend(f'{k[0]} / {k[1]} / {k[2]}: {n}' for k,n in sorted(counts.items()))
    except Exception:
        summary.append(f'{source}: adapter failed; no complete results.')
(out/'summary.txt').write_text('\n'.join(summary),encoding='utf-8')
