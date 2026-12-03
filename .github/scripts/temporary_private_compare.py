import collections
import concurrent.futures
import csv
import glob
import json
import os
import re
import subprocess
from pathlib import Path

from nodescope.core import MihomoRunner
from nodescope.subscription import dedupe_names, load_nodes

# Snapshot and command output stay local to the disposable runner. Never publish
# arbitrary messages, names, addresses, endpoints or other trace content.
nodes, warnings, _ = load_nodes('snapshot')
raw_count = len(nodes)
dedupe_names(nodes)
checker_files = glob.glob('comparison/*.csv')
checker = collections.defaultdict(list)
if checker_files:
    with open(checker_files[0], encoding='utf-8-sig', newline='') as f:
        for row in csv.DictReader(f):
            checker[row['节点']].append(row)

ansi = re.compile(r'\x1b\[[0-9;]*m')

def test_one(item):
    name, port = item
    proxy = f'http://127.0.0.1:{port}'
    commands = {
        'UnlockTests': ['./ut-bin', '-http-proxy', proxy, '-json', '-m', '4', '-test', 'Claude,BahamutAnime,BilibiliAnime', '-timeout', '35s'],
        'MediaUnlockTest': ['./mut-bin', '-http-proxy', proxy, '-m', '4', '-test', 'Claude,BahamutAnime,BilibiliAnime'],
        'LegacyMediaUnlockTest': ['./legacy-bin', proxy],
    }
    outputs = {}
    for tool, cmd in commands.items():
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=50, env={k:v for k,v in os.environ.items() if k not in ('GITHUB_TOKEN','GH_TOKEN')})
            if tool in ('UnlockTests', 'LegacyMediaUnlockTest'):
                data = json.loads(proc.stdout)
                results = data.get('results', [])
                outputs[tool] = {r.get('name', ''): r.get('status', '') for r in results}
                if not results:
                    outputs[tool] = {'_empty': 'unknown_or_invalid_selection'}
            else:
                lines = ansi.sub('', proc.stdout).splitlines()
                vals = {}
                for line in lines:
                    for label in ('Anthropic Claude', 'Bahamut Anime', 'Bilibili Anime'):
                        if line.startswith(label):
                            tail = line[len(label):].strip()
                            m = re.match(r'(YES|NO|ERR|Restricted|Banned|Unexpected|Failed)\b', tail, re.I)
                            vals[label] = m.group(1).upper() if m else 'unparsed'
                outputs[tool] = vals or {'_empty': 'unparsed'}
        except subprocess.TimeoutExpired:
            outputs[tool] = {'_empty':'timeout'}
        except (ValueError, OSError):
            outputs[tool] = {'_empty':'error'}
    return name, outputs

report = ['Comparison: a single private subscription snapshot; no node data disclosed.',
          'Methods differ; Claude web and API/region inference are not interchangeable.',
          'Different Bilibili items may not test the same region or episode.',
          f'Parsed by adapter: {raw_count}; checker CSV rows: {sum(len(x) for x in checker.values())}',
          Path('benchmark-status.txt').read_text().strip()]
try:
    with MihomoRunner(nodes, iface='') as runner:
        items = list(runner.ports.items())
        report.append(f'Proxy listeners: {len(items)}; rejected by adapter: {len(runner.rejected)}')
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            outputs = list(pool.map(test_one, items))
    counts = {'UnlockTests': collections.Counter(), 'MediaUnlockTest': collections.Counter(), 'LegacyMediaUnlockTest': collections.Counter()}
    paired = {'UnlockTests': collections.Counter(), 'MediaUnlockTest': collections.Counter(), 'LegacyMediaUnlockTest': collections.Counter()}
    matched = 0
    for name, results in outputs:
        row = checker[name][0] if len(checker[name]) == 1 else None
        if row is not None:
            matched += 1
        for tool, values in results.items():
            for key, val in values.items():
                if key not in ('Claude', 'Anthropic Claude', 'Bahamut Anime', 'BilibiliMainland', 'Bilibili Taiwan Only', 'Bilibili Taiwan', 'Bilibili Anime', 'BilibiliMainland', 'Bilibili HKMC', 'Bilibili TW', '_empty'):
                    key = 'other_provider'
                val = str(val).lower()
                if val not in ('yes','no','err','restricted','banned','unexpected','failed','timeout','error','unparsed','unknown_or_invalid_selection','unknown','networkerror','ratelimited','dnsresolvefailed','noipv6support','cdn relay available'):
                    val = 'other_status'
                counts[tool][(key,val)] += 1
                if row is not None and key in ('Claude','Anthropic Claude','Bahamut Anime'):
                    col = 'Claude' if key in ('Claude','Anthropic Claude') else '巴哈姆特'
                    cell = row.get(col, '-')
                    state = 'unknown' if cell == '-' else 'restricted' if '×' in cell else 'unlocked' if '√' in cell else 'other'
                    paired[tool][(col,state,val)] += 1
    report.append(f'Unique-name matched nodes: {matched}')
    for tool in counts:
        report += ['', tool + ' results:']
        report.extend(f'{k[0]} {k[1]}: {n}' for k,n in sorted(counts[tool].items()))
        report.append(tool + ' paired states:')
        report.extend(f'{k[0]} checker={k[1]} other={k[2]}: {n}' for k,n in sorted(paired[tool].items()))
except Exception:
    report.append('Adapter execution failed; no diagnostic details published.')
Path('benchmark-summary.txt').write_text('\n'.join(report), encoding='utf-8')
