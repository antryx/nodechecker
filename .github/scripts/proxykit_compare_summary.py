"""Compare only uniquely matched nodes and emit allowlisted aggregate outcomes."""
import collections
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

root = Path(os.environ['RUNNER_TEMP'])
trace_files = list((root / 'diagnostics').glob('**/node-traces/*.json'))
traces = [json.loads(p.read_text(encoding='utf-8')) for p in trace_files]
proxy_report = root / 'proxykit.json'
rows = json.loads(proxy_report.read_text()) if proxy_report.exists() else []

def host(server):
    try:
        return (urlsplit('//' + server).hostname or '').lower().rstrip('.')
    except ValueError:
        return ''

def key(name, server):
    return (name, host(server))

by_base, by_proxy = collections.defaultdict(list), collections.defaultdict(list)
for t in traces:
    by_base[key(t.get('name', ''), t.get('server', ''))].append(t)
for r in rows:
    by_proxy[key(r.get('node', ''), r.get('server', ''))].append(r)
map_platform = {'netflix': 'netflix', 'disney': 'disney', 'youtube-premium': 'youtube', 'chatgpt': 'chatgpt_web'}
allowed_base = {'unlocked', 'restricted', 'unknown', 'network_error', 'skipped', 'observed'}
allowed_other = {'unlocked', 'blocked', 'partial', 'unknown'}
pairs = collections.Counter()
matched = 0
for k, bs in by_base.items():
    ps = by_proxy.get(k, [])
    if not all(k) or len(bs) != 1 or len(ps) != 1:
        continue
    matched += 1
    checks = {c.get('platform'): c.get('outcome') for c in bs[0].get('unlock', [])}
    for c in ps[0].get('results') or []:
        p, o = c.get('target'), c.get('status')
        b = checks.get(map_platform.get(p))
        if p in map_platform and b in allowed_base and o in allowed_other:
            pairs[(p, b, o)] += 1
counts = collections.Counter(c.get('status') for r in rows for c in r.get('results') or [] if c.get('status') in allowed_other)
summary = {
    'subscription': os.environ['SUBSCRIPTION_NAME'],
    'snapshot_sha256': hashlib.sha256((root / 'snapshot').read_bytes()).hexdigest(),
    'baseline_exit_code': int((root / 'baseline-exit').read_text()),
    'proxykit_exit_code': int((root / 'proxykit-exit').read_text()),
    'baseline_trace_nodes': len(traces), 'proxykit_rows': len(rows),
    'proxykit_node_start_errors': sum(bool(r.get('error')) for r in rows),
    'proxykit_outcomes': dict(counts), 'unique_name_and_host_matches': matched,
    'pairs': [{'target': p, 'nodechecker': b, 'proxykit': o, 'count': n} for (p,b,o), n in sorted(pairs.items())],
}
(root / 'safe-results').mkdir(exist_ok=True)
(root / 'safe-results' / 'comparison.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2))
text = json.dumps(summary, ensure_ascii=False, separators=(',', ':'))
print('::notice::PROXYKIT_COMPARE ' + text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A'))
with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as f:
    f.write('## Proxykit comparison (different probe semantics; not ground truth)\n```json\n' + json.dumps(summary, ensure_ascii=False, indent=2) + '\n```\n')
