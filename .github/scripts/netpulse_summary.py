"""Summarize indexed NetPulse probes and same-parser node-checker traces."""
import collections
import hashlib
import json
import os
from pathlib import Path

root = Path(os.environ['RUNNER_TEMP'])
traces = [json.loads(p.read_text()) for p in (root/'diagnostics').glob('**/node-traces/*.json')]
rows = json.loads((root/'netpulse-results.json').read_text())
base = {t['index']: t for t in traces}
assert len(base) == len(traces)
assert len({r['index'] for r in rows}) == len(rows)
mapping = {'Netflix':'netflix', 'Disney+':'disney', 'YouTube Premium':'youtube',
           'HBO Max':'hbomax', 'Hulu':'hulu', 'Prime Video':'prime_video',
           'TikTok':'tiktok', 'Spotify':'spotify', 'ChatGPT':'chatgpt_web',
           'Claude':'claude', 'Gemini':'gemini'}
allowed_base = {'unlocked','restricted','unknown','network_error','skipped','observed'}
allowed_net = {'ok','negative','unknown','error','skipped'}
pairs = collections.Counter()
status = collections.Counter()
identity_matches = 0
identity_mismatches = 0
per_node = []
for row in rows:
    t = base.get(row['index'])
    same = bool(t and t.get('name') == row.get('name') and t.get('server') == row.get('server'))
    identity_matches += int(same)
    identity_mismatches += int(bool(t) and not same)
    checks = {c['platform']:c.get('outcome') for c in (t if same else {}).get('unlock', [])}
    outcomes = {}
    for target, result in ((row.get('unlock') or {}).get('value') or {}).items():
        if target not in mapping or result.get('status') not in allowed_net: continue
        outcome = result['status']
        status[outcome] += 1
        baseline_outcome = checks.get(mapping[target])
        if baseline_outcome in allowed_base:
            pairs[(target,baseline_outcome,outcome)] += 1
        outcomes[target] = {'netpulse':outcome, 'nodechecker':baseline_outcome}
    per_node.append({'index':row['index'], 'outcomes':outcomes, 'adapter_error':bool(row.get('bridge_error'))})
summary = {
    'subscription':os.environ['SUBSCRIPTION_NAME'],
    'snapshot_sha256':hashlib.sha256((root/'snapshot').read_bytes()).hexdigest(),
    'baseline_exit_code':int((root/'baseline-exit').read_text()),
    'netpulse_exit_code':int((root/'netpulse-exit').read_text()),
    'baseline_trace_nodes':len(traces), 'netpulse_rows':len(rows),
    'matched_indices':len(set(base) & {r['index'] for r in rows}),
    'matched_identity':identity_matches, 'identity_mismatches':identity_mismatches,
    'adapter_errors':sum('bridge_error' in r for r in rows),
    'netpulse_statuses':dict(status),
    'pairs':[{'target':t,'nodechecker':b,'netpulse':n,'count':v} for (t,b,n),v in sorted(pairs.items())],
}
(root/'comparison-summary.json').write_text(json.dumps({'summary':summary,'nodes':per_node}, ensure_ascii=False, indent=2))
# One compact annotation per target so Actions UI/API does not truncate one large message.
short = {k:v for k,v in summary.items() if k != 'pairs'}
print('::notice::NETPULSE_SUMMARY '+json.dumps(short, ensure_ascii=False, separators=(',',':')))
for target in mapping:
    vals = [p for p in summary['pairs'] if p['target'] == target]
    print('::notice::NETPULSE_TARGET '+json.dumps({'subscription':summary['subscription'],'target':target,'pairs':vals},ensure_ascii=False,separators=(',',':')))
with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf-8') as f:
    f.write('## NetPulse comparison (API/page accessibility is not guaranteed unlock)\n```json\n'+json.dumps(summary,ensure_ascii=False,indent=2)+'\n```\n')
