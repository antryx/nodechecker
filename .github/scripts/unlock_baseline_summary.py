"""Publish only allowlisted diagnostic fields; raw logs may contain proxy secrets."""
import collections
import csv
import hashlib
import json
import os
from pathlib import Path
import re

root = Path(os.environ['RUNNER_TEMP'])
name = os.environ['SUBSCRIPTION_NAME']
counts = collections.Counter()
by_platform = collections.defaultdict(collections.Counter)
nodes = []
for path in sorted((root / 'diagnostics').glob('**/node-traces/*.json')):
    trace = json.loads(path.read_text(encoding='utf-8'))
    checks = []
    for check in trace.get('unlock', []):
        platform, outcome = check.get('platform', ''), check.get('outcome', '')
        if not re.fullmatch(r'[a-z0-9_]+', platform):
            continue
        if outcome not in {'unlocked', 'observed', 'restricted', 'network_error', 'skipped', 'unknown'}:
            outcome = 'unknown'
        counts[outcome] += 1
        by_platform[platform][outcome] += 1
        checks.append({'platform': platform, 'outcome': outcome})
    nodes.append({'index': trace['index'], 'checks': checks,
                  'kernel_log_lines': len(trace.get('kernel_logs', []))})
reports = list(root.glob('**/*.csv'))
rows = []
for report in reports:
    with report.open(encoding='utf-8-sig', newline='') as f:
        rows.extend(csv.DictReader(f))
summary = {
    'subscription': name,
    'snapshot_sha256': hashlib.sha256((root / 'snapshot').read_bytes()).hexdigest(),
    'exit_code': int((root / 'exit-code').read_text()),
    'csv_files': len(reports), 'csv_rows': len(rows) if reports else None, 'trace_nodes': len(nodes),
    'nodes_with_checks': sum(bool(n['checks']) for n in nodes),
    'outcomes': dict(counts),
    'by_platform': {k: dict(v) for k, v in sorted(by_platform.items())},
    'kernel_log_lines': sum(n['kernel_log_lines'] for n in nodes),
    'trace_platform_records': sum(len(n['checks']) for n in nodes),
}
out = root / 'safe-results'
out.mkdir(exist_ok=True)
(out / (name + '.json')).write_text(json.dumps({'summary': summary, 'nodes': nodes}, ensure_ascii=False, indent=2), encoding='utf-8')
text = json.dumps(summary, ensure_ascii=False, separators=(',', ':'))
print('::notice::UNLOCK_BASELINE ' + text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A'))
with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as f:
    f.write('## Unlock baseline: ' + name + '\n```json\n' + json.dumps(summary, indent=2, ensure_ascii=False) + '\n```\n')
