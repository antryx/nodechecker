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
reasons = collections.defaultdict(collections.Counter)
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
        if platform in {'claude', 'gemini', 'youtube', 'netflix', 'disney'}:
            reason = check.get('reason', '')
            error = check.get('error', '')
            if reason not in {'challenge', 'static_region_inconclusive', 'http_error', 'invalid_response'}:
                if '页面缺少地区及可用性证据' in error: reason = 'missing_feature_evidence'
                elif '功能标记不明确' in error: reason = 'conflicting_feature_evidence'
                elif '静态名单' in error: reason = 'static_region_inconclusive'
                elif '验证页' in error: reason = 'challenge'
                elif '重定向到其他站点' in error: reason = 'other_host'
                elif 'HTTP' in error: reason = 'http_error'
                elif outcome == 'network_error': reason = 'network_error'
                elif outcome in {'unlocked', 'restricted'}: reason = outcome
                else: reason = 'other_unknown'
            reasons[platform][reason] += 1
        checks.append({'platform': platform, 'outcome': outcome})
    nodes.append({'index': trace['index'], 'checks': checks,
                  'kernel_log_lines': len(trace.get('kernel_logs', []))})
# Publish counts only, never the host names in the preflight summary.
preflight_counts = None
raw_log = root / 'raw-run.log'
if raw_log.exists():
    match = re.search(r'服务器域名 (\d+) 个 → 锁定可达 IP (\d+) 个', raw_log.read_text(encoding='utf-8', errors='replace'))
    if match:
        preflight_counts = {'hosts': int(match.group(1)), 'pinned': int(match.group(2))}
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
    'preflight': preflight_counts,
    'outcomes': dict(counts),
    'by_platform': {k: dict(v) for k, v in sorted(by_platform.items())},
    'selected_reason_counts': {k: dict(v) for k, v in sorted(reasons.items())},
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
