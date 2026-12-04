"""Aggregate fixed fingerprint labels and compare anonymized node-index outcomes."""
from pathlib import Path
import collections
import json
import os
import re

root = Path(os.environ['RUNNER_TEMP'])
subscription = os.environ['SUBSCRIPTION_NAME']
result = {'subscription': subscription}
all_nodes = {}
for mode in ['current', 'main']:
    directory = root / mode
    safe = json.loads((directory / 'safe-results' / (subscription + '.json')).read_text())
    result[mode] = {'sha256': safe['summary']['snapshot_sha256'], 'rows': safe['summary']['csv_rows'],
                    'nodes': safe['summary']['trace_nodes'], 'by_platform': safe['summary']['by_platform'],
                    'fingerprints': {}}
    all_nodes[mode] = {n['index']: {c['platform']: c['outcome'] for c in n['checks']} for n in safe['nodes']}
    # Only the following pre-declared schema is allowed out of the raw log.
    pattern = re.compile(r'AI_FP kind=(claude|gemini) status=(\d{3}) host=(other|claude_ai|www_claude_ai|claude_com|www_claude_com|anthropic_com|www_anthropic_com|console_anthropic_com|google_accounts|gemini_google) path=(other|root|login|new|unavailable|region_unavailable) trusted=(true|false) challenge=(true|false) region=(absent|static-listed|other) ed=(absent|true|false) xg=(absent|true|false) claude_marker=(true|false) login_marker=(true|false)')
    counts = collections.Counter()
    for line in (directory / 'raw.log').read_text(errors='replace').splitlines():
        match = pattern.fullmatch(line)
        if match:
            counts[match.group(0)] += 1
    result[mode]['fingerprints'] = dict(counts)
assert result['current']['sha256'] == result['main']['sha256']
assert set(all_nodes['current']) == set(all_nodes['main'])
result['transitions'] = {}
for platform in ['claude', 'gemini']:
    transitions = collections.Counter()
    for index in all_nodes['current']:
        old = all_nodes['main'][index].get(platform, 'missing')
        new = all_nodes['current'][index].get(platform, 'missing')
        transitions[old + '->' + new] += 1
    result['transitions'][platform] = dict(transitions)
text = json.dumps(result, separators=(',', ':'), ensure_ascii=False)
print('::notice::AI_COMPARE ' + text.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A'))
