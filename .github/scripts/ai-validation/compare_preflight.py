"""Compare only anonymized per-platform outcomes, not proxy identities or errors."""
import collections
import json
import os
from pathlib import Path

root = Path(os.environ['RUNNER_TEMP'])
name = os.environ['SUBSCRIPTION_NAME']
data = {mode: json.loads((root / mode / 'safe-results' / (name + '.json')).read_text()) for mode in ('off', 'on')}
assert data['off']['summary']['snapshot_sha256'] == data['on']['summary']['snapshot_sha256']
indexed = {mode: {n['index']: {c['platform']: c['outcome'] for c in n['checks']} for n in data[mode]['nodes']} for mode in data}
assert indexed['off'].keys() == indexed['on'].keys()
# Count whether a node got any concrete platform signal, not whether its IP is reachable.
stats = collections.Counter()
for index in indexed['off']:
    def concrete(mode):
        return any(x in {'unlocked', 'restricted'} for x in indexed[mode][index].values())
    stats[str(concrete('off')) + '->' + str(concrete('on'))] += 1
summary = {'subscription': name, 'sha256': data['on']['summary']['snapshot_sha256'],
           'nodes': len(indexed['on']), 'preflight': data['on']['summary']['preflight'],
           'any_concrete_off_to_on': dict(stats)}
print('::notice::PREFLIGHT_PAIR ' + json.dumps(summary, separators=(',', ':')))
