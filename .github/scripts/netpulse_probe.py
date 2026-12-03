"""Run the unmodified NetPulse unlock function over strictly per-node proxies."""
import concurrent.futures
import http.client
import importlib.util
import json
import logging
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit

import requests

root = Path(os.environ['RUNNER_TEMP'])
spec = importlib.util.spec_from_file_location('netpulse', sys.argv[1])
netpulse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(netpulse)
assert netpulse._HAS_REQUESTS
# NetPulse has no debug switch; enable available HTTP and urllib3 diagnostics.
http.client.HTTPConnection.debuglevel = 1
logging.basicConfig(level=logging.DEBUG)
logging.getLogger('urllib3').setLevel(logging.DEBUG)

class ProxyOnlySession(requests.Session):
    def __init__(self, addr):
        super().__init__()
        self.trust_env = False
        self.headers.update({'User-Agent': netpulse.UA})
        self.fixed_proxy = 'http://' + addr
    def send(self, request, **kwargs):
        if urlsplit(request.url).scheme != 'https':
            raise ValueError('refusing non-HTTPS probe')
        kwargs['proxies'] = {'https': self.fixed_proxy}
        return super().send(request, **kwargs)

manifest = json.loads((root / 'bridge-manifest.json').read_text())
def run(row):
    if not row.get('address'):
        return {'index': row['index'], 'name': row['name'], 'server': row['server'],
                'bridge_error': row.get('error', 'proxy unavailable')}
    s = ProxyOnlySession(row['address'])
    try:
        result = netpulse.check_unlock(s)
        return {'index': row['index'], 'name': row['name'], 'server': row['server'], 'unlock': result}
    finally:
        s.close()

with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
    results = list(executor.map(run, manifest))
(root / 'netpulse-results.json').write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding='utf-8')
print('completed nodes:', len(results), 'node adapter failures:', sum('bridge_error' in r for r in results))
