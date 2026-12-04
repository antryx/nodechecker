"""Run unmodified NodeScope unlock logic through an explicit HTTP CONNECT bridge."""
import json
import re
import sys
import threading
from urllib.parse import urlsplit
import requests
from nodescope import tester

if len(sys.argv) != 2 or not re.fullmatch(r'127\.0\.0\.1:\d+', sys.argv[1]):
    raise SystemExit('expected indexed loopback proxy address')
proxy = 'http://' + sys.argv[1]
proxies = {'http': proxy, 'https': proxy}
tester._proxies = lambda port: proxies
lock = threading.Lock()
def log(msg):
    with lock:
        print(msg, file=sys.stderr, flush=True)

def get(url, **kwargs):
    # One fresh environment-independent session per upstream requests.get call.
    # Enforce the indexed proxy even if a future source change passes a different value.
    kwargs['proxies'] = proxies
    host = urlsplit(url).hostname or ''
    if not re.fullmatch(r'[A-Za-z0-9.\-]+',host):
        raise ValueError('unsafe host')
    try:
        with requests.Session() as session:
            session.trust_env = False
            response = session.get(url, **kwargs)
            log(f'HTTP method=GET host={host} status={response.status_code}')
            return response
    except Exception:
        log(f'HTTP method=GET host={host} result=error')
        raise

tester.requests.get = get
result = tester.check_unlocks(1, timeout=2.5, country_code=None)
expected = {'chatgpt','claude','gemini','youtube','netflix','disney','tiktok','bilibili'}
if set(result)!=expected or any(type(v) is not bool for v in result.values()):
    raise SystemExit('unexpected result schema')
for key,value in sorted(result.items()):
    log(f'CHECK provider={key} status={"true" if value else "false"}')
print(json.dumps([{'provider':k,'status':'true' if v else 'false'} for k,v in sorted(result.items())]))
