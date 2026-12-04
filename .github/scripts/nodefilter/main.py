"""Invoke upstream node-filter checks through an indexed HTTP CONNECT proxy."""
import json
import re
import sys
from urllib.parse import urlsplit
import requests
from filter import unlock

if len(sys.argv)!=2 or not re.fullmatch(r'127\.0\.0\.1:\d+',sys.argv[1]):
    raise SystemExit('expected indexed loopback proxy')
proxy='http://'+sys.argv[1]
proxies={'http':proxy,'https':proxy}
def get(url,**kwargs):
    # Replace upstream SOCKS routing only; do not inherit machine proxy settings.
    kwargs['proxies']=proxies
    host=urlsplit(url).hostname or ''
    if not re.fullmatch(r'[A-Za-z0-9.\-]+',host): raise ValueError('unsafe host')
    try:
        with requests.Session() as session:
            session.trust_env=False
            resp=session.get(url,**kwargs)
            print(f'HTTP method=GET host={host} status={resp.status_code}',file=sys.stderr,flush=True)
            return resp
    except Exception:
        print(f'HTTP method=GET host={host} result=error',file=sys.stderr,flush=True)
        raise
unlock.requests.get=get
expected={'ChatGPT','Claude','Gemini','Copilot','YouTube'}
if set(unlock.SERVICES)!=expected: raise SystemExit('unexpected upstream services')
r=unlock.check_unlock(1,services=None,timeout=10)
if set(r)!=expected or any(type(v) is not bool for v in r.values()): raise SystemExit('unexpected results')
out=[]
for k,v in sorted(r.items()):
    provider=k.lower();status='true' if v else 'false'
    print(f'CHECK provider={provider} status={status}',file=sys.stderr,flush=True)
    out.append({'provider':provider,'status':status})
print(json.dumps(out))
