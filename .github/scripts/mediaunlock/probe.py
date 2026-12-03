"""Run an audited subset of upstream providers through indexed node proxies."""
import collections
import concurrent.futures
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

root=Path(os.environ['RUNNER_TEMP'])
# Excludes Hulu (embedded login), Spotify registration, Neon TV mutation,
# DeepSeek (direct connection), and Netflix CDN (speedtest endpoint).
TARGETS=['Netflix','Disney+','Youtube Premium','TikTok','Amazon Prime Video','Dazn','Bilibili Anime','Viu.com','4GTV','Bahamut Anime','CatchPlay+','Hami Video','KKTV','LiTV','LineTV','MyTVSuper','Viu.TV','Abema','DMM','Telasa','TVer','U-NEXT','Radiko','Discovery+','ESPN+','Hotstar','Max','ParamountPlus','Peacock TV','OpenAI ChatGPT','Anthropic Claude','Microsoft Copilot','Google Gemini','Quora Poe','Perplexity AI','Mistral AI','x.AI Grok','ByteDance Coze','Moonshot Kimi','Dola AI']
manifest=json.loads((root/'bridge-manifest.json').read_text())
raw=root/'mediaunlock-private'; raw.mkdir()
safe=root/'mediaunlock-logs'; safe.mkdir()

def sanitize_log(path):
    # Upstream debug logs include request/response credentials and bodies.
    # Keep timing, methods, endpoint hosts, response codes and error categories;
    # never upload request/response bodies, headers, query strings or tokens.
    out=[]
    if not path.exists(): return out
    for line in path.read_text(errors='replace').splitlines():
        match=re.search(r'\[(DEBUG|INFO|ERROR|WARNING)\] (.*)',line)
        if not match: continue
        level, msg=match.groups()
        if msg.startswith('Request: '):
            parts=msg.split(' ',2)
            try: host=urlsplit(parts[2]).hostname or 'unknown'
            except ValueError: host='unknown'
            out.append(f'[{level}] Request {parts[1]} {host}')
        elif msg.startswith('Response Status: '):
            m=re.search(r'\((\d{3})\) for (\S+)',msg)
            if m:
                try: host=urlsplit(m.group(2)).hostname or 'unknown'
                except ValueError: host='unknown'
                out.append(f'[{level}] Response {m.group(1)} {host}')
        elif msg.startswith('Response Error for '):
            category='timeout' if 'timeout' in msg.lower() else 'network_error'
            out.append(f'[{level}] Response error: {category}')
        elif msg.startswith(('Calling provider:', 'Provider returned:')):
            if msg.startswith('Calling'): out.append('[DEBUG] '+msg)
            else:
                m=re.search(r'Status: (-?\d+)',msg)
                out.append('[DEBUG] Provider returned status '+(m.group(1) if m else 'unknown'))
    return out

def probe(row,name):
    index=row['index']
    stem=f'{index:03d}-'+re.sub(r'[^A-Za-z0-9_-]+','_',name)
    log=raw/(stem+'.log')
    try:
        cp=subprocess.run([str(root/'mediaunlock-probe'),'http://'+row['address'],name,str(log)],
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=65,
            env={'PATH':'/usr/bin:/bin','HOME':str(root)})
        obj=json.loads(cp.stdout) if cp.returncode==0 else {'status':None,'error':'process_error'}
        result={'name':name,'status':obj.get('status'),'panic':bool(obj.get('panic')),
                'region':obj.get('region','') if re.fullmatch(r'[A-Za-z]{1,3}',obj.get('region','')) else '',
                'error_present':bool(obj.get('error')),'exit_code':cp.returncode}
    except subprocess.TimeoutExpired:
        result={'name':name,'status':None,'error_present':True,'exit_code':124}
    except (ValueError, KeyError):
        result={'name':name,'status':None,'error_present':True,'exit_code':125}
    safe.joinpath(stem+'.log').write_text('\n'.join(sanitize_log(log))+'\n',encoding='utf8')
    return result

def node(row):
    ret={'index':row['index'],'name':row['name'],'server':row['server'],'results':[]}
    if not row.get('address'):
        ret['adapter_error']=True
        return ret
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        ret['results']=list(pool.map(lambda x:probe(row,x),TARGETS))
    return ret

with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    nodes=list(pool.map(node,manifest))
(root/'mediaunlock-results.json').write_text(json.dumps(nodes,ensure_ascii=False,indent=2),encoding='utf8')
print('nodes',len(nodes),'providers',len(TARGETS),'completed',sum(len(n['results']) for n in nodes))
