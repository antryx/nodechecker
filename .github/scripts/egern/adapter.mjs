import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {loadWidget,extractWidget} from './common.mjs';
const exec=promisify(execFile);
const [source,address]=process.argv.slice(2);
if(!/^127\.0\.0\.1:\d{1,5}$/.test(address)||Number(address.split(':')[1])<1||Number(address.split(':')[1])>65535)throw Error('invalid proxy');
const counters=new Map();let traceSkipped=0;
function identify(url){
 const u=new URL(url);
 if(u.hostname==='api.bilibili.com') return u.searchParams.get('ep_id')==='307247'?'B站大陆':u.searchParams.get('ep_id')==='183799'?'B站港澳台':'other';
 if(u.hostname==='api.openai.com')return 'ChatGPT Web';
 if(u.hostname==='ios.chat.openai.com')return 'ChatGPT iOS';
 if(u.hostname==='www.youtube.com')return 'YouTube Premium';
 if(u.hostname==='www.spotify.com')return 'Spotify';
 return 'other';
}
function count(provider,status){const key=JSON.stringify([provider,status]);counters.set(key,(counters.get(key)||0)+1);}
const ctx={env:{TIMEOUT_MS:'7000'},widgetFamily:'systemMedium',http:{get:async url=>{
 const u=new URL(url);if(u.protocol!=='https:')throw Error('HTTPS only');
 if(u.pathname.startsWith('/cdn-cgi/trace')){traceSkipped++;throw Error('trace disabled');}
 const provider=identify(url);if(provider==='other')throw Error('unexpected target');
 try {
  const marker='\n__EGERN_META__\n';
  const {stdout}=await exec('curl',['--disable','--noproxy','','--proto','=https','--proto-redir','=https',
   '--proxy',`http://${address}`,'--location','--silent','--show-error','--max-time','7','--connect-timeout','7',
   '--max-filesize','2097152','--write-out',marker+'%{http_code}\n%{url_effective}',url],{encoding:'utf8',maxBuffer:3*1024*1024});
  const index=stdout.lastIndexOf(marker);if(index<0)throw Error('missing status');
  const [status,finalUrl]=stdout.slice(index+marker.length).split('\n');const code=Number(status);
  if(!Number.isInteger(code)||code<100||code>599)throw Error('invalid status');
  count(provider,String(code));const body=stdout.slice(0,index);
  return {status:code,url:finalUrl,text:async()=>body};
 }catch(err){count(provider,'error');throw err;}
}}};
try{
 const widget=await loadWidget(source);const result=extractWidget(await widget(ctx));
 const http=Array.from(counters,([k,n])=>{const [provider,status]=JSON.parse(k);return {provider,status,count:n};});
 process.stdout.write(JSON.stringify({results:result,http,traceSkipped})+'\n',()=>process.exit(0));
}catch(_){console.error('adapter failed');process.exit(1);}
