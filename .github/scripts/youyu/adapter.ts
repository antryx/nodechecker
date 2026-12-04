import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { connectivityServices, testConnectivity } from './src/main/connectivity';
import type { ConnectivityServiceKey } from './src/shared/ipc';

const keys: ConnectivityServiceKey[] = ['chatgpt','claude','gemini','flow','pixverse'];
const execute = promisify(execFile);
// Suppress the real Mihomo controller call; this adapter tests only service status.
globalThis.fetch = async () => new Response(JSON.stringify({connections: []}), {status: 200});
const deps = (port: number) => ({getMixedPort: () => port, getControllerPort: () => 1, getControllerSecret: async () => '', isRunning: () => true});
const clean = (r: any) => ({provider:r.key, status:r.status, reachability:r.reachability ?? 'unknown', httpCode:r.httpCode ?? null});

async function offline() {
 const cases: [ConnectivityServiceKey,number,string,string,string][] = [
  ['chatgpt',403,'https://chatgpt.com/cdn-cgi/trace','available','guarded'],
  ['claude',401,'https://claude.ai/cdn-cgi/trace','available','ok'],
  ['gemini',503,'https://gemini.google.com','failed','unknown'],
  ['gemini',451,'https://gemini.google.com','blocked','blocked'],
  ['flow',200,'https://labs.google/unsupported-country','blocked','blocked'],
  ['flow',200,'https://labs.google/fx/tools/flow','available','ok'],
  ['pixverse',302,'https://app.pixverse.ai','available','ok']
 ];
 for (const [key,code,url,status,reachability] of cases) {
  const r=await testConnectivity(deps(1),key,{runProbe:async()=>({httpCode:code,finalUrl:url,timings:{}})});
  if(r.status!==status || r.reachability!==reachability) throw new Error('boundary mismatch '+key+' '+code);
  console.log('PASS',key,code,status,reachability);
 }
 if(connectivityServices.length!==15) throw new Error('unexpected service set');
}
async function run() {
 const port=Number(process.argv[2]);
 if(!Number.isInteger(port)||port<1||port>65535) throw new Error('invalid port');
 const results=[];
 for(const key of keys) {
  const result=await testConnectivity(deps(port),key,{runProbe:async(url,port,options)=>{
    if(new URL(url).protocol!=='https:') throw new Error('HTTPS required');
    const {stdout}=await execute('curl',[
     '--disable','--noproxy','','--proto','=https','--proto-redir','=https',
     '--proxy',`http://127.0.0.1:${port}`,'--location','--silent','--show-error',
     '--max-time','20','--connect-timeout','8','--user-agent','Mozilla/5.0 YouYu Connectivity Check',
     '--output','/dev/null','--write-out','%{http_code}\n%{url_effective}',url
    ],{encoding:'utf8',maxBuffer:8192,signal:options.signal});
    const [status,finalUrl]=stdout.split('\n');
    return {httpCode:Number(status)||undefined,finalUrl,timings:{}};
  }});
  results.push(clean(result));
 }
 console.log(JSON.stringify(results));
}
(process.argv[2]==='--test'?offline():run()).catch(()=>{console.error('adapter failed');process.exitCode=1;});
