import assert from 'node:assert/strict';
import { testConnectivity } from './src/main/connectivity';
import { createAvailabilityRecord } from './src/main/storage/nodeHealth';

globalThis.fetch = async () => new Response(JSON.stringify({connections: []}), {status:200});
const deps={getMixedPort:()=>1,getControllerPort:()=>1,getControllerSecret:async()=>'',isRunning:()=>true};
async function main(){
 const guarded=await testConnectivity(deps,'chatgpt',{runProbe:async()=>({httpCode:403,finalUrl:'https://chatgpt.com/cdn-cgi/trace',timings:{}})});
 assert.equal(guarded.status,'available');assert.equal(guarded.reachability,'guarded');assert.equal(guarded.statusText,'可达');
 const record=createAvailabilityRecord('fake',[guarded],new Date('2024-01-01T00:00:00Z'));
 assert.equal(record.availableCount,1);assert.equal(record.percent,100);
 const noBody=await testConnectivity(deps,'claude',{runProbe:async()=>({httpCode:200,timings:{}})});
 assert.equal(noBody.status,'available');assert.equal(noBody.region,undefined);
 const flow=await testConnectivity(deps,'flow',{runProbe:async()=>({httpCode:200,finalUrl:'https://labs.google/unsupported-country',timings:{}})});
 assert.equal(flow.status,'blocked');assert.equal(flow.reachability,'blocked');
 const rejected=await testConnectivity(deps,'gemini',{runProbe:async()=>{throw new Error('curl: (7) Failed to connect to proxy: Connection refused');}});
 assert.equal(rejected.status,'timeout');assert.equal(rejected.error,'TCP 连接超时');
 const denied=await testConnectivity(deps,'gemini',{runProbe:async()=>({httpCode:451,timings:{}})});
 assert.equal(denied.status,'blocked');assert.equal(denied.reachability,'blocked');
 console.log('PASS: guarded 403 counts in availability, trace body absent still available, Flow redirect, refused classified timeout, 451 blocked');
}
main().catch(e=>{console.error(e);process.exitCode=1});
