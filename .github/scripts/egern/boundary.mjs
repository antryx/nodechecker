import assert from 'node:assert/strict';
import {loadWidget,extractWidget} from './common.mjs';
const widget=await loadWidget(process.argv[2]);
async function check(responses) {
 const ctx={env:{TIMEOUT_MS:'2000'},widgetFamily:'systemMedium',http:{get:async url=>{
  if(url.includes('/cdn-cgi/trace'))throw Error('no trace');
  const u=new URL(url);let key;
  if(u.hostname==='api.bilibili.com')key=u.searchParams.get('ep_id')==='307247'?'cn':'hmt';
  else if(u.hostname==='api.openai.com')key='web';
  else if(u.hostname==='ios.chat.openai.com')key='ios';
  else if(u.hostname==='www.youtube.com')key='yt';
  else if(u.hostname==='www.spotify.com')key='spotify';
  const v=responses[key];if(!v)throw Error('no mock');
  return {status:v.status,url:v.url||url,text:async()=>v.body};
 }}};
 return Object.fromEntries(extractWidget(await widget(ctx)).map(r=>[r.provider,r]));
}
const base={cn:{status:503,body:'{"code":0}'},hmt:{status:200,body:'{"code":-10403}'},web:{status:403,body:'generic forbidden'},ios:{status:403,body:'Request is not allowed. Please try again later.'},yt:{status:200,body:'YouTube Premium. Premium is not available in your country.'},spotify:{status:200,body:'captcha please verify'}};
const a=await check(base);
assert.equal(a['B站大陆'].status,'YES');assert.equal(a['B站港澳台'].status,'NO');
assert.equal(a['ChatGPT Web'].status,'YES');assert.equal(a['ChatGPT iOS'].status,'YES');
assert.equal(a['YouTube Premium'].status,'NO');assert.equal(a['Spotify'].status,'YES');
const b=await check({...base,web:{status:undefined,body:'generic forbidden'},yt:{status:403,body:'YouTube Premium'}});
assert.equal(b['ChatGPT Web'].status,'YES');assert.equal(b['YouTube Premium'].status,'ERR');
console.log('PASS: JSON code on HTTP 503; web 403 and missing status; iOS message on 403; YouTube restriction precedence and 403; Spotify challenge');
process.exit(0);
