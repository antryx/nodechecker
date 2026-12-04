import {readFile} from 'node:fs/promises';
export const names=['B站大陆','B站港澳台','ChatGPT Web','ChatGPT iOS','YouTube Premium','Spotify'];
export async function loadWidget(path) {
 const text=await readFile(path,'utf8');
 return (await import('data:text/javascript;base64,'+Buffer.from(text).toString('base64'))).default;
}
export function extractWidget(root) {
 const results=[];
 function visit(n){
  if(!n || typeof n!=='object')return;
  if(n.type==='stack' && n.direction==='row' && Array.isArray(n.children)){
   const text=n.children.filter(x=>x.type==='text');
   if(text.length>=2 && names.includes(text[0].text)){
    const labels={'✓ 解锁':'YES','× 未解锁':'NO','检测失败':'ERR','ISP':'ISP','BLOCK':'BLOCK'};
    const status=labels[text.at(-1).text];if(!status)throw Error('unrecognized badge');
    const region=text.length===3 && /^[A-Z]{2,3}$/.test(text[1].text)?text[1].text:null;
    results.push({provider:text[0].text,status,region});
   }
  }
  if(Array.isArray(n.children)) n.children.forEach(visit);
 }
 visit(root);
 if(results.length!==6 || new Set(results.map(r=>r.provider)).size!==6)throw Error('missing rows');
 return results;
}
