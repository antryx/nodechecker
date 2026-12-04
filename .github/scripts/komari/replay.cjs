// Replay sanitized historical provider results as *synthetic* CLI-like text.
// This is not a Komari task, real CLI output, or a new subscription test.
const fs = require('node:fs'); const path = require('node:path');
const parser = require(path.resolve(process.argv[2], 'plugin/lib/parser.js'));
const summary = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
const groups = {
  Globe:['Netflix','Disney+','Youtube Premium','TikTok','Amazon Prime Video','Dazn','Bilibili Anime','Viu.com'],
  AI:['OpenAI ChatGPT','Anthropic Claude','Microsoft Copilot','Google Gemini','Quora Poe','Perplexity AI','Mistral AI','x.AI Grok','ByteDance Coze','Moonshot Kimi','Dola AI']
};
const status = {'1':'YES','2':'Restricted','3':'NO','4':'Banned','5':'Failed','6':'Unexpected','-1':'ERR (Network Err)','-2':'ERR'};
const nodes = new Map();
for (const [group, names] of Object.entries(groups)) for (const name of names) {
  if (!summary.targets[name]) throw Error('Missing provider '+name);
  for (const [idx, baseline, code, region] of summary.targets[name]) {
    if (!nodes.has(idx)) nodes.set(idx, []);
    nodes.get(idx).push({group,name,baseline,code,region});
  }
}
const counts = {}, values = {};
for (const [idx, rows] of [...nodes].sort((a,b)=>a[0]-b[0])) {
  let text = '';
  for (const [group] of Object.entries(groups)) {
    text += `[ ${group} (Auto) ] ==========\n`;
    for (const row of rows.filter(r=>r.group===group)) {
      let output = status[String(row.code)];
      if (!output) continue; // missing adapter result must not become a synthetic status
      if ((row.code===1 || row.code===3) && row.region) output += ` (Region: ${row.region.toUpperCase()})`;
      text += row.name.padEnd(30,' ') + output + '\n';
    }
  }
  const parsed = parser.parseUnlockTestOutput(text);
  for (const row of rows) {
    const s = parsed.services.find(x=>x.regionKey===row.group && x.name===row.name);
    const actual = s ? s.auto.status : 'MISSING';
    counts[actual]=(counts[actual]||0)+1;
    (values[row.name] ||= []).push([idx,row.baseline,row.code,actual,s ? s.auto.region : null]);
  }
}
const result = {source:summary.summary, groups, counts, fields:['index','nodechecker','historical_provider_code','replayed_parser_status','replayed_region'], values};
fs.writeFileSync(process.argv[4],JSON.stringify(result,null,2));
console.log('::notice::KOMARI_REPLAY_SUMMARY '+JSON.stringify({subscription:summary.summary.subscription,nodes:nodes.size,services:Object.keys(values).length,counts}));
const entries = Object.entries(values);
for (let i=0; i<entries.length; i+=3) {
  const payload = JSON.stringify({subscription:summary.summary.subscription,values:Object.fromEntries(entries.slice(i,i+3))});
  if (payload.length > 3900) throw Error('Evidence annotation too large');
  console.log('::notice::KOMARI_REPLAY '+payload);
}
