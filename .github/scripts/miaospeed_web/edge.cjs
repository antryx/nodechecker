// Offline regression observations against pinned upstream JS, never network.
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const root = process.argv[2];
if (!root) throw Error('usage: node edge.cjs path/to/miaospeed-web');
function run(file, replies) {
  const queue = [...replies];
  const ctx = {fetch: () => { if (!queue.length) throw Error('unexpected fetch'); return queue.shift(); },
    get: (obj,path,def) => path.split('.').reduce((o,k) => o == null ? undefined : o[k],obj) ?? def,
    safeParse: s => {try {return JSON.parse(s)} catch (_) {return {}}}, print: () => {}};
  vm.createContext(ctx); vm.runInContext(fs.readFileSync(`${root}/scripts/builtin/${file}.js`,'utf8'),ctx);
  try { return vm.runInContext('handler()',ctx); } catch (e) { return {error:e.name}; }
}
const response=(statusCode,body,redirects=[])=>({statusCode,body,redirects});
const cases = {
  viu_no_service: run('viu',[response(200,'', ['https://www.viu.com/no-service'])]),
  claude_403: run('Claude',[response(403,'denied'),response(200,'loc=US')]),
  claude_200_missing_field: run('Claude',[response(200,'unexpected body'),response(200,'loc=US')]),
  claude_first_null: run('Claude',[null,response(200,'loc=US')]),
  openai_denied_html: run('openai',[response(403,'Access denied'),response(403,'Access denied'),response(200,'loc=US')]),
  youtube_unknown: run('youtube',[response(200,'unexpected html'),response(200,'unexpected html')]),
  disney_preview: run('disney+',[response(200,'{"assertion":"a"}'),response(200,'{"refresh_token":"b"}'),response(200,'{"extensions":{"sdk":{"session":{"location":{"countryCode":"US"},"inSupportedLocation":true}}}}'),response(200,'',['https://disneyplus.com/preview'])]),
};
assert.equal(cases.viu_no_service.text,'解锁');
assert.equal(cases.claude_403.text,'解锁 🇺🇸');
assert.equal(cases.claude_200_missing_field.error,'TypeError');
assert.equal(cases.claude_first_null.error,'TypeError');
assert.equal(cases.openai_denied_html.text,'解锁(US)');
assert.equal(cases.youtube_unknown.text,'解锁(未知)');
assert.equal(cases.disney_preview.text,'解锁(US)');
console.log(JSON.stringify(cases,null,2));
