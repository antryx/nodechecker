// Offline parser/configuration checks only. The upstream command is never executed.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(process.argv[2]);
const parser = require(path.join(root, 'plugin/lib/parser.js'));
const probe = require(path.join(root, 'plugin/lib/probe.js'));
const fixture = fs.readFileSync(path.join(root, 'tests/fixtures/sgoci-output.txt'), 'utf8');
const parsed = parser.parseUnlockTestOutput(fixture);
assert.equal(parsed.services.length, 33);
assert.equal(parsed.services.filter(s => s.ipv4).length, 33);
assert.equal(parsed.services.filter(s => s.ipv6).length, 25);
const disney = parsed.services.find(s => s.name === 'Disney+');
assert.equal(disney.ipv4.status, 'NO'); assert.equal(disney.ipv6.status, 'YES'); assert.equal(disney.unlocked, true);
for (const [raw, expected, yes] of [['YES (Region: sg)','YES',true],['Restricted (Originals Only)','RESTRICTED',false],['NO (Region: CN)','NO',false],['Banned','BANNED',false],['ERR (Network Err)','ERR',false],['Failed','ERR',false],['Unexpected','ERR',false]]) {
  const s = parser.parseStatusValue('Netflix',raw); assert.equal(s.status,expected); assert.equal(s.unlocked,yes);
}
assert.equal(parser.parseStatusValue('Youtube CDN','HKG').unlocked,true);
const error = parser.parseUnlockTestOutput('[ Globe (IPv4) ] ===\nNetflix                   ERR (Network Err)\n').services[0];
assert.equal(error.ipv4.status,'ERR'); assert.equal(error.unlocked,false); assert.equal(error.region,'ERR');
const autoError = parser.parseUnlockTestOutput('[ Globe (Auto) ] ===\nNetflix                   ERR (Network Err)\n').services[0];
assert.equal(autoError.auto.status,'ERR'); assert.equal(autoError.region,'NO');
const table = 'IPv4:\n┌─────────┬────────┐\n│ Netflix │ US     │\n└─────────┴────────┘\n';
assert.equal(parser.parseUnlockTestOutput(table).services.length,0);
const cfg = probe.normalizeConfig({}); assert.deepEqual(cfg.regions,['0','11']); assert.equal(cfg.ipMode,'0'); assert.equal(cfg.concurrency,30);
const cmd = probe.buildRemoteCommand(cfg, 'test-synthetic');
assert.ok(cmd.includes('-region 0,11')); assert.ok(cmd.includes('unlock.icmp.ing/test/latest')); assert.ok(cmd.includes('2>/dev/null'));
assert.throws(() => probe.buildRemoteCommand(cfg, '../bad'));
console.log('PASS: fixture dual-stack parsing, seven status mappings, CDN, error aggregation, table format boundary, default command and run-ID validation. No command executed.');
