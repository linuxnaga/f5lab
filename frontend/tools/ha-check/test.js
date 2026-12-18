// npm run test:ha
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ checkPair, readUnit, haMarkdown, HA_SAMPLES, haUnit })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const T = R => R.findings.map(f => `${f.area} ${f.sev} ${f.title}`).join('\n'), [bad, good] = X.HA_SAMPLES;

t('pair with problems: every planted fault', () => {
  const s = T(X.checkPair(bad.a, bad.b));
  for (const re of [/ha error bigip2.example.com: port lockdown on self_ha blocks config sync/, /ha error bigip2.example.com: port lockdown on self_ha blocks network failover/, /net error VLAN internal has tag 20 on bigip1.example.com and 21 on bigip2.example.com/,
    /net error VLAN dmz is only on bigip2.example.com/, /net error Floating self IP float_external differs/, /net error Both units use 10.1.20.5 as a local self IP/, /net warn Route default_gw is only on bigip1.example.com/, /sync error The synced configuration differs: 1 object/]) assert(re.test(s), 'missing: ' + re);
});
t('healthy pair: only the note that the config matches', () => { const R = X.checkPair(good.a, good.b); assert.deepEqual(R.findings.map(f => f.sev), ['info']); assert(R.rows.every(r => r.ok)); assert.equal(R.sync.same, 3); });
t('which device is this unit', () => { assert.equal(X.readUnit(good.a).me.name, '/Common/bigip1.example.com'); assert.equal(X.readUnit(good.b).me.name, '/Common/bigip2.example.com'); assert.equal(X.readUnit(good.b.replace('    self-device true\n', '')).me.name, '/Common/bigip2.example.com', 'falls back to the host name'); });
t('the same config twice', () => { const s = T(X.checkPair(good.a, good.a)); assert(/Both units are called bigip1.example.com/.test(s)); assert(/Both units have management address/.test(s)); assert(/Both units use 10.1.10.5 as a local self IP/.test(s)); });
t('HA addresses: floating sync address, unknown failover address, one failover path, versions', () => {
  const a = good.a.replace('configsync-ip 10.9.9.11', 'configsync-ip 10.1.10.4').replace(/(cm device \/Common\/bigip1[\s\S]*?unicast-address \{\n)[\s\S]*?(\n    \}\n\})/, '$1        {\n            effective-ip 10.7.7.7\n            ip 10.7.7.7\n        }$2');
  const s = T(X.checkPair(a, good.b.replace('#TMSH-VERSION: 17.1.0', '#TMSH-VERSION: 16.1.4')));
  assert(/config sync address 10.1.10.4 is not a self IP of this unit/.test(s)); assert(/failover address 10.7.7.7 is not a self IP/.test(s)); assert(/bigip1.example.com has one failover address/.test(s)); assert(/different versions: 17.1.0 and 16.1.4/.test(s));
});
t('trust and device group', () => {
  const b = good.b.replace(/cm device \/Common\/bigip1\.example\.com \{[\s\S]*?\n\}\n/, '').replace('        /Common/bigip1.example.com { }\n', '');
  const s = T(X.checkPair(good.a, b)); assert(/bigip2.example.com does not know bigip1.example.com/.test(s)); assert(/Device group failover_dg has different members/.test(s)); assert(/Device group failover_dg does not hold both units on bigip2.example.com/.test(s));
});
t('missing parts are said, not guessed', () => { const R = X.checkPair('ltm pool /Common/p { }\n', 'ltm pool /Common/p { }\n'); assert(/no cm device objects/.test(T(R))); assert(X.checkPair('', good.b).empty); });
t('Markdown', () => { const md = X.haMarkdown(X.checkPair(bad.a, bad.b)); assert(md.startsWith('# HA pair check')); assert(/\| Version \| 17.1.0 \| 17.1.0 \|/.test(md)); assert(/## Network/.test(md)); });
console.log(`${n} passed`);
