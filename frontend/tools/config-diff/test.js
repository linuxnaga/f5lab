// npm run test:diff
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ diffConfigs, unified, report, readConfig, lineDiff, hunks, DIFF_SAMPLES, LTM, GTM })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const NOW = Date.UTC(2026, 11, 18), S = name => { const s = X.DIFF_SAMPLES.find(x => x.name === name); return X.diffConfigs(s.before, s.after, { now: NOW }); };
const by = (D, st) => D.items.filter(i => i.status === st).map(i => i.key).sort();

t('LTM change window: changes, rename, impact and new issues', () => {
  const D = S('LTM change window');
  assert.deepEqual(D.counts, { changed: 6, added: 1, removed: 1, renamed: 1, same: 28 });
  assert.deepEqual(by(D, 'added'), ['ltm node /Common/web4']);
  assert.deepEqual(by(D, 'removed'), ['net route /Common/dr_site']);
  const rn = D.items.find(i => i.status === 'renamed'); assert.equal(rn.key, 'ltm pool /Common/pool_dns_v2'); assert.equal(rn.from, '/Common/pool_dns');
  assert.deepEqual(D.items.find(i => i.key === 'ltm monitor http /Common/http_web_health').reach.map(r => r.name), ['vs_www_https']);
  assert.deepEqual(D.items.find(i => i.key === 'sys file ssl-cert /Common/www.example.com.crt').reach.map(r => r.name), ['vs_www_https'], 'cert reaches the VS through its client SSL profile');
  assert.deepEqual(D.items.find(i => i.key === 'ltm node /Common/web4').reach.map(r => r.name), ['vs_www_https']);
  const I = D.issues.introduced.map(i => i.title).join('\n');
  assert(/irule_block_clients can answer twice/.test(I)); assert(/vs_www_https does not translate the source address/.test(I)); assert(/http_web_health: timeout \(16s\) allows fewer than 3 probes/.test(I));
  assert.deepEqual(D.issues.fixed, []);
  assert.equal(D.items.find(i => i.key === 'ltm rule /Common/irule_block_clients').newIssues.length, 1);
});
t('GTM DR test: disabled data center reaches both wide IPs', () => {
  const D = S('GTM DR test');
  assert.deepEqual(D.counts, { changed: 4, added: 0, removed: 1, renamed: 0, same: 10 });
  assert.deepEqual(D.items.find(i => i.key === 'gtm datacenter /Common/DC_Primary').reach.map(r => r.name).sort(), ['portal.example.com (A)', 'vpn.example.com (A)']);
  const I = D.issues.introduced.map(i => i.sev + ' ' + i.title).join('\n');
  assert(/error Wide IP vpn.example.com \(A\) can never answer from its pools/.test(I)); assert(/warn Pool pool_portal_dr \(A\) has a TTL of 0/.test(I)); assert(/warn Data center DC_Primary is disabled/.test(I));
});
t('layout and timestamps do not count as changes', () => {
  const D = S('Same config, other layout');
  assert.deepEqual(D.counts, { changed: 1, added: 0, removed: 0, renamed: 0, same: 1 });
  const p = D.items.find(i => i.status === 'changed'); assert.equal(p.key, 'ltm pool /Common/pool_app'); assert.equal(p.adds, 1); assert.equal(p.dels, 0);
  assert.equal(X.unified(D).split('\n').filter(l => /^[+-][^+-]/.test(l)).join('|'), '+            session user-disabled');
  const s = X.DIFF_SAMPLES.find(x => x.name === 'LTM change window');
  assert.deepEqual(X.diffConfigs(s.before, s.before).counts.changed, 0);
});
t('iRule bodies are compared line by line', () => {
  const a = 'ltm rule /Common/r {\nwhen HTTP_REQUEST {\n    pool a\n}\n}\n', b = 'ltm rule /Common/r {\nwhen HTTP_REQUEST {\n    pool b\n}\n}\n';
  const D = X.diffConfigs(a, b); const it = D.items[0];
  assert.equal(it.status, 'changed'); assert.deepEqual(it.ops.filter(o => o.t !== '=').map(o => o.t), ['-', '+']);
});
t('line diff and hunks', () => {
  const a = 'a b c d e f g h i j'.split(' '), b = 'a b X d e f g h i j k'.split(' ');
  const ops = X.lineDiff(a, b);
  assert.deepEqual(ops.filter(o => o.t !== '=').map(o => o.t + (o.t === '-' ? a[o.a] : b[o.b])), ['-c', '+X', '+k']);
  const h = X.hunks(ops, 1); assert.equal(h.length, 2);
  assert.deepEqual(X.lineDiff([], ['x']).map(o => o.t), ['+']);
});
t('unified diff and report', () => {
  const D = S('LTM change window'), u = X.unified(D), r = X.report(D, { before: 'old.conf', after: 'new.conf' });
  assert(u.includes('--- before/ltm pool /Common/pool_dns\n+++ after/ltm pool /Common/pool_dns_v2'));
  assert(u.includes('--- /dev/null\n+++ after/ltm node /Common/web4'));
  assert(/^@@ -\d+,\d+ \+\d+,\d+ @@$/m.test(u));
  assert(r.includes('6 changed, 1 added, 1 removed, 1 renamed, 28 unchanged')); assert(r.includes('## New issues (3)')); assert(r.includes('```diff'));
});
t('empty and one-sided input', () => {
  assert.deepEqual(X.diffConfigs('', '').items, []);
  const D = X.diffConfigs('', X.DIFF_SAMPLES[0].before, { now: NOW });
  assert.equal(D.counts.added, D.items.length); assert.equal(D.issues.introduced.length, 0, 'healthy sample adds no issues');
});
t('large configs stay fast', () => {
  let a = '';
  for (let i = 0; i < 2000; i++) a += `ltm pool /Common/p${i} {\n    members {\n        /Common/10.0.${i >> 8}.${i & 255}:80 {\n            address 10.0.${i >> 8}.${i & 255}\n        }\n    }\n    monitor /Common/http\n}\n`;
  const b = a.replace('/Common/p7 {\n', '/Common/p7 {\n    description "edited"\n').replace(/ltm pool \/Common\/p1999 \{[\s\S]*$/, '');
  const s = Date.now(), D = X.diffConfigs(a, b, { now: NOW }), ms = Date.now() - s;
  console.log(`     ${(a.length / 1e6).toFixed(1)} MB each, ${D.items.length} objects in ${ms} ms`);
  assert.equal(D.counts.changed, 1); assert.equal(D.counts.removed, 1); assert(ms < 5000);
});
console.log(`${n} passed`);
