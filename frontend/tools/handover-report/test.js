// npm run test:report
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ buildHandover, handoverHtml, handoverMarkdown, handoverFile, REPORT_SAMPLES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const [A, B] = X.REPORT_SAMPLES, DA = X.buildHandover(A.text, { state: A.state, now: Date.parse('2026-12-18') }), DB = X.buildHandover(B.text, { now: Date.parse('2026-12-18') });

t('applications: pool, members up, SNAT, certificate, iRules, firewall', () => {
  const w = DA.apps.find(a => a.name === '/Common/vs_www_https');
  assert.equal(w.pool, 'pool_web'); assert.equal(w.members, '3, 2 up'); assert.equal(w.snat, 'automap'); assert.equal(w.certs[0].cn, 'www.example.com'); assert(w.rules.includes('irule_block_clients'));
  assert.deepEqual(DB.apps.find(a => a.name === '/Common/vs_web').fw, ['web_policy']);
});
t('live state, HA and summary numbers come through', () => {
  assert.deepEqual(DA.live, { failover: 'ACTIVE', sync: 'Changes Pending', vssDown: ['vs_www_http'], membersDown: ['pool_web web2:80'] });
  assert.equal(DA.totals.error, 1); assert(DB.totals.error > 10); assert.equal(DB.live, null);
});
t('HTML: every section, the fields, escaped text, notes left out unless asked', () => {
  const h = X.handoverHtml(DA, { ...A.fields, notes: 'a <b>bold</b> claim' });
  for (const s of ['Handover report', 'Example Corp, London DC', 'Network team', 'Applications', 'Network', 'Certificates', 'Findings', 'Before an upgrade', 'a &lt;b&gt;bold&lt;/b&gt; claim', 'Live state: failover ACTIVE']) assert(h.includes(s), s);
  assert(!/<b>bold<\/b>/.test(h)); assert(/Notes are left out/.test(h)); assert(!/Notes are left out/.test(X.handoverHtml(DA, { allNotes: true })));
  assert(X.handoverHtml(DB, { purpose: 'audit' }).includes('Configuration review')); assert(X.handoverHtml(DB, {}).includes('Firewall'));
});
t('standalone file has its own styles and no scripts', () => { const f = X.handoverFile(DA, A.fields); assert(f.startsWith('<!DOCTYPE html>')); assert(/<style>/.test(f)); assert(!/<script/i.test(f)); });
t('Markdown', () => { const md = X.handoverMarkdown(DA, A.fields); assert(md.startsWith('# Handover report: BIG-IP')); assert(/\| vs_www_https \| 10.1.10.100:https tcp \|/.test(md)); assert(/## Before an upgrade/.test(md)); });
t('Markdown cells escape pipes and backslashes', () => {
  const D = X.buildHandover(A.text, { now: Date.parse('2026-12-18') }), md = X.handoverMarkdown(D, { customer: 'x' });
  const D2 = { ...D, network: { ...D.network, routes: [{ name: 'r\\', network: 'a|b', gw: 'c' }] } };
  assert(X.handoverMarkdown(D2, {}).includes('| r\\\\ | a\\|b | c |')); assert(md.includes('## Network'));
});
t('empty input', () => { assert.equal(X.buildHandover('').empty, true); assert.equal(X.handoverHtml({ empty: true }), ''); });
console.log(`${n} passed`);
