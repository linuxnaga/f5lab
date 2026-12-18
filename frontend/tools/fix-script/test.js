// npm run test:fix
const assert = require('assert'), { execFileSync } = require('child_process'), fs = require('fs'), os = require('os'), path = require('path'), { script } = require('./build.js');
const X = eval(script() + '\n;({ buildFixes, scripts, rawObject, FIX_SAMPLES, LTM, NET, AFM })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const F = i => X.buildFixes(X.FIX_SAMPLES[i].text).fixes, C = l => l.map(f => f.cmd.join('\n')).join('\n');
const bashOk = s => { const p = path.join(os.tmpdir(), `fix-${process.pid}-${n}.sh`); fs.writeFileSync(p, s); try { execFileSync('bash', ['-n', p]); } finally { fs.unlinkSync(p); } };

t('LTM and SSL: monitors, pools, TLS, ciphers, unused objects', () => {
  const c = C(F(0));
  for (const s of ['tmsh modify ltm monitor http /Common/http_slow timeout 31', 'tmsh modify ltm pool /Common/pool_api min-active-members 1', `tmsh modify ltm monitor http /Common/http_nohost send '"GET / HTTP/1.1\\r\\n\\r\\n"'`,
    'tmsh modify ltm profile client-ssl /Common/clientssl_shop options { dont-insert-empty-fragments no-tlsv1 no-tlsv1.1 }', 'tmsh modify ltm profile client-ssl /Common/clientssl_shop ciphers DEFAULT', 'tmsh delete ltm node /Common/app_a_old']) assert(c.includes(s), s);
});
t('firewall: logging, order, redundant rules, unused lists; rule lists left alone', () => {
  const c = C(F(2));
  for (const s of ['rules modify { block_bad_host { place-before allow_web } }', 'rules modify { deny_all { log yes } }', 'rules delete { allow_https_again }', 'tmsh delete security firewall address-list /Common/old_partners']) assert(c.includes(s), s);
  assert(!/block_geo|allow_icmp/.test(c), 'rules from a rule list are not touched');
});
t('port lockdown: none, but default on HA addresses', () => {
  const ha = X.NET.NET_SAMPLES[0].text + 'cm device /Common/u1 {\n    configsync-ip 10.1.10.5\n}\n';
  assert(C(F(1)).includes('tmsh modify net self /Common/self_external allow-service none'));
  assert(C(X.buildFixes(ha).fixes).includes('tmsh modify net self /Common/self_external allow-service default'));
});
t('risky fixes start unticked; every fix has an undo or a saved copy', () => {
  for (const i of [0, 1, 2]) for (const f of F(i)) { assert.equal(f.on, f.risk !== 'review'); assert((f.undo && f.undo.length) || (f.restore && f.restore.length), f.title); }
});
t('scripts: UCS first, deletes in a safe order, bash syntax is valid', () => {
  const all = [0, 1, 2].flatMap(i => F(i)).map(f => ({ ...f, on: true })), S = X.scripts(all, { host: 'lab', date: '2026-12-18', ha: true });
  assert(/tmsh save sys ucs pre-fix-2026-12-18.ucs[\s\S]*tmsh modify[\s\S]*tmsh save sys config/.test(S.fix)); assert(/then sync the device group/.test(S.fix));
  assert(/<<'F5_TOOLKIT_UNDO'\nltm node \/Common\/app_a_old \{[\s\S]*F5_TOOLKIT_UNDO\ntmsh load sys config merge file/.test(S.undo));
  bashOk(S.fix); bashOk(S.undo);
  const unused = 'ltm monitor http /Common/m1 { }\nltm pool /Common/p1 {\n    monitor /Common/m1\n}\nltm virtual /Common/v {\n    destination /Common/1.1.1.1:80\n}\n';
  const d = X.buildFixes(unused).fixes.filter(f => /delete/.test(f.cmd[0])).map(f => f.cmd[0]);
  assert(d.indexOf('tmsh delete ltm pool /Common/p1') < d.indexOf('tmsh delete ltm monitor http /Common/m1') || d.length < 2, 'pool before its monitor');
});
t('the copy of an object ends at its closing brace, iRules included', () => {
  const txt = 'ltm rule /Common/r {\nwhen HTTP_REQUEST {\n    if { 1 } { log local0. "}" }\n}\n}\nltm pool /Common/p { }\n', l = txt.split('\n');
  assert.equal(X.rawObject(l, 1), 'ltm rule /Common/r {\nwhen HTTP_REQUEST {\n    if { 1 } { log local0. "}" }\n}\n}');
});
t('LabForge fix-drill lab: one fix for each planted fault', () => {
  const l = X.buildFixes(X.FIX_SAMPLES.find(s => /fix-drill/.test(s.name)).text).fixes, c = C(l);
  for (const s of [`tmsh modify ltm monitor http /LabTenant/Fix_App/web_monitor send '"GET /health HTTP/1.1\\r\\nHost: app.lab.local\\r\\nConnection: close\\r\\n\\r\\n"'`, 'tmsh modify ltm monitor http /LabTenant/Fix_App/web_monitor timeout 16',
    'tmsh modify ltm pool /LabTenant/Fix_App/web_pool min-active-members 1', 'tmsh delete ltm monitor http /LabTenant/Fix_App/old_monitor']) assert(c.includes(s), s);
  assert.equal(l.length, 4, l.map(f => f.title).join('; '));
});
t('send strings keep their tmsh escapes; quotes and apostrophes survive bash', () => {
  const cfg = 'ltm monitor http /Common/m {\n    interval 5\n    send "GET / HTTP/1.1\\r\\nUser-Agent: it\'s \\"me\\"\\r\\n"\n    timeout 16\n}\nltm pool /Common/p {\n    monitor /Common/m\n}\nltm virtual /Common/v {\n    destination /Common/1.1.1.1:80\n    pool /Common/p\n}\n';
  const f = X.buildFixes(cfg).fixes.find(x => /send string/.test(x.title)); assert(f, 'a send fix');
  assert.equal(f.cmd[0], `tmsh modify ltm monitor http /Common/m send '"GET / HTTP/1.1\\r\\nUser-Agent: it'\\''s \\"me\\"\\r\\n\\r\\n"'`);
  const sh = require('child_process').execFileSync('bash', ['-c', `printf '%s' ${f.cmd[0].slice(f.cmd[0].indexOf("send ") + 5)}`]).toString();
  assert.equal(sh, '"GET / HTTP/1.1\\r\\nUser-Agent: it\'s \\"me\\"\\r\\n\\r\\n"', 'what tmsh receives: one quoted string, escapes intact');
});
t('a clean config has nothing to fix', () => { assert.deepEqual(X.buildFixes(X.LTM.SAMPLES[0].text).fixes.filter(f => f.on).map(f => f.title), []); });
console.log(`${n} passed`);
