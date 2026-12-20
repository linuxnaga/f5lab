// npm run test:harden
const assert = require('assert'), { spawnSync } = require('child_process'), { script } = require('./build.js');
const X = eval(script() + '\n;({ hardenReport, hardenScripts, hardenMarkdown, hardenCsv, readList, allowForm, HARD_SAMPLES, LTM, NET, RESULT })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 7).join('\n')); process.exitCode = 1; } };
const now = Date.parse('2026-12-20'), opts = { now, nets: ['10.20.1.0/24', '192.0.2.7'], ntp: ['10.20.1.5', '10.20.1.6'], syslog: ['10.20.1.60'] };
const bad = X.hardenReport(X.HARD_SAMPLES[0].text, opts), good = X.hardenReport(X.HARD_SAMPLES[1].text, opts), by = (R, id) => R.controls.find(c => c.id === id);

t('the weak sample fails what it should, with the evidence', () => {
  const want = { 'web-allow': 'fail', 'ssh-allow': 'fail', 'web-idle': 'fail', 'ssh-idle': 'fail', 'tmsh-idle': 'fail', 'console-idle': 'fail', 'web-tls': 'fail', 'mgmt-public': 'review', 'pw-enforced': 'fail', 'pw-length': 'fail', 'pw-mix': 'fail', 'pw-lockout': 'fail', 'root-login': 'fail', 'shell-users': 'review', 'remote-auth': 'pass', 'remote-default': 'fail', 'ldap-tls': 'fail', 'snmp-allow': 'fail', 'snmp-public': 'fail', 'snmp-write': 'fail', ntp: 'fail', syslog: 'fail', lockdown: 'fail', 'vs-tls': 'fail', 'vs-ciphers': 'fail', cookie: 'review' };
  for (const [id, r] of Object.entries(want)) assert.equal(by(bad, id) && by(bad, id).result, r, id);
  assert(/TLS 1\.0, TLS 1\.1/.test(by(bad, 'web-tls').found)); assert(/ext_self .* allows all/.test(by(bad, 'lockdown').found)); assert.equal(bad.host, 'lb01.example.net');
});
t('the hardened sample has no failures', () => assert.deepEqual(good.controls.filter(c => c.result === 'fail').map(c => c.id), []));
t('a setting whose object is missing is unknown, never passed', () => {
  const R = X.hardenReport(X.LTM.SAMPLES[0].text, opts);
  for (const id of ['web-allow', 'ssh-allow', 'pw-enforced', 'snmp-allow', 'snmp-public', 'ntp', 'syslog', 'root-login', 'shell-users', 'mgmt-public']) { assert.equal(by(R, id).result, 'unknown', id); assert(by(R, id).check && !by(R, id).cmd.length, id); }
});
t('commands that need your addresses are only written once they are known', () => {
  const R = X.hardenReport(X.HARD_SAMPLES[0].text, { now });
  for (const [id, need] of [['web-allow', 'nets'], ['snmp-allow', 'nets'], ['ntp', 'ntp'], ['syslog', 'syslog']]) { assert.equal(by(R, id).need, need); assert.equal(by(R, id).cmd.length, 0); }
  assert.deepEqual(by(bad, 'web-allow').cmd, ['tmsh modify sys httpd allow replace-all-with { 10.20.1.0/255.255.255.0 192.0.2.7 }']); assert.deepEqual(by(bad, 'web-allow').undo, ['tmsh modify sys httpd allow replace-all-with { ALL }']);
});
t('every command has an undo, and risky ones come last', () => {
  for (const c of bad.controls) if (c.cmd.length) { assert.equal(c.undo.length, c.cmd.length, c.id); assert(c.risk, c.id); }
  const S = X.hardenScripts(bad); assert(S.fix.indexOf('max-login-failures') < S.fix.indexOf('sys sshd allow')); assert(!/^tmsh save sys config/m.test(S.fix), 'saving is left to the person');
  assert(/community-name public source default/.test(S.undo));
  for (const x of [S.fix, S.undo]) { const r = spawnSync('bash', ['-n'], { input: x, encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); }
});
t('running the scripts hands tmsh the words it should get', () => {
  const S = X.hardenScripts(bad), r = spawnSync('bash', { input: 'tmsh() { printf "[%s]" "$@"; echo; }\n' + S.fix, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr); assert(r.stdout.includes('[modify][sys][httpd][ssl-protocol]["all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1"]'), r.stdout);
  assert(r.stdout.includes('[modify][sys][snmp][communities][delete][{][/Common/comm-public][}]'));
});
t('a control can be left out of the script', () => { const S = X.hardenScripts(bad, new Set(['root-login'])); assert(!/disablerootlogin/.test(S.fix + S.undo)); });
t('typed addresses cannot carry shell text', () => {
  const r = X.readList('10.0.0.0/8; $(reboot) 10.1.1.1`id` 10.2.0.0/16', { cidr: true }); assert.deepEqual(r.ok, ['10.0.0.0/8', '10.2.0.0/16']); assert.equal(r.bad.length, 2);
  assert.deepEqual(X.readList('ntp1.example.net 10.0.0.300 -x a;b').ok, ['ntp1.example.net']);
});
t('names in a hostile config cannot carry shell text either', () => {
  const R = X.hardenReport('sys snmp {\n    communities {\n        /Common/x$(touch${IFS}/tmp/pwn) {\n            community-name public\n        }\n    }\n}\nsys httpd {\n    allow { ALL `id` }\n}\nsys global-settings {\n    hostname a$(id)\n}\n', opts), S = X.hardenScripts(R);
  assert.equal(by(R, 'snmp-public').result, 'fail'); assert(!/touch|`id`|\$\(/.test(S.fix + S.undo), S.fix);
});
t('networks become the address and netmask that httpd and sshd take', () => { assert.equal(X.allowForm('10.20.1.9/24'), '10.20.1.0/255.255.255.0'); assert.equal(X.allowForm('10.0.0.0/8'), '10.0.0.0/255.0.0.0'); assert.equal(X.allowForm('10.1.1.1/32'), '10.1.1.1'); assert.equal(X.allowForm('2001:db8::/32'), '2001:db8::/32'); });
t('reports: accepted controls, escaped cells, no formulas', () => {
  const acc = new Map([['shell-users', '=cmd|x']]), md = X.hardenMarkdown(bad, 'a|b.conf', acc), csv = X.hardenCsv(bad, acc);
  assert(/\| Few accounts have a shell \| Accepted \|/.test(md) && md.includes('=cmd\\|x') && /not an official benchmark/.test(md)); assert(X.hardenMarkdown(bad, 'a\\|b').includes('File: a\\\\\\|b')); assert(csv.includes('"\'=cmd|x"')); assert(csv.split('\r\n')[0].startsWith('"id"'));
});
t('other samples and an empty file are read without trouble', () => { for (const s of [...X.LTM.SAMPLES, ...X.NET.NET_SAMPLES]) X.hardenReport(s.text, opts); assert(X.hardenReport('', opts).empty); });
console.log(n + ' passed');
