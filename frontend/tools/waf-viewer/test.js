// npm run test:waf
const fs = require('fs'), assert = require('assert'), D = __dirname;
const X = eval(fs.readFileSync(D + '/waf.js', 'utf8') + fs.readFileSync(D + '/samples.js', 'utf8') + '\n;({ readPolicy, checks, harden, report, parseXml, FIXES, WAF_SAMPLES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const S = name => X.readPolicy(X.WAF_SAMPLES.find(s => s.name === name).text);
const T = F => F.map(f => f.sev + ' ' + f.title).join('\n');

t('rapid deployment sample: every planted gap is found', () => {
  const P = S('Rapid deployment, still transparent'), F = T(X.checks(P));
  assert.equal(P.src, 'json'); assert.equal(P.mode, 'transparent'); assert.equal(P.template, 'POLICY_TEMPLATE_RAPID_DEPLOYMENT');
  for (const re of [/error The policy is in transparent mode/, /warn Signature staging is on/, /warn 2 signatures are in staging/, /Generic Detection Signatures \(High\/Medium Accuracy\)" does not block/,
    /warn Evasion technique detected does not block/, /warn HTTP protocol compliance failed does not block/, /warn Request is likely a threat \(violation rating 4-5\) does not block/, /warn 1 evasion technique check is off/,
    /wildcard URL "\*" is in staging/, /wildcard parameter "\*" is in staging/, /wildcard file type "\*" is in staging/, /not checked on URL "\/api\/upload"/, /Risky file types are allowed: bak/,
    /2 parameters look secret but are not masked/, /Risky methods are allowed: TRACE/, /warn IP exception 10.0.0.0\/8 is never blocked/, /warn The policy trusts X-Forwarded-For/,
    /info 2 signatures are turned off/, /info 2 violations are fully off/, /info Data Guard is off/, /no brute force protection/]) assert(re.test(F), 'missing: ' + re);
});
t('hardened sample is clean', () => {
  const F = X.checks(S('Hardened blocking policy')); assert.deepEqual(F.map(f => f.title), []);
});
t('hardened copy fixes what it says and nothing else', () => {
  const P = S('Rapid deployment, still transparent'), ids = Object.keys(X.FIXES), H = X.harden(P, ids), p = H.policy;
  assert.equal(p.enforcementMode, 'blocking'); assert.equal(p['signature-settings'].signatureStaging, false); assert.equal(p['signature-settings'].minimumAccuracyForAutoAddedSignatures, 'medium', 'other settings kept');
  assert(p['signature-sets'].every(s => s.block)); assert.equal(p.urls[0].performStaging, false); assert.equal(p.parameters[0].performStaging, false);
  assert.deepEqual(p.methods.map(m => m.name), ['GET', 'POST', 'HEAD', 'OPTIONS']);
  assert.equal(p.parameters.find(q => q.name === 'password').sensitiveParameter, true); assert.equal(p.parameters.find(q => q.name === 'otp_code').sensitiveParameter, true); assert.equal(p.parameters.find(q => q.name === 'comment').sensitiveParameter, undefined);
  const v = n => p['blocking-settings'].violations.find(x => x.name === n);
  assert.equal(v('VIOL_EVASION').block, true); assert.equal(v('VIOL_COOKIE_MODIFIED').block, false, 'non-key violations untouched');
  assert.deepEqual(p['whitelist-ips'], P.raw.policy['whitelist-ips'], 'IP exceptions are left for a person to decide');
  assert.equal(P.raw.policy.enforcementMode, 'transparent', 'the original is not changed');
  const left = X.checks(X.readPolicy(JSON.stringify(H))).filter(f => f.id && X.FIXES[f.id]); assert.deepEqual(left, []);
});
t('classic XML export', () => {
  const P = S('Classic XML export'), F = T(X.checks(P));
  assert.equal(P.src, 'xml'); assert.equal(P.name, '/Common/legacy_intranet'); assert.equal(P.mode, 'blocking'); assert.equal(P.sigStaging, false);
  assert.deepEqual(P.violations.map(v => v.name), ['VIOL_ATTACK_SIGNATURE', 'VIOL_EVASION', 'VIOL_HTTP_PROTOCOL', 'VIOL_METHOD']);
  assert.deepEqual(P.sets.map(s => s.name), ['Generic Detection Signatures']); assert.deepEqual(P.methods, ['GET', 'POST', 'TRACK']);
  assert(/error IP exception 0.0.0.0\/0 is never blocked/.test(F)); assert(/warn Evasion technique detected does not block/.test(F)); assert(/1 parameter looks secret/.test(F));
  assert.equal(X.harden(P, ['mode']), null, 'no hardened copy from XML');
});
t('bad input', () => {
  assert(X.readPolicy('{ nope').error.startsWith('This is not valid JSON')); assert(X.readPolicy('{"a":1}').error.includes('does not look like a WAF policy'));
  assert(X.readPolicy('<policy><urls>').error.includes('ends before')); assert(X.readPolicy('hello').error); assert(X.readPolicy('  ').empty);
  const x = X.parseXml('<a k="1 &amp; 2"><![CDATA[<raw>]]><b/>t&lt;x</a>'); assert.equal(x.kids[0].attrs.k, '1 & 2'); assert.equal(x.kids[0].text, '<raw>t<x'); assert.equal(x.kids[0].kids[0].tag, 'b');
});
t('minimal declarative policy relies on the template', () => {
  const P = X.readPolicy('{"policy":{"name":"min","template":{"name":"POLICY_TEMPLATE_NGINX_BASE"}}}'), F = X.checks(P);
  assert(F.some(f => /enforcement mode is not set/.test(f.title))); assert(F.every(f => f.sev === 'info'));
  assert(X.report(P, F).startsWith('# WAF policy check: min'));
});
console.log(`${n} passed`);
