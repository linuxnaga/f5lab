// npm run test:ssl
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ sslReport, sslMarkdown, sslCsv, renewalPlan, SSL_SAMPLES, LTM })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const S = (text, now) => X.sslReport(X.LTM.buildModel(text, now ? { now } : {}), now);
const estate = () => S(X.SSL_SAMPLES[0].text);
const T = R => R.findings.map(f => f.sev + ' ' + f.title).join('\n');

t('sample estate: every planted problem', () => {
  const R = estate(), F = T(R);
  for (const re of [/error Certificate legacy.example.com.crt expired on/, /error Virtual server vs_mail has 2 client SSL profiles but none is the SNI default/, /warn Certificate api.example.com.crt expires in 20 days/,
    /warn Certificate legacy.example.com.crt has a 1024-bit RSA key/, /warn Certificate intranet.example.local.crt is self-signed/, /warn Client SSL profile clientssl_legacy allows weak ciphers/,
    /warn Client SSL profile clientssl_legacy accepts TLS 1.0 and 1.1/, /warn Client SSL profile clientssl_test uses the built-in default.crt/, /warn Virtual server vs_mail: client SSL profile clientssl_mail_b has no server name/,
    /info Certificate shop.example.com.crt expires in 75 days/, /info Certificate old_campaign.example.com.crt expired on/, /info Client SSL profile clientssl_api: no chain for api.example.com.crt/,
    /info Client SSL profile clientssl_api has TLS 1.3 turned off/, /info Server SSL profile serverssl_plain does not check the server certificate/]) assert(re.test(F), 'missing: ' + re);
  assert(!/vs_www has .* none is the SNI default/.test(F), 'vs_www has a proper SNI default');
  assert(!/serverssl_verify does not check/.test(F)); assert(!/www.example.com.crt (expires|expired|is self-signed)/.test(F));
});
t('certificates: usage, keys, sorting', () => {
  const R = estate(), c = n => R.certs.find(x => x.name === '/Common/' + n);
  assert.deepEqual(c('www.example.com.crt').vss, ['vs:/Common/vs_www']); assert.deepEqual(c('www.example.com.crt').sans, ['www.example.com', 'example.com']);
  assert.deepEqual(c('example_intermediate.crt').roles, ['chain']); assert.deepEqual(c('internal_root_ca.crt').roles, ['trusted CA']);
  assert.equal(c('shop.example.com.crt').keyType, 'ECDSA'); assert.equal(c('shop.example.com.crt').curve, 'prime256v1');
  assert.equal(c('intranet.example.local.crt').selfSigned, true); assert.equal(c('wildcard.example.com.crt').cn, '*.example.com');
  assert.deepEqual(R.certs.slice(0, 3).map(x => x.name.replace('/Common/', '')), ['old_campaign.example.com.crt', 'legacy.example.com.crt', 'api.example.com.crt'], 'soonest expiry first');
  assert.equal(c('default.crt').missing, true); assert(!/default.crt is not in this config/.test(T(R)), 'built-in files are not reported missing');
});
t('profiles inherit certificates and settings', () => {
  const R = estate(), p = n => R.profiles.find(x => x.name === '/Common/' + n);
  assert.equal(p('clientssl_test').inherited, '/Common/clientssl'); assert.deepEqual(p('clientssl_test').chain.map(x => x.cert), ['/Common/default.crt']);
  assert.equal(p('clientssl_www').sniDefault, true); assert.equal(p('clientssl_www').serverName, 'www.example.com');
  assert.deepEqual(p('clientssl_legacy').tls, { v10: true, v11: true, v13: true, ssl3: false });
  assert.equal(p('clientssl_test').tls.v10, null, 'versions not set in the file are not guessed');
  assert.equal(p('serverssl_verify').peerMode, 'require'); assert.equal(p('serverssl_verify').caFile, '/Common/internal_root_ca.crt');
  const child = S(`ltm profile client-ssl /Common/parent_ssl {\n    defaults-from /Common/clientssl\n    cert-key-chain {\n        p_0 {\n            cert /Common/p.crt\n            key /Common/p.key\n        }\n    }\n    options { no-tlsv1 }\n}\nltm profile client-ssl /Common/child_ssl {\n    defaults-from /Common/parent_ssl\n}\nltm virtual /Common/v {\n    destination /Common/10.0.0.1:443\n    ip-protocol tcp\n    profiles {\n        /Common/child_ssl { }\n        /Common/tcp { }\n    }\n}\n`);
  const c = child.profiles.find(x => x.name === '/Common/child_ssl');
  assert.equal(c.inherited, '/Common/parent_ssl'); assert.deepEqual(c.chain.map(x => x.cert), ['/Common/p.crt']); assert.equal(c.tls.v10, false); assert.equal(c.tls.v11, true);
  assert(/child_ssl accepts TLS 1.1/.test(T(child)));
});
t('healthy config from the LTM viewer has no findings', () => {
  assert.deepEqual(S(X.SSL_SAMPLES[1].text).findings.map(f => f.title), []);
});
t('time moves: the same certificate is fine, then expiring, then expired', () => {
  const text = 'sys file ssl-cert /Common/a.crt {\n    expiration-date 1900000000\n    subject "CN=a"\n    issuer "CN=ca"\n    key-type rsa-private\n    certificate-key-size 2048\n}\nltm profile client-ssl /Common/p {\n    defaults-from /Common/clientssl\n    cert-key-chain {\n        a_0 {\n            cert /Common/a.crt\n            key /Common/a.key\n            chain /Common/a.crt\n        }\n    }\n}\nltm virtual /Common/v {\n    destination /Common/10.0.0.1:443\n    ip-protocol tcp\n    profiles {\n        /Common/p { }\n        /Common/tcp { }\n    }\n}\n';
  const at = days => T(S(text, 1900000000e3 - days * 86400e3));
  assert(!/a.crt (expires|expired)/.test(at(200))); assert(/info Certificate a.crt expires in 60 days/.test(at(60))); assert(/warn Certificate a.crt expires in 10 days/.test(at(10))); assert(/error Certificate a.crt expired/.test(at(-5)));
});
t('SNI with two default profiles, and HTTP on 443 without client SSL', () => {
  const p = (n, extra) => `ltm profile client-ssl /Common/${n} {\n    defaults-from /Common/clientssl\n${extra}}\n`;
  const R = S(p('a', '    sni-default true\n    server-name a.example.com\n') + p('b', '    sni-default true\n    server-name b.example.com\n') + 'ltm virtual /Common/v {\n    destination /Common/10.0.0.1:443\n    ip-protocol tcp\n    profiles {\n        /Common/a { }\n        /Common/b { }\n        /Common/tcp { }\n    }\n}\nltm virtual /Common/w {\n    destination /Common/10.0.0.2:443\n    ip-protocol tcp\n    profiles {\n        /Common/http { }\n        /Common/tcp { }\n    }\n}\n');
  assert(/error Virtual server v has 2 SNI default profiles/.test(T(R))); assert(/error Virtual server w parses HTTP on port 443 with no client SSL profile/.test(T(R)));
});
t('exports', () => {
  const R = estate(), md = X.sslMarkdown(R), csv = X.sslCsv(R);
  assert(md.startsWith('# Certificate and SSL report')); assert(/\| legacy.example.com.crt \| legacy.example.com \|/.test(md));
  assert(csv.startsWith('certificate,common_name,')); assert.equal(csv.trim().split('\n').length, 1 + R.certs.filter(c => !c.missing).length);
  assert(/"\*\.example\.com example\.com"|\*\.example\.com example\.com/.test(csv));
});
t('renewals: what expires soon, where it is set, and scripts bash can read', () => {
  const now = Date.parse('2026-12-18'), S = X.sslReport(X.LTM.buildModel(X.SSL_SAMPLES[0].text, { now }), now);
  const R = X.renewalPlan(S, { days: 90, now });
  assert.deepEqual(R.items.map(i => i.cert.name), ['/Common/legacy.example.com.crt', '/Common/api.example.com.crt', '/Common/shop.example.com.crt'], 'soonest first, expired included');
  assert.equal(X.renewalPlan(S, { days: 30, now }).items.length, 2);
  assert(R.csrScript.includes('tmsh create sys crypto key /Common/api.example.com-202612.key key-size 2048 gen-csr common-name api.example.com subject-alternative-name DNS:api.example.com'));
  assert(R.csrScript.includes('key-type ec-private curve-name prime256v1'), 'an ECDSA certificate gets an EC key');
  assert(R.swapScript.includes('tmsh install sys crypto cert /Common/api.example.com-202612.crt from-local-file /var/tmp/api.example.com-202612.crt'));
  assert(R.swapScript.includes('cert-key-chain modify { api_0 { cert /Common/api.example.com-202612.crt key /Common/api.example.com-202612.key } }'), 'only that chain entry changes');
  assert(R.undoScript.includes('cert-key-chain modify { api_0 { cert /Common/api.example.com.crt key /Common/api.example.com.key } }'));
  assert(/tmsh save sys ucs pre-renewal-202612\.ucs/.test(R.swapScript));
  const fs = require('fs'), os = require('os'), p = require('path').join(os.tmpdir(), `renew-${process.pid}.sh`);
  for (const k of ['csrScript', 'swapScript', 'undoScript']) { fs.writeFileSync(p, R[k]); require('child_process').execFileSync('bash', ['-n', p]); }
  fs.unlinkSync(p);
  // A profile that inherits its certificate: the parent is changed, and the child is named.
  const inh = X.SSL_SAMPLES[0].text + '\nltm profile client-ssl /Common/clientssl_api_child {\n    defaults-from /Common/clientssl_api\n}\nltm virtual /Common/vs_api2 {\n    destination /Common/10.1.10.120:443\n    ip-protocol tcp\n    profiles {\n        /Common/clientssl_api_child {\n            context clientside\n        }\n        /Common/tcp { }\n    }\n}\n';
  const R2 = X.renewalPlan(X.sslReport(X.LTM.buildModel(inh, { now }), now), { days: 30, now }), api = R2.items.find(i => /api/.test(i.cert.name));
  assert.deepEqual(api.uses.map(u => [u.profile, u.via]), [['/Common/clientssl_api', ['/Common/clientssl_api_child']]]);
  assert.deepEqual(X.renewalPlan(S, { days: 0, now }).items.map(i => i.cert.name), ['/Common/legacy.example.com.crt'], 'a 0-day window lists only what has expired');
});
console.log(`${n} passed`);
