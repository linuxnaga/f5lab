// npm run test:ask
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ partOfConfig, prepare, restore, virtualsOf, findingsFor, parseConfig, LTM, SAN_SAMPLES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const cfg = X.LTM.SAMPLES[0].text, own = X.SAN_SAMPLES[0].text;
t('one virtual server brings what it uses, the network, and nothing else', () => {
  const p = X.partOfConfig(cfg, '/Common/vs_dns_udp'), k = X.parseConfig(p).objects.map(o => `${o.kind} ${o.name}`);
  assert(k.includes('ltm virtual /Common/vs_dns_udp') && k.includes('ltm pool /Common/pool_dns') && k.some(x => x.startsWith('net self'))); assert(!/vs_www_https|pool_web|irule_block_clients/.test(p));
  const w = X.partOfConfig(cfg, '/Common/vs_www_https'); for (const x of ['pool_web', 'http_web_health', 'irule_block_clients', 'clientssl_www', 'vs_www_http ']) assert(w.includes(x), x);
});
t('users, keys and system settings never go, even with the whole config', () => { const p = X.partOfConfig(own, ''); assert(/ltm monitor/.test(p) && !/auth user|auth ldap|sys snmp|jsmith|bind-dn/.test(p)); });
t('names, addresses, domains and secrets are replaced in the config, the findings and the question', () => {
  const vs = X.virtualsOf(own)[0], P = X.prepare(own, '', 'Why is paygw-01.acmebank-demo.com at 10.40.13.21 down in pool_paygw?');
  const all = P.config + P.findings + P.question;
  for (const s of ['acmebank', '10.40.13.21', '81.2.69', 'Wint3r2026', 'monitor_svc\n    password W', 'pool_paygw', 'paygw-01']) assert(!all.includes(s), s);
  assert(vs === undefined || !all.includes(vs)); const m = /down in (\S+)\?/.exec(P.question)[1]; assert(P.config.includes(m), 'the question uses the same names as the config');
});
t('names from the rest of the config, and names it uses but does not define, are replaced in every part', () => {
  const bad = X.LTM.SAMPLES[1].text, names = X.parseConfig(bad).objects.filter(o => /^ltm (virtual|pool|node)$/.test(o.kind)).map(o => o.name.split('/').pop());
  names.push('pool_shop_v2', 'shop_0', 'shop.example.com.key');
  for (const vs of ['/Common/vs_any_forward', '/Common/vs_shop', '']) {
    const part = X.partOfConfig(bad, vs), P = X.prepare(bad, vs, 'Is this why vs_shop and pool_api are down?'), all = P.config + P.findings + P.question;
    if (vs !== '/Common/vs_any_forward') assert(part.includes('pool_shop_v2') && part.includes('shop_0 {'), 'the names are there to be replaced');
    const words = new Set(all.match(/[\w.-]+/g).flatMap(w => [w, w.replace(/\.(crt|key)$/, ''), w.replace(/[.-]+$/, '')]));
    for (const n of names) assert(!words.has(n), `${vs}: ${n}`);
  }
});
t('the real names come back in the answer', () => {
  const P = X.prepare(own, '', 'Is 10.40.13.21 in pool_paygw?'), ip = /Is (\S+) in (\S+)\?/.exec(P.question);
  assert.equal(X.restore(`Yes: ${ip[1]}:8443 is a member of ${ip[2]}, not of ${ip[2]}9.`, P.S), `Yes: 10.40.13.21:8443 is a member of pool_paygw, not of ${ip[2]}9.`);
});
t('a second question keeps the same names', () => { const a = X.prepare(own, '', 'What is pool_paygw?'), b = X.prepare(own, '', 'And pool_paygw again?', a.S); assert.equal(/is (\S+)\?/.exec(a.question)[1], /And (\S+) again/.exec(b.question)[1]); assert.equal(a.config, b.config); });
t('findings belong to the part that is sent; too much is refused', () => {
  const bad = X.LTM.SAMPLES[1].text, vs = X.virtualsOf(bad)[0], P = X.prepare(bad, vs, 'Anything wrong here?'); assert(X.findingsFor(bad, X.partOfConfig(bad, vs)).split('\n').length < X.findingsFor(bad, bad).split('\n').length); assert(!P.tooLong);
  const big = Array.from({ length: 4000 }, (_, i) => `ltm pool /Common/p${i} {\n    load-balancing-mode round-robin\n}`).join('\n'); assert(X.prepare(big, '', 'What is this?').tooLong);
});
console.log(`${n} passed`);
