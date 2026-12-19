// npm run test:sanitize
const assert = require('assert'), crypto = require('crypto'), { script } = require('./build.js');
const X = eval(script() + '\n;({ sanitize, makeSanitizer, residue, sameResults, mappingCsv, sha256, hmacSha256, parseIp: LTM.parseIp, SAN_SAMPLES, LTM })');
const NETS = eval(require('../network-view/build.js').script() + ';NET_SAMPLES'), FWS = eval(require('../firewall-viewer/build.js').script() + ';FW_SAMPLES');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const run = (text, o = {}) => X.sanitize([{ name: 'bigip.conf', text }], { key: 'test-key', ...o });
const S1 = X.SAN_SAMPLES[0].text, R1 = run(S1), OUT = R1.files[0].text;

t('SHA-256 and HMAC match Node', () => {
  for (const s of ['', 'abc', 'x'.repeat(55), 'y'.repeat(56), 'z'.repeat(200)]) assert.equal(Buffer.from(X.sha256(new TextEncoder().encode(s))).toString('hex'), crypto.createHash('sha256').update(s).digest('hex'));
  assert.equal(Buffer.from(X.hmacSha256(new TextEncoder().encode('k'.repeat(70)), new TextEncoder().encode('msg'))).toString('hex'), crypto.createHmac('sha256', 'k'.repeat(70)).update('msg').digest('hex'));
});
t('nothing that identifies the company is left', () => {
  for (const s of ['acmebank', 'Acme', 'jsmith', 'John Smith', 'Payments', 'paygw', '81.2.69', '2001:470', 'Wint3r', 'AcmeR3ad', 'Leeds', 'svc_bigip', '9f3Kx2mQ', 'pQ1x9bAz', '00:94:a1', 'netops@', 'Lw$k2V', 'monitor_svc', '4a1f3c2b'])
    assert(!OUT.toLowerCase().includes(s.toLowerCase()), `still there: ${s}`);
  assert.deepEqual(X.residue(R1.files, R1.S).filter(f => f.sev === 'warn'), []);
});
t('what troubleshooting needs is kept', () => {
  for (const s of ['#TMSH-VERSION: 17.1.0', 'net vlan /Common/external', 'tag 210', 'interfaces {', '/Common/http { }', '/Common/clientssl', 'type automap', 'mask 255.255.255.255', 'role admin', 'when CLIENT_ACCEPTED', 'HTTP::respond 403', ':443', ':8443', 'traffic-group-1', 'expiration-string "Mar  1 12:00:00 2027 GMT"', 'C=GB', 'network default'])
    assert(OUT.includes(s), `lost: ${s}`);
  assert.equal(X.LTM.buildModel(OUT).warnings.length, 0);
});
t('addresses: subnets, gateways and private ranges hold', () => {
  const m = s => R1.S.mapIp(s), P = X.parseIp, inNet = (ip, net, len) => (P(ip).v >> BigInt(32 - len)) === (P(net).v >> BigInt(32 - len));
  assert(m('10.40.12.5').startsWith('10.')); assert(!/^(10|172|192|127|100|169|198|0|22[4-9]|2[3-5]\d)\./.test(m('81.2.69.140')), 'public stays public');
  assert(inNet(m('10.40.12.5'), m('10.40.15.254'), 22), 'gateway stays on the /22'); assert(inNet(m('81.2.69.140'), m('81.2.69.129'), 28));
  assert.equal(m('10.40.12.5').split('.')[3], '5', 'last octet kept'); assert.equal(R1.S.mapIp('10.40.0.0', 16).split('.').slice(2).join('.'), '0.0', 'a network stays a network');
  assert(inNet(m('10.40.13.22'), R1.S.mapIp('10.40.0.0', 16), 16));
  for (const k of ['255.255.255.0', '0.0.0.0', '127.0.0.1', '224.0.0.5', '192.0.2.7', '203.0.113.9']) assert.equal(m(k), k);
  assert.equal(m('10.40.12.5'), m('10.40.12.5'), 'consistent');
  const v6 = R1.S.mapIp('2001:470:1f0b:9c::10'); assert(/^[23]/.test(v6) && v6 !== '2001:470:1f0b:9c::10'); assert.equal(R1.S.mapIp('::1'), '::1'); assert.equal(R1.S.mapIp('2001:db8::5'), '2001:db8::5');
});
t('the same key gives the same output; another key does not', () => {
  assert.equal(run(S1).files[0].text, OUT); assert.notEqual(run(S1, { key: 'other' }).files[0].text, OUT);
  const a = X.sanitize([{ name: 'a', text: S1 }]).files[0].text, b = X.sanitize([{ name: 'a', text: S1 }]).files[0].text; assert.notEqual(a, b, 'no key: a random one each time');
});
t('names: renamed everywhere, built-in and generic names kept', () => {
  assert(/ltm virtual \/part_1\/vs_1 \{/.test(OUT)); assert(/pool \/part_1\/pool_1\n/.test(OUT)); assert(/rules \{\n        \/part_1\/rule_1/.test(OUT));
  assert(/auth partition part_1/.test(OUT)); assert(/net vlan \/Common\/external/.test(OUT)); assert(/defaults-from \/Common\/https/.test(OUT));
  const two = X.sanitize([{ name: 'a', text: 'ltm pool /Common/acme_pool { }\n' }, { name: 'b', text: 'ltm virtual /Common/vs_x {\n    pool /Common/acme_pool\n}\n' }], { key: 'k' });
  assert(/pool \/Common\/pool_1/.test(two.files[1].text), 'references across files follow');
});
t('names that are used but not defined here are replaced too, and a reused sanitizer never gives one name twice', () => {
  const src = 'ltm virtual /Common/vs_a {\n    destination /Common/10.9.8.7:443\n    persist {\n        /Common/cookie { }\n    }\n    pool /Common/acme_gone\n    profiles {\n        /Common/fastL4 { }\n    }\n    rules {\n        /Common/_sys_https_redirect\n    }\n}\nltm profile client-ssl /Common/p {\n    cert-key-chain {\n        acme_0 {\n            cert /Common/acme.example.com.crt\n            key /Common/acme.example.com.key\n        }\n    }\n}\n# /var/log/acme stays\n';
  const r = run(src), o = r.files[0].text; assert(!/acme_|acme\.example/.test(o), o); for (const k of ['/Common/cookie', '/Common/fastL4', '_sys_https_redirect', '.crt\n', '.key\n', '/var/log/acme', ':443']) assert(o.includes(k), k);
  X.sanitize([{ name: 'b', text: 'ltm pool /Common/other {\n    monitor /Common/acme_mon\n}\n' }], { sanitizer: r.S }); const to = [...r.S.maps.name.values()]; assert.equal(new Set(to).size, to.length, to.join());
});
t('secrets: PEM blocks, key lines, hashes, iRule variables', () => {
  const pem = ['-----BEGIN RSA PRIV', 'ATE KEY-----\nMIIEow\nIBAAK\n-----END RSA PRIV', 'ATE KEY-----'].join('');
  const o = run(`sys file ssl-key /Common/k {\n    passphrase "x y z"\n}\n${pem}\nltm rule /Common/r {\nwhen HTTP_REQUEST { set api_token {abc123} ; set user_password "hunter2" }\n}\nauth user u {\n    encrypted-password none\n}\n`).files[0].text;
  assert(!/MIIEow|hunter2|abc123|x y z/.test(o)); assert(/-----BEGIN RSA PRIV/.test(o) && /\nREDACTED\n/.test(o)); assert(/encrypted-password none/.test(o), 'none is not a secret');
  const off = run('auth user u {\n    description "Jo Bloggs"\n}\n', { descriptions: false, names: false }).files[0].text; assert(/Jo Bloggs/.test(off));
});
t('not confused by versions, times, Tcl namespaces or file names', () => {
  const src = 'sys software {\n    version 15.1.10.2\n}\n# at 10:30:45 on 2026-01-01\nltm rule /Common/r {\nwhen RULE_INIT { set ::abc 1 }\n}\nltm profile client-ssl /Common/p {\n    cert /Common/default.crt\n}\n', o = run(src).files[0].text;
  for (const s of ['version 15.1.10.2', '10:30:45', 'set ::abc 1', '/Common/default.crt']) assert(o.includes(s), s);
});
t('every sample still gives the same check results', () => {
  for (const s of [...NETS, ...FWS, ...X.LTM.SAMPLES, ...X.SAN_SAMPLES]) { const r = run(s.text), d = X.sameResults(s.text, r.files[0].text); assert.deepEqual(d.diffs, [], s.name); }
});
t('replacement list', () => { const csv = X.mappingCsv(R1.S); assert(csv.startsWith('"kind","original","replacement"')); assert(/"domain","acmebank-demo.com"|"domain","bigip-dc1.acmebank-demo.com"/.test(csv)); });
t('big configs stay quick', () => {
  let s = ''; for (let i = 0; i < 2000; i++) s += `ltm virtual /Common/vs_app${i} {\n    destination /Common/81.${(i >> 8) + 2}.${i & 255}.10:443\n    pool /Common/pool_app${i}\n}\nltm pool /Common/pool_app${i} {\n    members {\n        /Common/10.${i >> 8}.${i & 255}.5:80 {\n            address 10.${i >> 8}.${i & 255}.5\n        }\n    }\n}\n`;
  const a = Date.now(), r = run(s), ms = Date.now() - a; console.log(`     2000 virtual servers in ${ms} ms`); assert(ms < 8000); assert(!/vs_app/.test(r.files[0].text));
});
console.log(`${n} passed`);
