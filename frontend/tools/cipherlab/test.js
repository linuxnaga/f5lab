// npm run test:cipherlab
const assert = require('assert'), fs = require('fs'), { script, html } = require('./build.js'), { out } = require('../shared/page-build.js');
const { M, LTM, SSL, SAMPLES } = new Function(`${script()}\nreturn { M: CIPHER, LTM, SSL, SAMPLES: CIPHER_SAMPLES };`)();
let n = 0; const test = (name, f) => { try { f(); n++; } catch (e) { console.log(`FAIL ${name}\n${e.stack}`); process.exitCode = 1; } };
const who = s => M.clients.find(c => `${c.name} ${c.os}`.trim() === s) || assert.fail(s), names = l => [...new Set(l.map(e => e.s.name))];
const srv = (str, o = {}) => ({ ...M.expand(str, o.v || [15, 1]), opts: o.opts || [], certs: new Set(o.certs || ['RSA']), group: !!o.group, curves: o.curves });
const open = t => { const m = LTM.buildModel(t), v = /^#TMSH-VERSION:\s*(\d+)\.(\d+)/m.exec(t); return { m, P: M.readProfiles(m, SSL.sslReport(m), v && [+v[1], +v[2], 0]) }; };

// Real "tmm --clientciphers" output from community.f5.com, one test per listing. DTLS is left out: it is not simulated.
for (const L of JSON.parse(fs.readFileSync(`${__dirname}/listings.json`, 'utf8')))
  test(`topic ${L.topic}, BIG-IP ${L.v.join('.')}: ${L.string.slice(0, 60)}`, () => {
    const real = L.rows.split(' ').filter(r => !r.endsWith('DTLS1')), got = M.expand(L.string, L.v).list.filter(e => e.p !== 'DTLS1' && (!L.grep || e.s.name.includes(L.grep))).map(e => `${e.s.id}/${e.p}`);
    assert.deepStrictEqual([...got].sort(), [...real].sort()); if (L.order) assert.deepStrictEqual([...new Set(got.map(x => x.split('/')[0]))], [...new Set(real.map(x => x.split('/')[0]))]);
  });
test('a word BIG-IP does not know matches nothing, and is named', () => { const x = M.expand('AESGCM:ECDHE+AES-GCM:toString', [15, 1]); assert.deepStrictEqual(x.unknown, ['AESGCM', 'toString']); assert.strictEqual(x.list.length, 2); });
test('a pasted listing is read with and without the METHOD column', () => {
  const t = "tmm --clientciphers 'DEFAULT:!DHE' | head\n       ID  SUITE                            BITS PROT    METHOD  CIPHER  MAC     KEYX\n 0: 49200  ECDHE-RSA-AES256-GCM-SHA384      256  TLS1.2  Native  AES-GCM  SHA384  ECDHE_RSA\n 1:    47  AES128-SHA                       128  TLS1    AES  SHA  RSA\n 2: 59999  NEW-ONE                          128  TLS1.2  AES  SHA  RSA\n";
  const l = M.readListing(t); assert.deepStrictEqual([l.list.map(e => e.s.name + e.p), l.string, l.strange], [['ECDHE-RSA-AES256-GCM-SHA384TLS1.2', 'AES128-SHATLS1'], 'DEFAULT:!DHE', 1]);
  assert.deepStrictEqual(names(M.expand('DEFAULT:!DHE:!RSA', [15, 1], l).list), ['ECDHE-RSA-AES256-GCM-SHA384'], 'the rest of the string applies to it'); assert(names(M.expand('DEFAULT', [15, 1], l).list).length > 5, 'another string is not that listing');
});

test('the newest version both speak, then the first cipher BIG-IP prefers', () => { const r = M.handshake(srv('DEFAULT', { opts: ['no-tlsv1.3'] }), who('Chrome 80 Win 10')); assert.deepStrictEqual([r.p, r.s.name], ['TLS1.2', 'ECDHE-RSA-AES128-GCM-SHA256']); });
test('TLS 1.3 needs a cipher group', () => { const c = who('Chrome 80 Win 10'); assert.strictEqual(M.handshake(srv('DEFAULT'), c).p, 'TLS1.2'); assert.strictEqual(M.handshake(srv('DEFAULT', { group: true }), c).p, 'TLS1.3'); assert.strictEqual(M.handshake(srv('DEFAULT', { group: true, opts: ['no-tlsv1.3'] }), c).p, 'TLS1.2'); });
test('without TLS 1.0 and 1.1 the old clients fail, with the reason', () => {
  const S = srv('DEFAULT', { opts: ['no-tlsv1', 'no-tlsv1.1', 'no-tlsv1.3'] }), f = M.clients.filter(c => !M.handshake(S, c).ok).map(c => c.name);
  assert.deepStrictEqual(f, ['Internet Explorer 6', 'Internet Explorer 8', 'Internet Explorer 8', 'Safari 5.1.9', 'Safari 6.0.4', 'Android 2.3.7', 'Android 4.3', 'Java 6u45', 'Java 7u25', 'OpenSSL 0.9.8y']);
  assert.match(M.handshake(S, who('Java 7u25')).why, /speaks SSL 3 to TLS 1\.0; the profile accepts TLS 1\.2\./);
});
test('the certificate decides which ciphers work', () => { const c = who('Android 6.0'); assert.match(M.handshake(srv('ECDHE_ECDSA+AES-GCM'), c).why, /None of the profile's ciphers works with its RSA certificate/); assert.match(M.handshake(srv('ECDHE_ECDSA+AES-GCM:CAMELLIA'), c).why, /no cipher that works with the profile's RSA certificate/); assert(M.handshake(srv('ECDHE_ECDSA+AES-GCM', { certs: ['ECDSA'] }), c).ok); });
test('an elliptic curve has to be shared too', () => { const c = who('Internet Explorer 11 Win 10'); assert.match(M.handshake(srv('ECDHE+AES-GCM', { curves: [29] }), c).why, /no elliptic curve/); assert.strictEqual(M.handshake(srv('ECDHE+AES-GCM:RSA', { curves: [29] }), c).s.kx, 'RSA'); });
test('weak connections are named', () => { assert.deepStrictEqual(M.weak(M.handshake(srv('3DES'), who('Internet Explorer 8 XP'))), ['TLS 1.0', '3DES', 'no forward secrecy']); });

test('profiles: defaults, inheritance, cipher groups and key types', () => {
  const { P } = open(SAMPLES[0].text), by = k => P.find(p => p.name.endsWith(k)); assert.deepStrictEqual([by('partners').ciphers, by('api').group, [...by('api').certs]], ['DEFAULT:!DHE:3DES', '/Common/group_modern', ['ECDSA']]);
  const q = open('ltm profile client-ssl /Common/a {\n    ciphers ECDHE\n    options { no-tlsv1 }\n}\nltm profile client-ssl /Common/b {\n    defaults-from /Common/a\n}\nltm profile client-ssl /Common/c {\n    defaults-from /Common/clientssl\n}\n').P;
  assert.deepStrictEqual(q.map(p => [p.ciphers, p.opts.join(' ')]), [['ECDHE', 'no-tlsv1'], ['ECDHE', 'no-tlsv1'], ['DEFAULT', 'dont-insert-empty-fragments no-tlsv1.3']]); assert(q[2].guess);
});
test('groups: allow, require, exclude, and a group that is not there', () => {
  const m = LTM.buildModel('ltm cipher rule /Common/r1 {\n    cipher ECDHE:RSA\n    dh-groups P256:P384\n}\nltm cipher rule /Common/r2 {\n    cipher AES-GCM\n}\nltm cipher rule /Common/r3 {\n    cipher RSA\n}\nltm cipher group /Common/g {\n    allow {\n        /Common/r1 { }\n    }\n    exclude {\n        /Common/r3 { }\n    }\n    require {\n        /Common/r2 { }\n    }\n}\n');
  const x = M.expandGroup(m, '/Common/g', [15, 1]); assert.deepStrictEqual(names(x.list), ['ECDHE-RSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES256-GCM-SHA384']); assert.deepStrictEqual(x.curves, [23, 24]);
  assert(M.expandGroup(m, '/Common/none', [15, 1]).missing); assert(M.expandGroup(m, 'f5-default', [15, 1]).list.length > 20);
});
test('the preview is what the commands do', () => {
  const { m, P } = open(SAMPLES[0].text), p = P.find(x => x.name.endsWith('portal')), X = M.plan(m, p, { drop: ['TLS1', 'TLS1.1'], cuts: ['nocbc', 'norsa'] }), cmd = X.cmd.join('\n'), str = /ciphers '([^']+)'/.exec(cmd)[1], opts = /options \{ ([^}]+) \}/.exec(cmd)[1].split(' ');
  assert.strictEqual(X.cmd.length, 1); assert.deepStrictEqual(opts, ['dont-insert-empty-fragments', 'no-tlsv1.3', 'no-tlsv1', 'no-tlsv1.1']); assert.deepStrictEqual(M.expand(str, [16, 1]).list, X.after.list);
  assert(M.offered(X.after).every(e => /GCM|CHACHA/.test(e.s.name) && e.s.kx !== 'RSA')); assert.match(X.back[0], /ciphers 'DEFAULT' options \{ dont-insert-empty-fragments no-tlsv1\.3 \}/);
});
test('turning on TLS 1.3 makes a cipher group, and only from 14.1', () => {
  const { m, P } = open(SAMPLES[0].text), p = P.find(x => x.name.endsWith('partners')), X = M.plan(m, p, { drop: [], add13: true }); assert.match(X.cmd.join('\n'), /create ltm cipher rule .*\n.*create ltm cipher group .*\n.*cipher-group .* ciphers none options \{ dont-insert-empty-fragments \}/);
  assert.strictEqual(M.handshake(X.after, who('Chrome 80 Win 10')).p, 'TLS1.3'); assert.match(X.back[0], /cipher-group none ciphers 'DEFAULT:!DHE:3DES'/);
  const old = M.plan(m, { ...p, version: [13, 1, 0] }, { drop: [], add13: true }); assert.match(old.notes.join(), /needs BIG-IP 14\.1/); assert.strictEqual(old.cmd.length, 0);
});
test('a profile with a cipher group gets a rule in the exclude list', () => { const { m, P } = open(SAMPLES[0].text), X = M.plan(m, P.find(x => x.name.endsWith('api')), { drop: ['TLS1.2'], cuts: ['norsa'] }); assert.match(X.cmd.join('\n'), /exclude add/); assert.deepStrictEqual(M.versions(X.after), ['TLS1.3']); });
test('a new cipher string takes only what a cipher string can hold', () => { const { m, P } = open(SAMPLES[0].text), X = M.plan(m, P[0], { string: "ECDHE'; run util bash -c x #" }); assert(!/[;#]/.test(X.cmd.join('')) && !/ECDHE'/.test(X.cmd.join('')), X.cmd.join()); });
test('counters per version', () => { assert.deepStrictEqual(M.readStats('----\nLtm::ClientSSL Profile: ssl_x\n----\nProtocol\n  SSL Protocol Version 2   0\n  TLS Protocol Version 1   28\n  TLS Protocol Version 1.1   58\n  TLS Protocol Version 1.2   1.2M\n'), [{ name: 'ssl_x', counts: { TLS1: 28, 'TLS1.1': 58, 'TLS1.2': 1200000 } }]); });
test('a client of your own, by name and by id', () => { const { client, bad } = M.makeClient('Till', 'ECDHE-RSA-AES128-SHA:AES128-SHA:NOT-A-CIPHER\n0xC0,0x30 - ECDHE-RSA-AES256-GCM-SHA384 TLSv1.2 Kx=ECDH', 'TLS1.2', 'TLS1'); assert.deepStrictEqual([client.suites, bad, client.lo, client.hi], [[49171, 47, 49200], ['NOT-A-CIPHER'], 'TLS1', 'TLS1']); });
test('long hostile input is read quickly', () => { const t = Date.now(); M.expand('+'.repeat(1e5) + ':A'.repeat(5e4), [15, 1]); M.readListing(`${' '.repeat(2e5)}\n1: 2 ${'A'.repeat(2e5)}`); M.makeClient('x', 'a-'.repeat(1e5), 'TLS1', 'TLS1.2'); M.readStats(`Ltm::ClientSSL Profile: x\n${'TLS Protocol Version '.repeat(2e4)}`); assert(Date.now() - t < 1500, `${Date.now() - t} ms`); });
test('the page is built from these sources and stays offline', () => { const h = fs.readFileSync(out('cipherlab.html'), 'utf8'); assert.strictEqual(h, html()); assert.match(h, /connect-src 'none'/); });
console.log(`${n} passed`);
