// npm run test:archive  (Node strips the TypeScript types in archive.ts and detect.ts)
// Checks the UCS/qkview reader against archives built two ways (a minimal tar writer here, and the
// system's tar), and the certificate decoder against Node's own X.509 parser.
import assert from 'node:assert';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { parseCert, pemCerts, readTar, unpack, certTmsh } from '../../src/lib/archive.ts';
import { groupFiles } from '../../src/lib/detect.ts';

const here = path.dirname(new URL(import.meta.url).pathname), fx = f => fs.readFileSync(path.join(here, 'fixtures', f), 'utf8');
const require = createRequire(import.meta.url);
let n = 0; const tests = []; const t = (name, f) => tests.push([name, f]);

// A minimal tar writer: ustar headers, the prefix field for long paths, and a GNU long-name record.
function tarOf(files, { gnuLong = false } = {}) {
  const blocks = [];
  const header = (name, size, type = '0', prefix = '') => {
    const h = Buffer.alloc(512);
    h.write(name, 0, 100); h.write('0000644\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(size.toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136); h.write(type, 156);
    h.write('ustar\0', 257); h.write('00', 263); h.write(prefix, 345, 155);
    h.fill(' ', 148, 156); let sum = 0; for (const x of h) sum += x; h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    return h;
  };
  const pad = b => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512)]);
  for (const [name, content] of files) {
    const data = Buffer.isBuffer(content) ? content : Buffer.from(content);
    if (name.length > 100 && gnuLong) { const ln = Buffer.from(name + '\0'); blocks.push(header('././@LongLink', ln.length, 'L'), pad(ln), header(name.slice(0, 100), data.length)); }
    else if (name.length > 100) { const cut = name.lastIndexOf('/', 154); blocks.push(header(name.slice(cut + 1), data.length, '0', name.slice(0, cut))); }
    else blocks.push(header(name, data.length));
    blocks.push(pad(data));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}
const CONF = 'ltm pool /Common/pool_web {\n    members {\n        /Common/10.1.20.11:443 {\n            address 10.1.20.11\n        }\n    }\n}\nltm profile client-ssl /Common/clientssl_www {\n    cert-key-chain {\n        www_0 {\n            cert /Common/www.example.com.crt\n            key /Common/www.example.com.key\n        }\n    }\n    defaults-from /Common/clientssl\n}\nltm virtual /Common/vs_www {\n    destination /Common/10.1.10.100:443\n    ip-protocol tcp\n    pool /Common/pool_web\n    profiles {\n        /Common/clientssl_www {\n            context clientside\n        }\n        /Common/http { }\n        /Common/tcp { }\n    }\n}\n';
const BASE = 'net vlan /Common/external {\n    tag 10\n}\nnet self /Common/self_ext {\n    address 10.1.10.5/24\n    vlan /Common/external\n}\n';
const GTM = 'gtm datacenter /Common/dc1 {\n}\n';
const P1 = 'ltm pool /App1/pool_app {\n    members {\n        /App1/10.4.20.11:80 {\n            address 10.4.20.11\n        }\n    }\n}\n';
const LOG1 = 'Dec 17 09:00:00 bigip1 notice mcpd[1]: 01070638:5: Pool /Common/pool_web member /Common/10.1.20.11:443 monitor status down. [ x ]\nDec 17 09:00:05 bigip1 notice tmm[1]: 01010029:5: Clock advanced by 100 ticks\nDec 17 09:00:06 bigip1 notice tmm[1]: 01010029:5: Clock advanced by 100 ticks\n';
const LOG0 = 'Dec 17 10:00:00 bigip1 notice mcpd[1]: 01070727:5: Pool /Common/pool_web member /Common/10.1.20.11:443 monitor status up. [ x ]\nDec 17 10:00:05 bigip1 notice tmm[1]: 01010029:5: Clock advanced\nDec 17 10:00:06 bigip1 notice tmm[1]: 01010029:5: Clock advanced\n';
const LONG = 'config/filestore/files_d/Common_d/certificate_d/:Common:a-very-long-certificate-name-for-a-partner-integration.example.com.crt_123456_1';
const ucsFiles = () => [
  ['ucs_version', '17.1.0\n'], ['config/bigip.conf', CONF], ['config/bigip_base.conf', BASE], ['config/bigip_gtm.conf', GTM], ['config/partitions/App1/bigip.conf', P1],
  ['config/filestore/files_d/Common_d/certificate_d/:Common:www.example.com.crt_54321_2', fx('rsa2048-san.crt')], [LONG, fx('ec384.crt')],
  ['config/filestore/files_d/Common_d/certificate_d/:Common:ca-bundle.crt_1_1', fx('ec384.crt') + fx('rsa2048-san.crt')],
  ['var/log/ltm.1.gz', zlib.gzipSync(LOG1)], ['var/log/ltm', LOG0], ['var/log/audit', 'not read'],
  ['config/bigip.license', 'Auth vers :         5b\nRegistration Key :  XXXXX-XXXXX-XXXXX-XXXXX-XXXXXXX\nService check date :               20250301\n'],
];

t('accounts come along for the hardening check, their password hashes do not', async () => {
  const u = await unpack(new Uint8Array(zlib.gzipSync(tarOf([...ucsFiles(), ['config/bigip_user.conf', 'auth user admin {\n    description "Admin User"\n    encrypted-password "$6$abc$HASHHASH"\n    partition-access {\n        all-partitions {\n            role admin\n        }\n    }\n    shell bash\n}\n']]))), 'bigip1.ucs');
  const base = u.files.find(f => f.name.startsWith('bigip_base.conf')).text; assert(/auth user admin \{[\s\S]*shell bash/.test(base)); assert(!/HASH|encrypted-password/.test(u.files.map(f => f.text).join('')));
});

t('certificates match Node\'s own X.509 parser', () => {
  for (const f of ['rsa2048-san.crt', 'ec384.crt', 'rsa1024-old.crt']) {
    const pem = fx(f), mine = parseCert(pemCerts(pem)[0]), node = new crypto.X509Certificate(pem), kd = node.publicKey.asymmetricKeyDetails;
    assert.equal(mine.notAfter, Date.parse(node.validTo), f + ' expiry');
    assert.equal(mine.subject, node.subject.split('\n').join(','), f + ' subject');
    assert.equal(mine.issuer, node.issuer.split('\n').join(','), f + ' issuer');
    if (node.publicKey.asymmetricKeyType === 'rsa') { assert.equal(mine.keyType, 'RSA'); assert.equal(mine.keySize, kd.modulusLength, f + ' key size'); }
    else { assert.equal(mine.keyType, 'ECDSA'); assert.equal(mine.curve, kd.namedCurve); }
    assert.equal(mine.sans.join(', '), node.subjectAltName || '', f + ' SANs');
  }
  assert.equal(parseCert(pemCerts(fx('ec384.crt'))[0]).keySize, 384);
  assert.equal(pemCerts(fx('ec384.crt') + fx('rsa1024-old.crt')).length, 2, 'bundles hold several');
});
t('tar: ustar prefix, GNU long names, nested gzip, end of archive', () => {
  for (const gnuLong of [false, true]) {
    const e = readTar(tarOf(ucsFiles(), { gnuLong }));
    assert.equal(e.length, ucsFiles().length); assert(e.some(x => x.path === LONG), 'long path kept');
    assert.equal(new TextDecoder().decode(e.find(x => x.path === 'config/bigip.conf').data), CONF);
  }
  assert.throws(() => readTar(tarOf([['a', 'x'.repeat(2000)]]).subarray(0, 1024)), /cut short/);
});
t('unpacking a UCS: configs, partitions, certificates and logs', async () => {
  const u = await unpack(zlib.gzipSync(tarOf(ucsFiles())), 'bigip1.ucs');
  assert.equal(u.kind, 'UCS');
  assert.deepEqual(u.files.map(f => f.name), ['bigip.conf (from bigip1.ucs)', 'bigip_base.conf (from bigip1.ucs)', 'bigip_gtm.conf (from bigip1.ucs)', 'ltm (from bigip1.ucs)', 'ltm.1 (from bigip1.ucs)']);
  const main = u.files[0].text;
  assert(main.includes('ltm pool /Common/pool_web') && main.includes('ltm pool /App1/pool_app'), 'partition config included');
  assert(main.includes('sys file ssl-cert /Common/www.example.com.crt {'), 'certificate details added');
  assert.equal(u.files.find(f => f.name.startsWith('ltm.1')).text, LOG1, 'rotated log unpacked');
  assert.deepEqual(u.certs.map(c => c.name).sort(), ['/Common/a-very-long-certificate-name-for-a-partner-integration.example.com.crt', '/Common/ca-bundle.crt', '/Common/www.example.com.crt']);
  assert(u.notes.some(x => /3 certificates read/.test(x))); assert(u.notes.some(x => /1 partition config file included/.test(x)));
  // The Start page groups them: base with main for the LTM viewer, logs oldest first.
  const g = groupFiles(u.files), by = Object.fromEntries(g.groups.map(x => [x.tool, x]));
  assert.deepEqual(Object.keys(by).sort(), ['gtm', 'logs', 'ltm']);
  assert.deepEqual(by.logs.files, ['ltm.1 (from bigip1.ucs)', 'ltm (from bigip1.ucs)']); assert.equal(by.ltm.files.length, 2); assert.equal(by.ltm.pair, undefined);
});
t('only the license service check date comes along', async () => {
  const u = await unpack(zlib.gzipSync(tarOf(ucsFiles())), 'box.ucs'), c = u.files.find(f => f.name.startsWith('bigip.conf')).text;
  assert(/# Service check date : 20250301 \(from bigip.license\)/.test(c)); assert(!/Registration Key|XXXXX/.test(u.files.map(f => f.text).join('')));
});
t('the SSL report reads the expiry dates that came from the archive', async () => {
  const u = await unpack(zlib.gzipSync(tarOf(ucsFiles())), 'bigip1.ucs');
  const { script } = require('../ssl-report/build.js'), X = (0, eval)(`(() => { ${script()}\n; return { sslReport, LTM }; })()`);
  const S = X.sslReport(X.LTM.buildModel(u.files[0].text)), www = S.certs.find(c => c.name === '/Common/www.example.com.crt');
  const node = new crypto.X509Certificate(fx('rsa2048-san.crt'));
  assert.equal(www.exp, Date.parse(node.validTo)); assert.deepEqual(www.vss, ['vs:/Common/vs_www']); assert.equal(www.keySize, 2048);
  assert.deepEqual(www.sans, ['www.example.com', 'example.com', '192.0.2.10', '2001:DB8:0:0:0:0:0:1']);
});
t('archives made by the system tar (pax or GNU headers)', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ucs-')), root = path.join(dir, 'root');
  for (const [name, content] of ucsFiles()) { const p = path.join(root, name); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, content); }
  const out = path.join(dir, 'sys.ucs');
  execFileSync('tar', ['-czf', out, '-C', root, '.']);
  const u = await unpack(new Uint8Array(fs.readFileSync(out)), 'sys.ucs');
  fs.rmSync(dir, { recursive: true });
  assert.equal(u.kind, 'UCS'); assert.equal(u.certs.length, 3, 'the long file-store name survives'); assert.equal(u.files.length, 5);
});
t('what cannot be opened says why', async () => {
  await assert.rejects(unpack(new Uint8Array([1, 2, 3, 4]), 'secret.ucs'), /encrypted with a passphrase/);
  await assert.rejects(unpack(new Uint8Array([1, 2, 3, 4]), 'x.tgz'), /not a gzip or tar archive/);
  const u = await unpack(zlib.gzipSync(tarOf([['etc/motd', 'hi']])), 'other.tgz'); assert.equal(u.kind, 'tar'); assert.deepEqual(u.files, []); assert(/No bigip.conf/.test(u.notes[0]));
  const q = await unpack(zlib.gzipSync(tarOf([['qkview_info.json', '{}'], ['config/bigip.conf', CONF]])), 'case123.qkview'); assert.equal(q.kind, 'qkview');
  const show = '----\nLtm::Pool: pool_web\n----\nStatus\n  Availability : available\n  | Ltm::Pool Member: web1:80\n  |   Availability   : offline\n';
  const q2 = await unpack(zlib.gzipSync(tarOf([['qkview_info.json', '{}'], ['config/bigip.conf', CONF], ['shared/commands/tmsh_show_ltm_pool_members.out', show], ['shared/bin/thing', '\0\0Ltm::Pool: x'], ['var/log/ltm', 'Ltm::Pool: not this']])), 'case124.qkview');
  const st = q2.files.find(f => f.name.startsWith('tmsh show output')); assert(st, 'show output found by content'); assert.equal(st.text, show); assert(q2.notes.some(n => /Live state/.test(n)));
});
t('certificate lines round-trip into tmsh the SSL report understands', () => {
  const c = { name: '/Common/x.crt', ...parseCert(pemCerts(fx('ec384.crt'))[0]) }, s = certTmsh(c);
  assert(/expiration-date \d+/.test(s) && /key-type ec-private/.test(s) && /certificate-key-curve-name secp384r1/.test(s) && /subject-alternative-name "DNS:shop.example.com"/.test(s));
});
t('a large archive stays quick', async () => {
  const files = ucsFiles(); for (let i = 0; i < 3000; i++) files.push([`config/filestore/files_d/Common_d/ifile_d/:Common:f${i}_1_1`, 'x'.repeat(2000)]);
  const gz = zlib.gzipSync(tarOf(files)), a = Date.now(), u = await unpack(gz, 'big.ucs'), ms = Date.now() - a;
  console.log(`     ${(gz.length / 1e6).toFixed(1)} MB archive, ${files.length} files in ${ms} ms`); assert(ms < 3000); assert.equal(u.files.length, 5);
});

for (const [name, f] of tests) { try { await f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } }
console.log(`${n} passed`);
