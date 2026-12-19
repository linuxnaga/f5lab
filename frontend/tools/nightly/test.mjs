// npm run test:nightly
import assert from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gzipSync } from 'node:zlib';
import { createRequire } from 'node:module';
import { main } from './nightly.mjs';

const require = createRequire(import.meta.url);
const { script } = require('../fleet-view/build.js');
const { FLEET_SAMPLES } = (0, eval)(`(() => {${script()}\nreturn { FLEET_SAMPLES };})()`);
let n = 0; const t = async (name, f) => { const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nightly-')); try { await f(dir); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } finally { fs.rmSync(dir, { recursive: true }); } };
const DAY = 86400000, t0 = Date.parse('2026-12-19T02:00:00Z');
const text = Object.fromEntries(FLEET_SAMPLES[0].boxes.map(b => [b.name.split('.')[0], b.files[0].text]));
async function run(dir, at, ...args) { const out = []; const code = await main([path.join(dir, 'in'), '--state', path.join(dir, 'state.json'), ...args], s => out.push(s), at); return { code, out: out.join('\n') }; }
const put = (dir, name, body, at = t0) => { fs.mkdirSync(path.join(dir, 'in'), { recursive: true }); const f = path.join(dir, 'in', name); fs.writeFileSync(f, body); fs.utimesSync(f, at / 1000, at / 1000); };
/* A one-file tar, as a UCS is. */
function ucs(body) { const data = Buffer.from(body), h = Buffer.alloc(512); h.write('config/bigip.conf', 0); h.write('0000644\0', 100); h.write(data.length.toString(8).padStart(11, '0') + '\0', 124); h.write('0', 156); h.write('ustar\0', 257); return gzipSync(Buffer.concat([h, data, Buffer.alloc((512 - data.length % 512) % 512 + 1024)])); }

await t('the first run lists everything; the second says nothing is new, a day later', async dir => {
  put(dir, 'legacy-lb.conf', text['legacy-lb'].replace(/^sys file ssl-cert[\s\S]*?^}$/gm, ''));
  const a = await run(dir, t0); assert.equal(a.code, 0); assert(/first run/.test(a.out) && /## Everything open/.test(a.out));
  const b = await run(dir, t0 + DAY, '--cert-days', '0'); assert.equal(b.code, 0); assert(/Nothing is new/.test(b.out), b.out);
  assert.equal((await run(dir, t0 + 2 * DAY, '--cert-days', '0', '--quiet')).out, '');
});
await t('a new error is named and gives exit code 2, once; then it can be fixed', async dir => {
  put(dir, 'web-dc2.conf', text['web-dc2']); await run(dir, t0);
  put(dir, 'web-dc2.conf', text['web-dc2'].replace(/interval 5\n(\s+)recv/, 'interval 50\n$1recv'));
  const b = await run(dir, t0 + DAY); assert.equal(b.code, 2, b.out); assert(/## New\n\n- \*\*Error\*\* web-dc2\.example\.com: .*(interval|timeout)/.test(b.out), b.out);
  assert.equal((await run(dir, t0 + 2 * DAY)).code, 0);
  put(dir, 'web-dc2.conf', text['web-dc2']); const c = await run(dir, t0 + 3 * DAY); assert.equal(c.code, 0); assert(/## Fixed/.test(c.out));
});
await t('archives are read, the newest of one BIG-IP counts, pairs and clashes are found', async dir => {
  put(dir, 'bigip1.ucs', ucs(text.bigip1)); put(dir, 'bigip2.ucs', ucs(text.bigip2)); put(dir, 'legacy-old.ucs', ucs(text['legacy-lb'].replace('15.1.8', '14.1.0')), t0 - 9 * DAY); put(dir, 'legacy-new.ucs', ucs(text['legacy-lb']));
  const a = await run(dir, t0); assert(/^3 BIG-IPs/m.test(a.out), a.out.slice(0, 300)); const s = JSON.parse(fs.readFileSync(path.join(dir, 'state.json')));
  assert.equal(s.boxes.find(b => b.host.startsWith('legacy')).version, '15.1.8'); assert(s.fleet.some(f => /HA pair/.test(f.t))); assert(!JSON.stringify(s).includes('ltm virtual'), 'no config in the state file');
});
await t('a BIG-IP without a file is reported every night until it is forgotten', async dir => {
  put(dir, 'web-dc2.conf', text['web-dc2']); put(dir, 'legacy-lb.conf', text['legacy-lb']); await run(dir, t0); fs.rmSync(path.join(dir, 'in', 'legacy-lb.conf'));
  for (const d of [1, 2]) assert(/No file tonight\n\n- legacy-lb\.example\.com: last seen 2026-12-19/.test((await run(dir, t0 + d * DAY)).out));
  assert(!/No file tonight/.test((await run(dir, t0 + 3 * DAY, '--forget', 'legacy-lb.example.com')).out)); assert(!/No file tonight/.test((await run(dir, t0 + 4 * DAY)).out));
});
await t('certificates, a report file, and what cannot be read', async dir => {
  put(dir, 'legacy-lb.conf', text['legacy-lb']); put(dir, 'broken.ucs', 'not an archive');
  const a = await run(dir, t0, '--report', path.join(dir, 'r.md')); assert.equal(a.code, 1); assert(/broken\.ucs: /.test(a.out)); assert(/shop\.example\.com, expired/.test(a.out)); assert.equal(fs.readFileSync(path.join(dir, 'r.md'), 'utf8'), a.out);
});
await t('wrong use is explained, and a foreign state file is left alone', async dir => {
  const out = []; assert.equal(await main([], s => out.push(s)), 1); assert(/usage/.test(out[0])); assert.equal(await main(['x', '--nope'], s => out.push(s)), 1); assert(/unknown option/.test(out[1]));
  put(dir, 'a.conf', text['web-dc2']); fs.writeFileSync(path.join(dir, 'state.json'), '{"other": 1}'); assert.equal((await run(dir, t0)).code, 1); assert.equal(fs.readFileSync(path.join(dir, 'state.json'), 'utf8'), '{"other": 1}');
  fs.rmSync(path.join(dir, 'state.json')); fs.rmSync(path.join(dir, 'in', 'a.conf')); assert(/No BIG-IP configuration/.test((await run(dir, t0)).out));
});
console.log(`${n} passed`);
