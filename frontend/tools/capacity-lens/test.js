// npm run test:capacity
const assert = require('assert'), fs = require('fs'), { script, html } = require('./build.js'), { out } = require('../shared/page-build.js'), { execFileSync } = require('child_process');
const { M, L, SAMPLES } = new Function(`${script()}\nreturn { M: CAP, L: LTM, SAMPLES: CAP_SAMPLES };`)();
let n = 0; const test = (name, f) => { try { f(); n++; } catch (e) { console.log(`FAIL ${name}\n${e.stack}`); process.exitCode = 1; } };
const T0 = Date.UTC(2026, 11, 1), iso = t => new Date(t).toISOString().slice(0, 19) + 'Z', pts = (k, f, step = 1) => Array.from({ length: k }, (_, i) => ({ t: T0 + i * step * M.DAY, y: f(i * step) }));
const snap = (t, body, host = 'h1') => `### CAPACITY ${iso(t)} ${host}\n${body}`, vs = (name, cur, more = '') => `Ltm::Virtual Server: ${name}\n  Current Connections   ${cur}   0   -\n${more}`;
const go = (text, conf, o) => { const R = M.readSnapshots(text); return M.analyze(R, conf ? L.buildModel(conf) : null, o); }, S = go(SAMPLES[0].text, SAMPLES[0].conf, { mbps: 1000 }), item = (A, t) => A.items.find(i => i.title.includes(t)) || assert.fail(t);

test('numbers as tmsh shortens them', () => { assert.deepStrictEqual([M.readNum('45.1K'), M.readNum('599'), M.readNum('3.2G').v, M.readNum('x')], [{ v: 45100, e: 50 }, { v: 599, e: 0 }, 3.2e9, null]); });
test('times: the marker with its offset, and the output of date', () => {
  const a = M.readTime('### CAPACITY 2026-12-01T09:00:00+0100 bigip.example.com'); assert.deepStrictEqual([a.t, a.wall, a.host], [Date.UTC(2026, 11, 1, 8), Date.UTC(2026, 11, 1, 9), 'bigip.example.com']);
  for (const d of ['Tue Dec  1 21:05:09 UTC 2026', 'Tue Dec 1 09:05:09 PM CET 2026', 'Tue 01 Dec 2026 09:05:09 PM UTC']) assert.strictEqual(M.readTime(d).t, Date.UTC(2026, 11, 1, 21, 5, 9), d); assert.strictEqual(M.readTime('Tue nothing here'), null);
});
test('show sys performance all-stats, as posted from a real box', () => {
  const s = [...M.readSnapshots(`Mon Nov  7 14:00:00 PST 2016\nSys::Performance System\n-----\nMemory Used(%)       Current  Average  Max(since 11/06/16 12:37:17)\n-----\nTMM Memory Used           11       11                            11\nSys::Performance Connections\n---\nActive Connections           Current  Average  Max(since 11/06/16 12:37:17)\n---\nConnections                    45.1K    43.2K                         49.4K\nSys::Performance Throughput\nThroughput(bits)(bits/sec)     Current  Average  Max(since 11/06/16 12:37:17)\nIn                              659.1M   638.1M                        828.2M`).boxes.values()][0][0];
  assert.deepStrictEqual([...s.perf.keys()], ['Memory Used(%)|TMM Memory Used', 'Active Connections|Connections', 'Throughput(bits)(bits/sec)|In']); assert.deepStrictEqual([s.perf.get('Active Connections|Connections').now, s.perf.get('Throughput(bits)(bits/sec)|In').max], [45100, 828.2e6]);
});
test('the highest value since a recent time counts, one since long ago does not', () => {
  const p = (t, since) => snap(t, `Sys::Performance Connections\nActive Connections     Current  Average  Max(since ${since})\nConnections      100   90   500\n`); assert.strictEqual(item(go(p(T0, '11/30/26 21:00:00')), 'Active').F.peak, 500); assert.strictEqual(item(go(p(T0, '10/01/26 21:00:00')), 'Active').F.peak, 100);
});
test('nested member blocks, and partitions from the script', () => {
  const s = [...M.readSnapshots(snap(T0, '### PARTITION Shop\nLtm::Pool: p1\n  Current Connections  9\n| Ltm::Pool Member: web1:80\n|   Current Connections  5\nLtm::Pool Member: p2 10.0.0.1:80\n  Current Connections  7\nLtm::Virtual Server: v\n  Current Connections  3  0  -')).boxes.values()][0][0];
  assert.deepStrictEqual([[...s.members].map(([k, v]) => [k, v.cur.v]), [...s.vs.keys()]], [[['/Shop/p1|web1:80', 5], ['/Shop/p2|10.0.0.1:80', 7]], ['/Shop/v']]);
});
test('a straight line gives its date', () => { const F = M.forecast(pts(20, d => 100 + 10 * d), 400); assert.strictEqual(F.kind, 'date'); assert.strictEqual(M.day(F.mid), '31 Dec 2026'); });
test('one wild point does not move the trend', () => { const a = M.trend(pts(20, d => 100 + 10 * d)), b = M.trend(pts(20, d => d === 9 ? 5000 : 100 + 10 * d)); assert(Math.abs(a.slope - b.slope) < 0.5); });
test('the range covers the true date in at least 85 of 100 noisy series', () => {
  let s = 1, ok = 0; const r = () => (s = s * 16807 % 2147483647) / 2147483647; for (let k = 0; k < 100; k++) { const T = M.trend(pts(21, d => 1000 + 20 * d + (r() + r() + r() - 1.5) * 200)); if (T.lo <= 20 && T.hi >= 20) ok++; } assert(ok >= 85, String(ok));
});
test('it names no date without enough data, without growth, or too far ahead', () => {
  assert.strictEqual(M.forecast(pts(4, d => 10 * d + 1), 100).kind, 'few'); assert.strictEqual(M.forecast(pts(9, d => 10 * d + 1, 0.25), 100).kind, 'few'); assert.strictEqual(M.forecast(pts(20, d => 100 + (d % 2)), 1000).kind, 'flat'); assert.strictEqual(M.forecast(pts(20, d => 100 + d), 1000).kind, 'beyond'); assert.strictEqual(M.forecast(pts(20, d => 100 - d), 1000).kind, 'down'); assert.strictEqual(M.forecast(pts(20, d => d === 3 ? 100 : 50), 100).kind, 'reached');
});
test('daily shape: only the highest value of each day is used, and a day just begun is left out', () => { const p = Array.from({ length: 6 * 10 + 1 }, (_, i) => ({ t: T0 + i * M.DAY / 6, y: i % 6 === 3 ? 100 + i / 6 : 5 })), k = M.peaks(p); assert.deepStrictEqual([k.daily, k.pts.length, Math.min(...k.pts.map(x => x.y)) > 99], [true, 10, true]); });

test('the sample: what is reached, what comes first, what is steady', () => {
  assert.deepStrictEqual(S.items.slice(0, 4).map(i => [i.title, i.F.kind]), [['Pool member old1:7001 in pool_old', 'reached'], ['Virtual server vs_shop', 'date'], ['SNAT ports towards 10.20.1.21:8443', 'date'], ['Throughput', 'date']]);
  const shop = item(S, 'vs_shop').F; assert(shop.early <= Date.UTC(2027, 0, 6) && shop.late >= Date.UTC(2027, 0, 6)); assert.strictEqual(item(S, 'vs_intranet').F.kind, 'flat'); assert(!S.items.some(i => i.title.startsWith('SNAT address'))); assert(go(SAMPLES[1].text, SAMPLES[1].conf).items.every(i => i.F.kind === 'few'));
});
test('SNAT ports: per server, over all pools and all addresses', () => {
  const conf = `ltm pool /Common/a { members { /Common/s:80 { address 10.0.0.1 } } }\nltm pool /Common/b { members { /Common/s:80 { address 10.0.0.1 } } }\nltm snatpool /Common/sp { members { /Common/10.0.0.8 /Common/10.0.0.9 } }\nltm virtual /Common/v1 { destination /Common/192.0.2.1:80 pool /Common/a source-address-translation { pool /Common/sp type snat } }\nltm virtual /Common/v2 { destination /Common/192.0.2.2:80 pool /Common/b source-address-translation { pool /Common/sp type snat } }`;
  const t = snap(T0, 'Ltm::Pool: a\n| Ltm::Pool Member: s:80\n| Current Connections 100\nLtm::Pool: b\n| Ltm::Pool Member: s:80\n| Current Connections 50\n'), i = item(go(t, conf), 'SNAT ports towards 10.0.0.1:80'); assert.deepStrictEqual([i.F.peak, i.limit, i.addrs], [150, 2 * 64512, ['10.0.0.8', '10.0.0.9']]);
  assert(!go(t, conf.replace('source-address-translation { pool /Common/sp type snat } }\nltm', '}\nltm')).items.some(i => i.kind === 'snat'), 'a virtual server without SNAT uses the client ports, so nothing is claimed');
});
test('an address in two SNAT pools is pointed out', () => { const A = go(snap(T0, vs('v', 1)), 'ltm snatpool /Common/x { members { /Common/10.0.0.8 } }\nltm snatpool /Common/y { members { /Common/10.0.0.8 } }'); assert(A.notes.some(x => /10\.0\.0\.8 is in more than one SNAT pool/.test(x))); });
test('counters: rates, a reset, and shortened numbers', () => {
  const t = [[1e6, 0], [1e6 + 36e5, 1], [5, 2], [5 + 72e5, 3]].map(([b, h]) => snap(T0 + h * 36e5, vs('v', 1, `  Bits In   ${b}  0  -\n`))).join('\n'), A = go(t); assert.strictEqual(Math.round(A.growth[0].rate.peak), 2000); assert(A.notes.some(x => /went back 1 time/.test(x)));
  assert(go([['1.2G', 0], ['1.2G', 1]].map(([b, h]) => snap(T0 + h * 36e5, vs('v', 1, `  Bits In   ${b}  0  -\n`))).join('\n')).notes.some(x => /Add "raw"/.test(x)));
});
test('standby snapshots and two boxes stay apart', () => { const t = snap(T0, 'CM::Failover Status\nStatus  STANDBY\n' + vs('v', 0)) + snap(T0 + 1e6, vs('v', 9)) + snap(T0, vs('v', 4), 'h2'), A = go(t); assert.deepStrictEqual(A.growth.map(g => [g.host, g.conns.peak]).sort(), [['h1', 9], ['h2', 4]]); assert(A.notes.some(x => /1 snapshot on h1 was taken while the box was standby/.test(x))); });
test('names that are object properties, long lines and junk do no harm', () => { const t = snap(T0, vs('__proto__', 3) + vs('constructor', 4) + 'x'.repeat(1e6) + '\n' + '| '.repeat(5e4)), s = Date.now(), A = go(t); assert.strictEqual(A.growth.length, 2); assert(Date.now() - s < 1000); });
test('CSV cells cannot start a formula', () => { const A = go(snap(T0, vs('=cmd()', 3)), 'ltm virtual /Common/=cmd() { connection-limit 5 destination /Common/192.0.2.1:80 }'); assert(!/(^|,)[=+@]/m.test(M.csv(A))); });
test('the script is valid shell and only reads', () => { execFileSync('bash', ['-n'], { input: M.COLLECT }); const c = [...M.COLLECT.matchAll(/^[^#\n]*\btmsh\b[^\n]*/gm)].map(x => x[0]); assert(c.length === 6 && c.every(x => /tmsh -q (show|list auth partition|-c "cd \/\$p; show)/.test(x))); });
test('the built page is up to date', () => assert.strictEqual(fs.readFileSync(out('capacity-lens.html'), 'utf8'), html(), 'run npm run build:capacity'));
console.log(`${n} passed`);
