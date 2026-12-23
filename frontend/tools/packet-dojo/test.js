// npm run test:dojo
const assert = require('assert'), fs = require('fs'), path = require('path'), { script, html } = require('./build.js'), { out, read, wrap } = require('../shared/page-build.js');
const { D, PCAP } = new Function(`${script()}\n${wrap('PCAP', [path.join(__dirname, '../pcap-viewer/pcap.js')], 'readCapture')}\nreturn { D: DOJO, PCAP };`)();
let n = 0; const test = (name, f) => { try { f(); n++; } catch (e) { console.log(`FAIL ${name}\n${e.stack}`); process.exitCode = 1; } };
const X = D.EXERCISES, SEEDS = [1, 2, 'day20810', 99];

test('every exercise is complete, and its key is a LabForge scenario', () => {
  const cat = fs.readFileSync(path.join(__dirname, '../../../backend/services/scenario_catalog.py'), 'utf8'); assert.strictEqual(new Set(X.map(x => x.id)).size, X.length);
  for (const x of X) { assert(cat.includes(`"${x.id}"`), x.id); assert([1, 2, 3].includes(x.lv) && x.title && x.ask && x.area && x.yes && x.why && x.fix, x.id); assert.strictEqual(x.no.length, 3, x.id); assert.strictEqual(x.hints.length, 2, x.id); assert.strictEqual(new Set([x.yes, ...x.no.map(c => c[0])]).size, 4, x.id); assert(x.no.every(c => c[1].length > 20), x.id); }
  for (const lv of [1, 2, 3]) assert(X.filter(x => x.lv === lv).length >= 6);
});
test('the trace shown is the capture that is saved', () => {
  for (const x of X) for (const s of SEEDS) {
    const P = D.play(x.id, s), C = PCAP.readCapture(P.bytes()); assert.strictEqual(C.packets.length, P.rows.length, x.id); assert(!C.skipped && !C.cut && !C.notes.length, x.id);
    P.rows.forEach((r, i) => { const p = C.packets[i], w = r.what; assert.deepStrictEqual([`${p.src}:${p.sp}`, `${p.dst}:${p.dp}`], [r.src, r.dst], `${x.id} ${i}`); assert(Math.abs(p.t - (r.t - P.rows[0].t)) < 1e-4); if (p.proto === 'udp') { assert(w.startsWith('DNS')); return; } const f = p.flags; assert.strictEqual(!!(f & 4), /^RST/.test(w), `${x.id} ${i} ${w}`); assert.strictEqual(!!(f & 2), /^SYN/.test(w)); assert.strictEqual(!!(f & 1), /^FIN/.test(w)); assert.strictEqual(p.plen > 0, /^(HTTP|TLS)/.test(w)); if (/^HTTP: GET/.test(w)) assert(String.fromCharCode(...p.data).startsWith(w.slice(6))); if (/^TLS/.test(w)) assert([20, 21, 22, 23].includes(p.data[0])); });
  }
});
test('every trace holds the proof, not only the proof, and names every address', () => { for (const x of X) for (const s of SEEDS) { const P = D.play(x.id, s), k = P.rows.filter(r => r.proof).length; assert(k > 0 && k < P.rows.length / 2, `${x.id}: ${k} of ${P.rows.length}`); assert(P.rows.length < 90, x.id); for (const r of P.rows) for (const a of [r.src, r.dst]) assert(D.host(P, a)[0], a); } });
test('the same seed gives the same trace, another one does not', () => { for (const x of X) { const a = s => JSON.stringify([D.play(x.id, s).rows, D.play(x.id, s).choices]); assert.strictEqual(a(5), a(5)); assert.notStrictEqual(a(5), a(6)); } });
test('the right answer is not always in the same place', () => { const at = new Set(); for (let s = 0; s < 40; s++) at.add(D.play('pool-port', s).choices.findIndex(c => c.ok)); assert.strictEqual(at.size, 4); });
test('nothing before the answer gives it away', () => { for (const x of X) { const P = D.play(x.id, 3); for (const r of P.rows) assert(!JSON.stringify([r.what, r.more]).includes(x.yes)); assert(!`${x.title} ${x.ask} ${x.setup}`.includes(x.yes)); } });
test('details: single line end, letter case, ports', () => {
  const m = D.play('monitor-send', 1).rows.find(r => r.proof).more; assert(m.endsWith('Connection: close\\r\\n') && !m.endsWith('\\r\\n\n\\r\\n')); const g = D.play('monitor-send', 1).rows.find(r => /admin/.test(D.host(D.play('monitor-send', 1), r.src)[0]) && /GET/.test(r.what)).more; assert(g.endsWith('\\r\\n\n\\r\\n'));
  const c = D.play('cookie-persistence', 1), sid = c.rows.filter(r => /Cookie: SID/.test(r.more)).map(r => D.host(c, r.dst)[0]); assert(sid.includes('shop1') && sid.includes('shop2'));
  for (const s of SEEDS) { const a = D.play('afm-small-mask', s); for (const r of a.rows.filter(q => q.what === 'SYN' && /^office/.test(D.host(a, q.src)[0]))) { const hi = +r.src.split(':')[0].split('.')[3] > 127; assert.strictEqual(a.rows.some(q => q.dst === r.src), !hi); } }
});
test('points: cause, packet, hints', () => {
  const go = (id, f) => { const P = D.play(id, 1); f(P); return D.answer(P); }, right = P => { P.pick = P.choices.findIndex(c => c.ok); P.row = P.rows.findIndex(r => r.proof); };
  assert.deepStrictEqual(go('pool-port', right), { ok: true, found: true, pts: 100, max: 100 }); assert.strictEqual(go('irule-tcl', P => { right(P); P.hints = 2; }).pts, 195); assert.strictEqual(go('asym-routing', P => { right(P); P.row = P.rows.findIndex(r => !r.proof); }).pts, 140); assert.strictEqual(go('asym-routing', P => { right(P); P.pick = P.choices.findIndex(c => !c.ok); }).pts, 0); assert.strictEqual(go('pool-port', () => {}), null);
  const P = D.play('pool-port', 1); P.pick = P.choices.findIndex(c => !c.ok); P.row = 0; D.answer(P); right(P); assert.strictEqual(D.answer(P).pts, 0);
});
test('the day: one of each level, all of them before one comes back', () => {
  for (let d = 20800; d < 20810; d++) assert.deepStrictEqual(D.daily(d).map(i => D.byId(i).lv), [1, 2, 3]); for (const [k, lv] of [1, 2, 3].entries()) { const m = X.filter(x => x.lv === lv).length, a = Math.ceil(20800 / m) * m; assert.strictEqual(new Set(Array.from({ length: m }, (_, i) => D.daily(a + i)[k])).size, m); }
  assert.strictEqual(D.dayText(D.dayNo(new Date(2026, 11, 23, 23, 59))), '2026-12-23');
});
const day = (d, ok = true) => D.daily(d).map(id => ({ id, day: d, daily: true, ok, found: ok, pts: ok ? 50 : 0 }));
test('the streak counts whole days, and today may still be open', () => { const L = [...day(100), ...day(101), ...day(103), ...day(104, false), ...day(105).slice(0, 2)]; assert.deepStrictEqual([D.streak(L, 105), D.streak(L, 106), D.streak([], 1)], [{ now: 2, best: 2 }, { now: 0, best: 2 }, { now: 0, best: 0 }]); });
test('the level goes up after two right ones and down after a wrong one', () => { const e = (id, ok) => ({ id, ok, day: 1, daily: false, found: ok, pts: 1 }), a = e('pool-port', true), b = e('asym-routing', true), c = e('irule-tcl', false); assert.deepStrictEqual([D.level([]), D.level([a]), D.level([a, a]), D.level([a, a, b, b]), D.level([a, a, c]), D.level([a, a, e('asym-routing', false)])], [1, 1, 2, 3, 2, 1]); assert.strictEqual(D.byId(D.next([a, a], () => 0.5)).lv, 2); });
test('practice brings what was not seen, then what went wrong', () => { const L = X.filter(x => x.lv === 1), log = L.slice(1).map((x, i) => ({ id: x.id, ok: i % 2 === 0, day: 1, daily: false, found: false, pts: 0 })); const at = D.level(log); assert.strictEqual(at, 1); assert.strictEqual(D.next(log), L[0].id); const all = [{ ...log[0], id: L[0].id, ok: true }, ...log]; if (D.level(all) === 1) assert.strictEqual(all.find(e => e.id === D.next(all)).ok, false); });
test('a stored score is rebuilt field by field', () => {
  const bad = { log: [null, 5, { id: '<img>', day: 1 }, { id: 'pool-port', day: -1 }, { id: 'toString', day: 1 }, { id: 'pool-port', day: 3, daily: 'x', ok: true, found: 1, pts: 1e9, x: '<b>' }, { id: 'pool-port', day: 3, daily: true, ok: false, pts: 90 }] };
  assert.deepStrictEqual(D.cleanLog(bad), [{ id: 'pool-port', day: 3, daily: false, ok: true, found: false, pts: 0 }, { id: 'pool-port', day: 3, daily: true, ok: false, found: false, pts: 0 }]); for (const v of [null, 5, [], {}, { log: 'x' }]) assert.deepStrictEqual(D.cleanLog(v), []);
});
test('the report', () => { const t = D.markdown(day(100), 100); assert(/150 points, 3 of 3 right/.test(t) && /Daily streak: 1/.test(t)); });
test('the built page is up to date', () => assert.strictEqual(read(out('packet-dojo.html')), html(), 'run npm run build:dojo'));
console.log(`${n} passed`);
