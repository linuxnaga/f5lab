// npm run test:drift
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ buildDrift, objectVersions, driftMarkdown, snapshotDate, DRIFT_SAMPLES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const S = X.DRIFT_SAMPLES[0].snaps, R = X.buildDrift([S[2], S[0], S[1]]);

t('snapshots go in date order, from the file names', () => assert.deepEqual(R.snaps.map(s => s.name), S.map(s => s.name)));
t('dates: newest timestamp in the config wins over the name; names with times; none', () => {
  assert.equal(X.snapshotDate('ltm virtual /Common/v {\n    creation-time 2025-01-02:03:04:05\n    last-modified-time 2025-06-07:08:09:10\n}', 'x_2020-01-01.conf').t, Date.parse('2025-06-07T08:09:10Z'));
  assert.equal(X.snapshotDate('', 'box_20240315-1422.ucs').t, Date.parse('2024-03-15T14:22:00Z')); assert(Number.isNaN(X.snapshotDate('', 'bigip.conf').t));
  const set = X.buildDrift([{ name: 'b', text: S[1].text, t: 2000 }, { name: 'a', text: S[0].text, t: 1000 }]); assert.deepEqual(set.snaps.map(s => s.name), ['a', 'b'], 'dates set on the page win');
});
t('steps: what changed, and the issues each step added', () => {
  assert.deepEqual(R.steps[0].items.map(i => `${i.status} ${i.key}`).sort(), ['added ltm pool /Common/pool_reports', 'changed ltm pool /Common/pool_web']);
  assert(R.steps[0].introduced.some(i => /Node web3 is not in any pool/.test(i.title)));
  assert(R.steps[1].introduced.some(i => /Monitor http_web_health is not used/.test(i.title)));
  assert.deepEqual(R.issueCounts.map(c => c.info), [0, 3, 5]);
});
t('object history and versions', () => {
  const w = R.objects.find(o => o.key === 'ltm pool /Common/pool_web'); assert.deepEqual(w.states, ['same', 'changed', 'changed']); assert.equal(R.objects[0], w, 'most changed first');
  const v = X.objectVersions(w); assert.deepEqual(v.map(x => x.at), [1, 2]);
  assert(v[0].hunks.flatMap(h => h.ops).some(o => o.t === '-' && /web3/.test(v[0].before[o.a])), 'web3 removed in step 1');
  assert(v[1].hunks.flatMap(h => h.ops).some(o => o.t === '+' && /web4/.test(v[1].after[o.b])), 'web4 added in step 2');
  assert.deepEqual(R.objects.find(o => /pool_reports/.test(o.key)).states, ['absent', 'added', 'same']);
});
t('removed and re-added objects', () => {
  const a = 'ltm pool /Common/p { }\nltm pool /Common/q { }\n', b = 'ltm pool /Common/q { }\n', D = X.buildDrift([{ name: '1', text: a, t: 1 }, { name: '2', text: b, t: 2 }, { name: '3', text: a, t: 3 }]);
  assert.deepEqual(D.objects.find(o => o.key === 'ltm pool /Common/p').states, ['same', 'removed', 'added']);
});
t('a recorded snapshot is dated by when it was taken', () => {
  assert.deepEqual(X.snapshotDate('# snapshot taken 2026-12-18T10:05:00Z\nltm virtual /Common/v {\n    last-modified-time 2026-01-01:00:00:00\n}', 'x.conf'), { t: Date.parse('2026-12-18T10:05:00Z'), from: 'snapshot' });
});
t('one snapshot is not enough; Markdown', () => { assert.deepEqual(X.buildDrift([S[0]]).steps, []); const md = X.driftMarkdown(R); assert(md.startsWith('# Configuration drift')); assert(/\| bigip_2026-10-03.conf \| 2026-10-03 00:00 \| 0 \| 0 \| 1 \| 1 \| 0 \| 3 \| 0 \|/.test(md)); });
t('ten snapshots stay quick', () => {
  const many = Array.from({ length: 10 }, (_, i) => ({ name: `s_2026-01-${String(i + 10)}.conf`, text: S[i % 3].text }));
  const a = Date.now(); X.buildDrift(many); const ms = Date.now() - a; console.log(`     10 snapshots in ${ms} ms`); assert(ms < 6000);
});
console.log(`${n} passed`);
