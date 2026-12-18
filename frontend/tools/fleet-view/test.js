// npm run test:fleet
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ buildFleet, groupBoxes, fleetCsv, fleetTickets, fleetMarkdown, FLEET_SAMPLES, LTM, HA })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const now = Date.parse('2026-12-18'), F = X.buildFleet(X.FLEET_SAMPLES[0].boxes, { now }), box = h => F.boxes.find(b => b.host === h);

t('one row per box: host, version, health, next certificate, HA', () => {
  assert.deepEqual(F.boxes.map(b => b.host), ['bigip1.example.com', 'bigip2.example.com', 'web-dc2.example.com', 'legacy-lb.example.com']);
  assert.equal(box('legacy-lb.example.com').version, '15.1.8'); assert(box('legacy-lb.example.com').H.totals.error > 10);
  assert.equal(box('web-dc2.example.com').nextCert.cn, 'www.example.com'); assert.equal(box('web-dc2.example.com').ha.failover, 'ACTIVE', 'live state from the qkview');
  assert.deepEqual(box('bigip1.example.com').ha, { group: 'failover_dg', peers: ['bigip2.example.com'], failover: '', sync: '' });
});
t('across the fleet: the HA pair is checked, a VIP clash, a certificate renewed on one box only, versions', () => {
  assert.deepEqual(F.pairs.map(p => p.hosts), [['bigip1.example.com', 'bigip2.example.com']]); assert(F.pairs[0].errors > 0);
  const T = F.findings.map(f => `${f.sev} ${f.title}`).join('\n');
  for (const re of [/error HA pair bigip1.example.com and bigip2.example.com: \d+ problems/, /warn 10.1.10.100:80 is a virtual server on 3 boxes that are not one HA pair/, /info Certificate www.example.com has different expiry dates on different boxes/, /info 1 box on 15.1.8, older than 17.1.0/]) assert(re.test(T), re);
});
t('an HA pair on its own shares its VIPs without a finding', () => {
  const P = X.buildFleet(X.FLEET_SAMPLES[0].boxes.slice(0, 2), { now });
  assert(P.vips.length > 0); assert(P.vips.every(v => !v.unrelated)); assert(!P.findings.some(f => /virtual server on/.test(f.title)));
});
t('files group into boxes by archive, or by the start of their name', () => {
  const g = X.groupBoxes([{ name: 'bigip.conf (from a.ucs)', text: '' }, { name: 'bigip_base.conf (from a.ucs)', text: '' }, { name: 'bigip.conf (from b.qkview)', text: '' }, { name: 'lb3.conf', text: '' }, { name: 'lb3-show.txt', text: '' }]);
  assert.deepEqual(g.map(b => [b.name, b.files.length]), [['a.ucs', 2], ['b.qkview', 1], ['lb3', 2]]);
  assert.equal(X.buildFleet([{ name: 'logs', files: [{ name: 'ltm', text: 'Dec 17 09:00:00 b notice mcpd[1]: x' }] }]).boxes.length, 0, 'a box with no config is left out');
});
t('two exports of one box are named', () => { const D = X.buildFleet([X.FLEET_SAMPLES[0].boxes[2], { ...X.FLEET_SAMPLES[0].boxes[2], name: 'again.ucs' }], { now }); assert(/2 boxes are called web-dc2.example.com/.test(D.findings.map(f => f.title).join(' '))); });
t('exports: fleet CSV, fleet-wide tickets with one header, Markdown', () => {
  const csv = X.fleetCsv(F).split('\r\n'); assert(csv[0].startsWith('"host","box","version"')); assert.equal(csv.length - 2, 4);
  const tk = X.fleetTickets(F, 'jira').trim().split('\r\n'); assert.equal(tk.filter(l => l.startsWith('"Summary"')).length, 1);
  assert(tk.some(l => l.includes('[legacy-lb.example.com]'))); assert(tk.some(l => l.includes('[web-dc2.example.com]')));
  assert(X.fleetMarkdown(F).startsWith('# Fleet: 4 BIG-IPs'));
});
t('twenty boxes stay quick', () => {
  const many = Array.from({ length: 20 }, (_, i) => ({ name: `b${i}.ucs`, files: [{ name: `bigip.conf (from b${i}.ucs)`, text: X.LTM.SAMPLES[i % 2].text.replace(/^#TMSH-VERSION: .*$/m, `#TMSH-VERSION: 17.1.0\nsys global-settings {\n    hostname b${i}.example.com\n}`) }] }));
  const a = Date.now(); const R = X.buildFleet(many, { now }), ms = Date.now() - a; console.log(`     20 boxes in ${ms} ms`); assert(ms < 8000); assert.equal(R.boxes.length, 20);
});
console.log(`${n} passed`);
