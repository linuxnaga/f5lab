// npm run test:fleet
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ buildFleet, groupBoxes, fleetCsv, fleetTickets, fleetMarkdown, fleetRenewals, renewalsCsv, fleetSummary, compareFleet, FLEET_SAMPLES, LTM, HA })');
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
t('settings that differ: same name, different contents, as a diff against the reference', () => {
  assert.deepEqual(F.differ.map(d => [d.group, d.name]), [['iRules', '/Common/irule_block_clients'], ['Monitors', '/Common/http_web_health']]);
  const r = F.differ[0]; assert.deepEqual(r.variants.map(v => v.hosts), [['web-dc2.example.com'], ['legacy-lb.example.com']], 'on a tie the healthier box is the reference');
  const ops = r.variants[1].hunks.flatMap(h => h.ops);
  assert(ops.some(o => o.t === '+' && r.variants[1].lines[o.b].trim() === 'reject')); assert(ops.some(o => o.t === '-' && /HTTP::respond 403/.test(r.variants[0].lines[o.a])));
  const T = F.findings.map(f => `${f.sev} ${f.title}`).join('\n'); assert(/warn 1 iRule differs between boxes/.test(T)); assert(/info 1 monitor differs between boxes/.test(T));
  const pair = X.buildFleet(X.FLEET_SAMPLES[0].boxes.slice(0, 2), { now }); assert.equal(pair.differ.length, 0, 'virtual servers and pools are left out');
  const same = X.FLEET_SAMPLES[0].boxes[2], one = X.buildFleet([same, { name: 'copy.ucs', files: same.files.map(f => ({ ...f, text: f.text.replace(/hostname web-dc2/, 'hostname copy').replace(/\n    interval 5\n/g, '\n    interval   5\n') })) }], { now });
  assert.equal(one.differ.length, 0, 'layout is not a difference');
});
t('certificate renewals for the fleet: each certificate once, HA pairs planned on one unit', () => {
  const R = X.fleetRenewals(F, { days: 60, now });
  assert.deepEqual(R.items.map(c => [c.cn, c.uses.map(u => u.host)]), [['shop.example.com', ['legacy-lb.example.com']], ['api.example.com', ['legacy-lb.example.com']]]);
  assert(/# legacy-lb.example.com \(legacy-lb.ucs\)/.test(R.runbook)); assert(/tmsh create sys crypto key \/Common\/shop.example.com-202612\.key/.test(R.runbook));
  assert.equal(X.fleetRenewals(F, { days: 0, now }).items.map(c => c.cn).join(), 'shop.example.com', 'expired only');
  assert(X.renewalsCsv(R).startsWith('"certificate","host","box"'));
  // An HA pair whose units share a certificate: listed on both, scripts for one.
  const cert = '\nsys file ssl-cert /Common/pair.crt {\n    expiration-date ' + Math.round((now + 10 * 86400000) / 1000) + '\n    subject "CN=pair.example.com"\n}\nltm profile client-ssl /Common/cs_pair {\n    cert /Common/pair.crt\n    key /Common/pair.key\n}\n';
  const P = X.buildFleet(X.FLEET_SAMPLES[0].boxes.slice(0, 2).map(b => ({ ...b, files: [{ ...b.files[0], text: b.files[0].text + cert }] })), { now }), PR = X.fleetRenewals(P, { days: 60, now });
  assert.equal(PR.items[0].uses.length, 2); assert.equal(PR.boxes, 1); assert.equal(PR.items[0].uses.filter(u => u.pairedWith).length, 1);
  assert(/HA pair with bigip2.example.com: run on the active unit/.test(PR.runbook));
});
t('a saved fleet keeps a summary, not the configs, and comparing shows what changed', () => {
  const S = X.fleetSummary(F, now - 30 * 86400000), json = JSON.stringify(S);
  assert(!json.includes('ltm virtual') && !json.includes('HTTP::respond'), 'no config text'); assert(json.length < 20000);
  assert.equal(X.compareFleet(S, X.buildFleet(X.FLEET_SAMPLES[0].boxes, { now: now + 86400000 })).changed, 0, 'a day later, day counts in titles are not changes');
  // Later: the old box is upgraded and its expired certificate renewed, one box is gone, a new one is added.
  const l = X.FLEET_SAMPLES[0].boxes, legacy = l[3].files[0].text.replace('#TMSH-VERSION: 15.1.8', '#TMSH-VERSION: 17.1.0').replace(/(sys file ssl-cert \/Common\/shop\.example\.com\.crt \{[^}]*?expiration-date )\d+/, `$1${Math.round((now + 400 * 86400000) / 1000)}`);
  const later = X.buildFleet([l[0], l[1], { name: 'legacy-lb.ucs', files: [{ ...l[3].files[0], text: legacy }] }, { name: 'new.ucs', files: [{ name: 'bigip.conf', text: X.LTM.SAMPLES[0].text.replace('#TMSH-VERSION: 17.1.0', '#TMSH-VERSION: 17.1.0\nsys global-settings {\n    hostname new.example.com\n}') }] }], { now });
  const C = X.compareFleet(S, later), b = C.boxes.find(x => x.host === 'legacy-lb.example.com');
  assert.deepEqual([C.added, C.removed], [['new.example.com'], ['web-dc2.example.com']]);
  assert.deepEqual([b.versionFrom, b.versionTo], ['15.1.8', '17.1.0']); assert.deepEqual(b.renewed.map(r => r.cn), ['shop.example.com']);
  assert(b.fixed.some(f => /shop/.test(f.t)), 'the expired certificate finding is fixed'); assert(C.changed > 3);
});
t('twenty boxes stay quick', () => {
  const many = Array.from({ length: 20 }, (_, i) => ({ name: `b${i}.ucs`, files: [{ name: `bigip.conf (from b${i}.ucs)`, text: X.LTM.SAMPLES[i % 2].text.replace(/^#TMSH-VERSION: .*$/m, `#TMSH-VERSION: 17.1.0\nsys global-settings {\n    hostname b${i}.example.com\n}`) }] }));
  const a = Date.now(); const R = X.buildFleet(many, { now }), ms = Date.now() - a; console.log(`     20 boxes in ${ms} ms`); assert(ms < 8000); assert.equal(R.boxes.length, 20);
});
console.log(`${n} passed`);
