// npm run test:health
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ healthReport, healthMarkdown, ticketsCsv, HEALTH_SAMPLES, LTM, GTM, WAF, NET, AFM, readState })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const S = name => { const s = X.HEALTH_SAMPLES.find(x => x.name === name); return X.healthReport(s.config, s.policies); };

t('lab with problems: every area reports, totals add up', () => {
  const H = S('Lab with problems');
  for (const k of ['ltm', 'gtm', 'ssl', 'irule', 'waf']) assert(H.areas[k].present && H.areas[k].counts.error + H.areas[k].counts.warn > 0, k);
  const sum = s => Object.values(H.areas).reduce((a, A) => a + A.counts[s], 0);
  assert.deepEqual(H.totals, { error: sum('error'), warn: sum('warn'), info: sum('info') }); assert.equal(H.all.length, sum('error') + sum('warn') + sum('info'));
  assert.equal(H.meta.version, '16.1.3');
  assert.deepEqual([...new Set(H.all.map(f => f.sev))], ['error', 'warn', 'info'], 'worst first');
});
t('each problem is reported once, by the most specific tool', () => {
  const H = S('Lab with problems'), L = H.areas.ltm.findings.map(f => f.title).join('\n');
  assert(!/^Certificate /m.test(L) && !/^iRule /m.test(L) && !/weak ciphers/.test(L) && !/which needs an HTTP profile/.test(L), 'LTM leaves these to SSL and iRules');
  assert(H.areas.ssl.findings.some(f => /shop\.example\.com\.crt expired/.test(f.title)));
  assert(H.areas.ssl.findings.some(f => /clientssl_shop allows weak ciphers/.test(f.title)));
  assert(H.areas.irule.findings.some(f => /^iRule irule_static: HTTP command in CLIENT_ACCEPTED/.test(f.title)));
  assert(H.areas.irule.findings.some(f => /^iRule irule_static: Virtual server vs_static has no HTTP profile/.test(f.title)));
  assert.equal(H.all.filter(f => /vs_app_https parses HTTP on port 443/.test(f.title)).length, 1, 'HTTP on 443 without client SSL is reported once');
  // The LTM viewer on its own still has them all
  const M = X.LTM.buildModel(X.HEALTH_SAMPLES[0].config); assert(M.issues.some(i => /^Certificate shop.example.com.crt expired/.test(i.title)));
});
t('jumps point at the object in the right tool', () => {
  const H = S('Lab with problems'), f = title => H.all.find(x => x.title.includes(title));
  assert.deepEqual(f('pool_shop_v2, which does not exist').jump, { tool: 'ltm', focus: { id: 'vs:/Common/vs_shop', label: 'vs_shop' } });
  assert.equal(f('shop.example.com.crt expired').jump.tool, 'ssl'); assert.equal(f('shop.example.com.crt expired').jump.focus.id, 'cert:/Common/shop.example.com.crt');
  assert.deepEqual(f('HTTP command in CLIENT_ACCEPTED').jump.focus.rule, '/Common/irule_static');
  assert.equal(H.all.find(x => x.area === 'gtm' && x.sev === 'error').jump.tool, 'gtm');
  assert.equal(f('Policy portal_waf: The policy is in transparent mode').jump.tool, 'waf');
});
t('healthy setup has nothing to fix', () => {
  const H = S('Healthy setup'); assert.equal(H.totals.error, 0); assert.equal(H.totals.warn, 0);
  assert.deepEqual(H.areas.ltm.inventory.slice(0, 2), [['Virtual servers', 4], ['Pools', 3]]); assert.deepEqual(H.areas.waf.inventory, [['shop_waf', 'blocking']]);
});
t('only what was loaded is reported', () => {
  const g = X.healthReport(X.GTM.SAMPLES[0].text, []);
  assert.equal(g.areas.gtm.present, true); assert.equal(g.areas.ltm.present, false); assert.equal(g.areas.ssl.present, false); assert.equal(g.areas.waf.present, false);
  const e = X.healthReport('', []); assert(Object.values(e.areas).every(A => !A.present)); assert.equal(e.all.length, 0);
  const w = X.healthReport('', [{ name: 'broken.json', text: '{ nope' }]); assert.equal(w.areas.waf.present, true); assert(/broken.json could not be read/.test(w.all[0].title));
  const h = X.healthReport('#TMSH-VERSION: 17.1.0\nsys global-settings {\n    gui-setup disabled\n    hostname bigip1.example.com\n}\n' + X.LTM.SAMPLES[0].text, []); assert.equal(h.meta.hostname, 'bigip1.example.com');
});
t('network and firewall areas, and the network view keeps its own findings', () => {
  const N = eval(require('../network-view/build.js').script() + ';NET_SAMPLES')[0].text, W = eval(require('../firewall-viewer/build.js').script() + ';FW_SAMPLES')[0].text;
  const H = X.healthReport(N + '\n' + W, []), T = a => H.areas[a].findings.map(f => f.title).join('\n');
  assert(H.areas.net.present && H.areas.afm.present);
  assert(/Subnet 10.1.0.0\/16 on VLAN legacy overlaps 4 other VLANs/.test(T('net'))); assert(/rule block_bad_host never matches/.test(T('afm')));
  assert(!/to_partners|same address/.test(T('ltm')), 'routes and self IPs are reported by the network area only');
  assert(!/self_tenant2 have the same address/.test(T('net')), 'self_tenant2 is in route domain 2, so it is no duplicate');
  const j = H.areas.afm.findings.find(f => /block_bad_host/.test(f.title)).jump; assert.equal(j.tool, 'afm'); assert.equal(j.focus.id, 'pol:/Common/web_policy');
  assert.equal(H.areas.net.findings.find(f => /to_partners/.test(f.title)).jump.tool, 'net');
  assert(/\| Network \| \d+ \| \d+ \| \d+ \|/.test(X.healthMarkdown(H)));
});
t('live state from tmsh show output', () => {
  const s = X.HEALTH_SAMPLES.find(x => x.state), H = X.healthReport(s.config, [], { state: s.state }), T = H.areas.live.findings.map(f => `${f.sev} ${f.title}`).join('\n');
  assert(H.areas.live.present); assert.equal(H.all[0].area, 'live', 'live problems come first among errors');
  for (const re of [/error Virtual server vs_www_http is disabled/, /warn Pool pool_web: 1 of 3 members down/, /warn Config sync: Changes Pending/, /info Failover status: ACTIVE/]) assert(re.test(T), re);
  assert(!/different systems/.test(T));
  const other = X.healthReport(s.config, [], { state: s.state.replace(/vs_www_https/g, 'vs_a').replace(/vs_www_http/g, 'vs_b').replace(/pool_web/g, 'pool_x') });
  assert(/different systems/.test(other.areas.live.findings.map(f => f.title).join(' ')));
  assert.equal(X.healthReport(s.config, []).areas.live.present, false);
  const stby = X.healthReport(s.config, [], { state: 'CM::Failover Status\nColor    gray\nStatus   STANDBY\n' }).areas.live.findings[0];
  assert.equal(stby.sev, 'warn'); assert(/was standby/.test(stby.detail));
});
t('ticket CSVs: Jira, ServiceNow and plain, with stable ids and no formulas', () => {
  const s = X.HEALTH_SAMPLES[0], H = X.healthReport(s.config, s.policies, { now: Date.parse('2026-12-18') });
  const parse = csv => csv.trim().split('\r\n').map(l => [...l.matchAll(/"((?:[^"]|"")*)"/g)].map(m => m[1].replace(/""/g, '"')));
  const J = parse(X.ticketsCsv(H, { format: 'jira', host: 'lab1' })), SN = parse(X.ticketsCsv(H, { format: 'servicenow' })), P = parse(X.ticketsCsv(H, { format: 'plain' }));
  const real = H.all.filter(f => f.sev !== 'info').length;
  assert.deepEqual(J[0], ['Summary', 'Description', 'Priority', 'Labels', 'Labels', 'Component', 'External ID']); assert.equal(J.length - 1, real, 'errors and warnings only');
  assert.deepEqual(SN[0], ['short_description', 'description', 'priority', 'impact', 'urgency', 'category', 'correlation_id']);
  assert(J.slice(1).every(r => ['High', 'Medium'].includes(r[2]))); assert(SN.slice(1).every(r => ['2', '3'].includes(r[2])));
  assert(/Fix: /.test(J.find(r => /Fix:/.test(r[1]))[1]));
  const ids = P.slice(1).map(r => r[0]); assert.equal(new Set(ids).size, ids.length, 'one id per finding'); assert(ids.every(i => /^F5TK-[0-9a-f]{8}(-\d+)?$/.test(i)));
  assert.deepEqual(parse(X.ticketsCsv(X.healthReport(s.config, s.policies, { now: Date.parse('2026-12-19') }), { format: 'plain' })).slice(1).map(r => r[0]), ids, 'the same finding keeps its id');
  assert.equal(parse(X.ticketsCsv(H, { format: 'plain', notes: true })).length - 1, H.all.length);
  const evil = { ...H, all: [{ sev: 'error', area: 'ltm', title: '=HYPERLINK("http://x")', detail: '+1', fix: '' }] };
  assert(X.ticketsCsv(evil, { format: 'plain' }).includes(`"'=HYPERLINK(""http://x"")"`), 'formulas are neutralised');
});
t('Markdown report', () => {
  const H = S('Lab with problems'), md = X.healthMarkdown(H, 'lab.conf');
  assert(md.startsWith('# BIG-IP health report')); assert(md.includes('Files: lab.conf')); assert(/\| LTM \| \d+ \| \d+ \| \d+ \|/.test(md)); assert(md.includes('## Certificates and SSL'));
  assert(!md.includes('**Note**'), 'notes are counted, not listed');
});
t('a big config stays quick', () => {
  let s = ''; for (let i = 0; i < 800; i++) s += `ltm pool /Common/p${i} {\n    members {\n        /Common/10.0.${i >> 8}.${i & 255}:80 {\n            address 10.0.${i >> 8}.${i & 255}\n        }\n    }\n}\nltm virtual /Common/v${i} {\n    destination /Common/172.16.${i >> 8}.${i & 255}:443\n    ip-protocol tcp\n    pool /Common/p${i}\n    profiles {\n        /Common/tcp { }\n    }\n}\n`;
  const a = Date.now(), H = X.healthReport(s, []), ms = Date.now() - a; console.log(`     800 virtual servers in ${ms} ms`); assert(ms < 4000); assert.equal(H.areas.ltm.inventory[0][1], 800);
});
console.log(`${n} passed`);
