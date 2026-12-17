// npm run test:logs
const fs = require('fs'), assert = require('assert'), D = __dirname;
const X = eval(fs.readFileSync(D + '/log.js', 'utf8') + fs.readFileSync(D + '/samples.js', 'utf8') + '\n;({ parseLogs, analyse, buckets, exportCsv, exportFindings, fmtTime, LOG_SAMPLES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const S = name => X.analyse(X.parseLogs(X.LOG_SAMPLES.find(s => s.name === name).text, { year: 2026 }));
const titles = A => A.findings.map(f => f.sev + ' ' + f.title).join('\n');

t('change window: outage, flapping, config link, iRule and SSL', () => {
  const A = S('Change window gone wrong'), F = titles(A);
  assert.equal(A.bad.length, 0); assert.deepEqual(A.hosts, ['bigip1']);
  assert(/error Pool pool_web had no available members for 3m 35s/.test(F));
  assert(/warn pool_web 10.1.20.12:80 is flapping: down 3 times in 15 minutes/.test(F));
  assert(/warn iRule irule_block_clients fails in HTTP_REQUEST \(6 times\)/.test(F));
  assert(/warn 14 SSL handshake failures on 10.1.10.100:443/.test(F));
  assert(/warn api_dr \(10.1.30.21\) was down for 10m 0s and is still down/.test(F));
  assert(!/pool_api had no available members/.test(F), 'one member seen is not enough to call a pool down');
  const out = A.findings.find(f => /pool_web had no available/.test(f.title)); assert(/2 config changes in the 10 minutes before: 06:15:00 by admin, 06:19:40 by jdoe/.test(out.detail));
  const m = A.subjects.find(s => s.key === 'member /Common/pool_web /Common/10.1.20.12:80');
  assert.deepEqual(m.seg.map(g => g.state), ['up', 'down', 'up', 'down', 'up', 'down', 'up', 'disabled'], 'state before the first message comes from "was up for"');
  assert.equal(m.drops, 3);
});
t('failover night: ISO timestamps, two hosts, GTM states', () => {
  const A = S('Failover at night'), F = titles(A);
  assert.deepEqual(A.hosts.sort(), ['bigip1', 'bigip2']); assert.equal(A.bad.length, 0);
  assert(/error 5 failover state changes/.test(F)); assert(/warn 2 high availability warnings/.test(F));
  assert(/warn Pool pool_portal_primary was down for 17m 17s/.test(F));
  const vs = A.subjects.find(s => s.label === 'VS vs_www_https'); assert.equal(vs.kind, 'gtm'); assert.equal(vs.end, 'up'); assert(/no reply from big3d/.test(vs.down[0].why));
  assert.equal(X.fmtTime(A.t0, true), '2026-12-18 02:00:30');
});
t('line formats and odd lines', () => {
  const L = X.parseLogs(`Dec 31 23:59:58 bigip1 notice mcpd[1]: 01070638:5: Pool /Common/p member /Common/10.0.0.1:80 monitor status down. [ /Common/tcp: down; last error: /Common/tcp: Unable to connect; No route to host @2026/12/31 23:59:58.  ]  [ was up for 1day:2hrs:3mins:4sec ]
Jan  1 00:00:05 bigip1 notice mcpd[1]: 01070727:5: Pool /Common/p member /Common/10.0.0.1:80 monitor status up. [ /Common/tcp: up ]  [ was down for 0hr:0min:7sec ]
<133>Jan  1 00:00:06 slot1/bigip1 err tmm1[22]: 01010028:3: No members available for pool /Common/q
2027-01-01 00:00:09 bigip1 tmm[22]: 01260013:4: SSL Handshake failed for TCP 2001:db8::5:50000 -> 2001:db8::10:443
this line is not syslog
Jan  1 00:00:10 bigip1 info logger: plain message without pid`, { year: 2026 });
  assert.equal(L.events.length, 5); assert.equal(L.bad.length, 1);
  assert.equal(X.fmtTime(L.events[1].t, true), '2027-01-01 00:00:05', 'year rolls over at New Year');
  assert.equal(L.events[0].why, 'Unable to connect; No route to host'); assert.equal(L.events[0].was.ms, ((26 * 60 + 3) * 60 + 4) * 1000);
  assert.equal(L.events[2].host, 'slot1/bigip1'); assert.equal(L.events[2].kind, 'pool'); assert.equal(L.events[2].sev, 3);
  assert.equal(L.events[3].kind, 'ssl'); assert.equal(L.events[3].sev, 4, 'level from the message id'); assert.equal(L.events[3].vip, '2001:db8::10:443');
  assert.equal(L.events[4].proc, 'logger'); assert.equal(L.events[4].sev, 6);
  const A = X.analyse(L); assert.equal(A.subjects.find(s => s.kind === 'member').seg[0].state, 'up');
});
t('node, virtual address and session messages', () => {
  const A = X.analyse(X.parseLogs(`Dec 17 10:00:00 b notice mcpd[1]: 01070640:5: Node /Common/web1 address 10.0.0.1 monitor status down. [ /Common/icmp: down ]  [ was up for 1hr:0min:0sec ]
Dec 17 10:00:30 b notice mcpd[1]: 01070641:5: Node /Common/web1 address 10.0.0.1 session status forced disabled.
Dec 17 10:01:00 b notice mcpd[1]: 01071681:5: Virtual Address /Common/10.0.1.1 general status changed from GREEN to RED.
Dec 17 10:02:00 b notice mcpd[1]: 01071682:5: Virtual Address /Common/10.0.1.1 general status changed from RED to GREEN.`, { year: 2026 }));
  const nd = A.subjects.find(s => s.kind === 'node'); assert.equal(nd.label, 'web1 (10.0.0.1)'); assert.deepEqual(nd.seg.map(g => g.state), ['up', 'down', 'disabled']);
  const va = A.subjects.find(s => s.kind === 'vaddr'); assert.equal(va.downMs, 60e3);
});
t('histogram buckets and exports', () => {
  const A = S('Change window gone wrong'), b = X.buckets(A.events, A.t0, A.t1);
  assert(b.bins.length >= 20 && b.bins.length <= 120); assert.equal(b.bins.reduce((s, x) => s + x.err + x.warn + x.info, 0), A.events.length);
  const csv = X.exportCsv(A.events.slice(0, 3)); assert(csv.startsWith('time,host,severity,process,message_id,message\n')); assert.equal(csv.trim().split('\n').length, 4);
  assert(X.exportCsv([{ ...A.events[0], text: 'a "quoted", text' }]).includes('"a ""quoted"", text"'));
  assert(X.exportFindings(A).startsWith('# Log timeline findings'));
});
t('large logs stay quick', () => {
  const lines = []; const b = Date.UTC(2026, 11, 17, 0, 0, 0);
  for (let i = 0; i < 200000; i++) { const tt = new Date(b + i * 400), p = x => String(x).padStart(2, '0'); lines.push(`Dec 17 ${p(tt.getUTCHours())}:${p(tt.getUTCMinutes())}:${p(tt.getUTCSeconds())} bigip1 notice mcpd[1]: 0107063${i % 2 ? 8 : 7}:5: Pool /Common/p${i % 50} member /Common/10.0.${i % 50}.1:80 monitor status ${i % 2 ? 'down' : 'up'}. [ /Common/tcp: x ]`); }
  const s = Date.now(), A = X.analyse(X.parseLogs(lines.join('\n'), { year: 2026 })), ms = Date.now() - s;
  console.log(`     200,000 lines, ${A.subjects.length} subjects, ${A.findings.length} findings in ${ms} ms`);
  assert.equal(A.events.length, 200000); assert(ms < 8000);
});
console.log(`${n} passed`);
