// npm run test:path
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ buildPath, tracePath, allPaths, pathMarkdown, PATH_SAMPLES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const P = X.buildPath(X.PATH_SAMPLES[0].text), tr = (q, p = P) => X.tracePath(p, { proto: 'tcp', ...q }), I = r => r.issues.map(i => `${i.sev} ${i.title}`).join('\n');

t('a healthy path: in, virtual server, members with SNAT, back', () => {
  const r = tr({ src: '198.51.100.7', dst: '10.1.10.100', port: 80 });
  assert.equal(r.result, 'answer'); assert.deepEqual(r.issues, []);
  assert.deepEqual(r.hops.map(h => h.kind), ['client', 'fw', 'vs', 'member', 'member', 'back']);
  assert(/Behind 10.1.10.1 on VLAN external/.test(r.hops[0].lines[0])); assert(/sees 10.1.20.4 \(floating self IP float_internal\)/.test(r.hops[3].lines.join(' ')));
  assert(/out of VLAN external through 10.1.10.1/.test(r.hops[5].lines[0]));
});
t('client and member on one subnet without SNAT', () => assert(/error The client 10.1.10.40 and member 10.1.10.40 are on the same subnet, and there is no SNAT/.test(I(tr({ src: '10.1.10.40', dst: '10.1.10.101', port: 80 })))));
t('the firewall decides by client address', () => {
  const a = tr({ src: '198.51.100.7', dst: '10.1.10.105', port: 22 }); assert.equal(a.result, 'blocked'); assert(/drop_rest/.test(I(a)));
  const b = tr({ src: '10.1.10.9', dst: '10.1.10.105', port: 22 }); assert.equal(b.result, 'answer'); assert(/allow_jump_hosts accepts it/.test(b.hops[1].lines.join(' ')));
});
t('every virtual server, worst first', () => {
  const rows = X.allPaths(P), m = Object.fromEntries(rows.map(r => [r.vs.name.replace('/Common/', ''), I(r.r)]));
  assert.equal(rows[0].vs.name, '/Common/vs_lost'); assert(/error BIG-IP cannot reach member 10.1.40.9/.test(m.vs_lost));
  assert(/warn Member 10.50.3.7 is behind a router, and there is no SNAT/.test(m.vs_apps)); assert(/warn SNAT automap toward 10.1.30.20 uses a self IP of this unit only/.test(m.vs_legacy));
  assert(/warn Member 10.1.10.40 is on the client-side VLAN external, and there is no SNAT/.test(m.vs_onearm)); assert.equal(m.vs_web, ''); assert.equal(m.vs_admin, '', 'the firewall is not judged without a client');
});
t('the healthy LTM sample has clean paths', () => { for (const r of X.allPaths(X.buildPath(X.PATH_SAMPLES[1].text))) assert.deepEqual(r.r.issues, [], r.vs.name); });
t('no virtual server, bad input, and a config without base', () => {
  assert.equal(tr({ src: '198.51.100.7', dst: '10.1.10.199', port: 80 }).result, 'nomatch'); assert(tr({ dst: 'x' }).error); assert(tr({ src: 'y', dst: '10.1.10.100' }).error);
  const L = X.buildPath('ltm pool /Common/p { members { /Common/10.0.0.1:80 { address 10.0.0.1 } } }\nltm virtual /Common/v { destination /Common/1.2.3.4:80 ip-protocol tcp pool /Common/p }\n');
  const r = tr({ dst: '1.2.3.4', port: 80 }, L); assert.equal(r.result, 'answer'); assert(/Add bigip_base.conf/.test(r.hops.find(h => h.kind === 'member').lines[0]));
});
t('VLAN the virtual server does not listen on', () => {
  const r = tr({ src: '10.1.20.50', dst: '10.1.10.100', port: 80, vlan: '/Common/internal' }, X.buildPath(X.PATH_SAMPLES[0].text.replace('    source-address-translation {\n        type automap\n    }\n}\nltm virtual /Common/vs_onearm', '    source-address-translation {\n        type automap\n    }\n    vlans {\n        /Common/external\n    }\n    vlans-enabled\n}\nltm virtual /Common/vs_onearm')));
  assert.equal(r.result, 'nomatch');
});
t('live state: down members are skipped, a disabled virtual server is flagged', () => {
  const s = X.PATH_SAMPLES.find(x => x.state), P2 = X.buildPath(s.text, { state: s.state });
  assert.deepEqual([...P2.down], ['member:/Common/pool_web|/Common/web2:http']);
  const r = tr({ src: '198.51.100.7', dst: '10.1.10.100', port: 443 }, P2), ips = r.hops.filter(h => h.kind === 'member').map(h => h.title);
  assert(!ips.some(x => /10.1.20.12/.test(x)), 'web2 is down'); assert(ips.some(x => /10.1.20.11/.test(x)));
  assert(/Virtual server vs_www_http was disabled in the live state/.test(I(tr({ src: '198.51.100.7', dst: '10.1.10.100', port: 80 }, P2))));
  const all = X.buildPath(s.text, { state: s.state.replace(/Availability   : available/g, 'Availability   : offline') });
  assert(/No member of the pool was up in the live state/.test(I(tr({ src: '198.51.100.7', dst: '10.1.10.100', port: 443 }, all))));
});
t('Markdown', () => { const q = { src: '198.51.100.7', dst: '10.1.10.100', port: 80, proto: 'tcp' }; const md = X.pathMarkdown(P, q, tr(q)); assert(md.startsWith('# Connection path')); assert(/1\. \*\*Client 198.51.100.7\*\*/.test(md)); });
console.log(`${n} passed`);
