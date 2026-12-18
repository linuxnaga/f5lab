// npm run test:net
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ buildNet, lookup, netMarkdown, NET_SAMPLES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const S = name => X.buildNet(X.NET_SAMPLES.find(s => s.name === name).text);
const T = N => N.findings.map(f => f.sev + ' ' + f.title).join('\n');

t('HA pair with problems: every planted fault', () => {
  const N = S('HA pair with problems'), F = T(N);
  for (const re of [/error Self IP self_storage uses the network address of 10.1.40.0\/24/, /error Subnet 10.1.0.0\/16 on VLAN legacy overlaps 4 other VLANs/, /error VLAN storage uses interface 1.4, which is a member of trunk trunk_internal/,
    /error Interface 1.3 is untagged in VLANs legacy and lab/, /error Route to_partners: gateway 10.9.9.1 is not on any self IP subnet/, /error Route to_lab: the gateway 10.1.20.5 is a BIG-IP self IP/,
    /warn Self IP self_external allows every service/, /warn VLAN dmz has no floating self IP/, /warn Trunk trunk_backup member 1.5 is disabled/, /warn The management address 10.1.10.250\/24 overlaps VLAN external/,
    /info Trunk trunk_backup has one interface/, /info VLAN lab has no self IP/]) assert(re.test(F), 'missing: ' + re);
  assert(!/tenant2_default/.test(F), 'default%2 is a valid network'); assert(!/overlap.*tenant2|tenant2.*overlap/.test(F), 'route domain 2 may reuse 10.1.10.0/24');
  assert(!/VLAN external has no floating|VLAN internal has no floating/.test(F));
  assert.equal(N.warnings.length, 0);
});
t('healthy two-arm setup has no findings, and knows its virtual servers', () => {
  const N = S('Healthy two-arm setup'); assert.deepEqual(N.findings.map(f => f.title), []);
  assert(N.vsOn.get('/Common/external').includes('/Common/vs_www_https')); assert(N.vsOn.get('/Common/internal').includes('/Common/vs_outbound'));
});
t('route lookup: connected, routed, longest match, route domains, blackhole', () => {
  const N = S('HA pair with problems'), L = (ip, rd) => X.lookup(N, ip, rd);
  assert.equal(L('10.1.20.9').kind, 'connected'); assert.equal(L('10.1.20.9').source.name, '/Common/float_internal', 'floating source preferred');
  assert.equal(L('8.8.8.8').route.name, '/Common/default_gw'); assert.equal(L('8.8.8.8').vlan, '/Common/external');
  assert.equal(L('10.1.30.20').vlan, '/Common/dmz', 'the /24 beats the overlapping /16'); assert.equal(L('10.1.99.1').vlan, '/Common/legacy');
  assert.equal(L('10.1.10.5').kind, 'self'); assert.equal(L('10.1.10.77%2').vlan, '/Common/tenant2'); assert.equal(L('8.8.8.8', 2).route.name, '/Common/tenant2_default');
  assert(/not on any self IP subnet/.test(L('172.16.1.1').text)); assert(L('nope').error);
  const B = X.buildNet('net vlan /Common/v { interfaces { 1.1 { } } }\nnet self /Common/s { address 10.0.0.5/24 vlan /Common/v }\nnet route /Common/bh { network 10.66.0.0/16 blackhole }\n');
  assert.equal(X.lookup(B, '10.66.1.1').kind, 'blackhole'); assert.equal(X.lookup(B, '9.9.9.9').kind, 'none');
});
t('route domains: VLAN in two, missing parent, self in the wrong one', () => {
  const N = X.buildNet(`net vlan /Common/a { interfaces { 1.1 { } } }
net vlan /Common/b { interfaces { 1.2 { } } }
net route-domain /Common/rd5 { id 5 vlans { /Common/a } parent /Common/rd9 }
net route-domain /Common/rd6 { id 6 vlans { /Common/a } }
net self /Common/s1 { address 10.0.0.5%5/24 vlan /Common/b }
net self /Common/s2 { address 10.0.1.5%7/24 vlan /Common/b }
`), F = T(N);
  assert(/VLAN a is in route domains 5 and 6/.test(F)); assert(/Route domain 5 has parent rd9, which is not in this config/.test(F));
  assert(/Self IP s1 is in route domain 5, but VLAN b is in route domain 0/.test(F)); assert(/Self IP s2 uses route domain 7, which is not in this config/.test(F));
});
t('tagging rules and IPv6', () => {
  const N = X.buildNet(`net vlan /Common/a { interfaces { 1.1 { tagged } } tag 100 }
net vlan /Common/b { interfaces { 1.1 { tagged } } tag 100 }
net vlan /Common/c { interfaces { 1.1 { tagged } } tag 101 }
net self /Common/s6 { address 2001:db8:1::5/64 vlan /Common/a }
net self /Common/s6b { address 2001:db8:1:0:8000::5/65 vlan /Common/c }
net route /Common/r6 { gw 2001:db8:1::1 network default-inet6 }
`), F = T(N);
  assert(/VLANs a and b both use tag 100 on 1.1/.test(F)); assert(!/tag 101/.test(F));
  assert(/Subnets on VLANs a and c overlap/.test(F)); assert(!/r6/.test(F), 'IPv6 gateway on a connected /64');
  assert.equal(X.lookup(N, '2001:db8:2::9').route.name, '/Common/r6');
});
t('Markdown report', () => { const md = X.netMarkdown(S('HA pair with problems')); assert(md.startsWith('# Network report')); assert(/\| external \| 10 \| 1.1 \| 0 \|/.test(md)); });
t('big configs stay quick', () => {
  let s = ''; for (let i = 0; i < 400; i++) s += `net vlan /Common/v${i} {\n    interfaces {\n        1.1 {\n            tagged\n        }\n    }\n    tag ${i + 2}\n}\nnet self /Common/s${i} {\n    address 10.${i >> 8}.${i & 255}.5/24\n    vlan /Common/v${i}\n}\nnet route /Common/r${i} {\n    gw 10.${i >> 8}.${i & 255}.1\n    network 172.${16 + (i >> 8)}.${i & 255}.0/24\n}\n`;
  const a = Date.now(), N = X.buildNet(s), ms = Date.now() - a; console.log(`     400 VLANs and routes in ${ms} ms`); assert(ms < 3000); assert(!N.findings.some(f => f.sev === 'error'));
});
console.log(`${n} passed`);
