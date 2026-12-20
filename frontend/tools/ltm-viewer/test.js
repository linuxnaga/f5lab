// npm run test:ltm
const fs = require('fs'), assert = require('assert'), D = __dirname;
const src = fs.readFileSync(D + '/../apm-visualizer/core.js', 'utf8').split('/* ---------- 2.')[0] + fs.readFileSync(D + '/ltm.js', 'utf8') + fs.readFileSync(D + '/samples.js', 'utf8');
eval(src.replace(/^const /gm, 'var '));
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const NOW = Date.UTC(2026, 11, 17);
const S = name => buildModel(SAMPLES.find(s => s.name === name).text, { now: NOW });
const tr = (M, q) => trace(M, { proto: 'tcp', src: '198.51.100.7', ...q, down: new Set(q.down || []) });
const out = r => r.result.kind === 'answer' ? r.result.outs.join(',') + ' from ' + r.result.snat : r.result.kind + (r.result.text ? ' ' + r.result.text : '');

t('healthy sample has no issues', () => {
  const M = S('Web app with SSL offload');
  assert.deepEqual(M.warnings, []);
  assert.deepEqual(M.issues.map(i => i.title), []);
  assert.equal(M.vss.size, 4); assert.equal(M.pools.get('pool:/Common/pool_api').members.length, 3);
});
t('broken sample finds each planted fault', () => {
  const M = S('Broken config'), T = M.issues.filter(i => i.sev !== 'info').map(i => i.title).join('\n');
  for (const re of [/policy Drafts\/policy_api, which is a draft/, /parses HTTP on port 443 without a client SSL profile/, /vs_app_https and vs_app_https_copy listen on the same address/, /HTTP profile on a FastL4/,
    /cookie persistence without an HTTP profile/, /pool_shop_v2, which does not exist/, /irule_static, which needs an HTTP profile/, /listens on UDP but has a TCP profile/, /https_api_missing, which does not exist/,
    /pool_app has no member that can take new connections/, /pool_empty has no members/, /app_a and app_a_old have the same address/, /HTTP\/1.1 without a Host header/, /timeout \(10s\) is not longer than interval/,
    /shop\.example\.com\.crt expired on 2026-03-01/, /pool_archive, which does not exist/, /dg_old_paths, which does not exist/, /HTTP commands in CLIENT_ACCEPTED/, /gateway 192.168.99.1 is not on any self IP subnet/,
    /vs_any_forward listens for every address on every VLAN/, /decrypts TLS but sends plain text to port 443/, /SNAT automap on VLAN internal has no floating self IP/, /vs_blank has no pool/, /vs_old is disabled/,
    /vs_static does not translate the source address/, /priority groups, but priority group activation is off/, /app_a:8080 is forced offline/, /pool_legacy: 2 members have no health monitor/, /no route to member 172.16.5.10/,
    /Node legacy1 is disabled/, /does not end with a blank line/, /clientssl_shop allows weak ciphers/, /clientssl_test uses the built-in default.crt/, /api\.example\.com\.crt expires in 20 days/, /1024-bit RSA key/,
    /irule_redirects uses global variables/, /irule_redirects can answer twice in HTTP_REQUEST/, /self_external allows every service/]) assert(re.test(T), 'missing: ' + re);
  assert.deepEqual(M.warnings, []);
  assert(M.issues.some(i => /No default route/.test(i.title)));
});
t('trace follows policy, priority groups and SNAT automap', () => {
  const M = S('Web app with SSL offload'), q = { dst: '10.1.10.100', port: '443', host: 'www.example.com' };
  assert.equal(out(tr(M, { ...q, path: '/api/v1/users' })), '10.1.20.21:8080,10.1.20.22:8080 from 10.1.20.4');
  assert.equal(out(tr(M, { ...q, path: '/' })), '10.1.20.11:80,10.1.20.12:80,10.1.20.13:80 from 10.1.20.4');
  assert.equal(out(tr(M, { ...q, path: '/API/x' })), '10.1.20.21:8080,10.1.20.22:8080 from 10.1.20.4', 'policy matching ignores case');
  assert.equal(out(tr(M, { ...q, path: '/', down: ['member:/Common/pool_web|/Common/web1:http'] })), '10.1.20.12:80,10.1.20.13:80 from 10.1.20.4');
  assert.equal(out(tr(M, { ...q, path: '/api/', down: ['node:/Common/api1', 'node:/Common/api2'] })), '10.1.30.21:8080 from 10.1.20.4', 'lower priority group takes over');
  assert.equal(out(tr(M, { ...q, path: '/', down: ['pool:/Common/pool_web'] })), 'reset');
  assert.equal(out(tr(M, { dst: '10.1.10.100', port: 'http', host: 'www.example.com', path: '/shop?id=1' })), 'redirect https://www.example.com/shop?id=1');
  assert.equal(out(tr(M, { dst: '10.1.10.53', port: '53', proto: 'udp' })), '10.1.20.53:53,10.1.20.54:53 from 10.1.20.4');
  assert.equal(out(tr(M, { dst: '10.1.10.53', port: '53', proto: 'tcp' })), 'nomatch', 'the DNS virtual server is UDP only');
});
t('trace picks the most specific virtual server and honours VLANs', () => {
  const M = S('Web app with SSL offload');
  assert.equal(out(tr(M, { dst: '8.8.8.8', port: '443', src: '10.1.20.11' })), 'forward 8.8.8.8:443', 'arrival VLAN guessed from the client');
  assert.equal(out(tr(M, { dst: '8.8.8.8', port: '443', vlan: '/Common/external' })), 'nomatch');
  assert.equal(out(tr(M, { dst: '10.1.10.100', port: '22' })), 'nomatch', 'outside client arrives on external, where the wildcard does not listen');
  const r = tr(M, { dst: '10.1.10.100', port: '443', src: '10.1.20.50', vlan: '/Common/internal', host: 'www.example.com' });
  assert.equal(r.vs.name, '/Common/vs_outbound', 'only the wildcard listens on internal');
});
t('broken sample traces what BIG-IP would do', () => {
  const M = S('Broken config');
  assert.equal(out(tr(M, { dst: '10.2.10.30', port: '443' })), 'reset', 'missing pool');
  assert.equal(out(tr(M, { dst: '10.2.10.70', port: '443' })), 'reset', 'disabled');
  assert.equal(out(tr(M, { dst: '10.2.10.20', port: '443' })), 'reset', 'members forced offline or disabled');
  assert.equal(out(tr(M, { dst: '10.2.10.80', port: '80' })), 'reset', 'no pool');
  assert.equal(out(tr(M, { dst: '10.2.10.50', port: '8080' })), '10.2.20.32:8080 from 10.2.20.5', 'disabled node skipped; automap without floating self IP');
  assert.equal(out(tr(M, { dst: '10.2.10.60', port: '80', src: '203.0.113.9' })), '172.16.5.10:80 from 203.0.113.9');
  assert.equal(out(tr(M, { dst: '10.9.9.9', port: '80', vlan: '/Common/internal' })), 'forward 10.9.9.9:80');
});
t('one-line tmsh output, route domains, IPv6 and named addresses', () => {
  const M = buildModel(`ltm node /Common/n1 { address 10.0.0.1%2 }
ltm pool /Common/p1 { load-balancing-mode ratio-member members { /Common/n1:80 { address 10.0.0.1%2 ratio 3 } /Common/2001:db8::5.80 { address 2001:db8::5 } } monitor /Common/http and /Common/tcp }
ltm virtual-address /Common/vip_name { address 192.0.2.10 arp enabled }
ltm virtual /Common/v4 { destination /Common/vip_name:80 ip-protocol tcp mask 255.255.255.255 pool /Common/p1 profiles { /Common/tcp { } } source-address-translation { type automap } }
ltm virtual /Common/v6 { destination /Common/2001:db8::100.https ip-protocol tcp mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff pool /Common/p1 profiles { /Common/tcp { } } source-address-translation { type automap } }
ltm virtual /Common/net24 { destination /Common/192.0.2.0:any ip-protocol any mask 255.255.255.0 ip-forward profiles { /Common/fastL4 { } } vlans { /Common/internal } vlans-enabled }`, { now: NOW });
  assert.deepEqual(M.warnings, []);
  const p = M.pools.get('pool:/Common/p1'); assert.equal(p.members[0].ratio, 3); assert.equal(p.members[1].ip, '2001:db8::5'); assert.equal(p.members[1].port, 80); assert.deepEqual(p.monitor, ['/Common/http', '/Common/tcp']);
  assert.equal(M.vss.get('vs:/Common/v4').ip, '192.0.2.10', 'virtual address by name');
  assert.equal(M.vss.get('vs:/Common/v6').port, 443); assert.equal(M.vss.get('vs:/Common/v6').maskLen, 128);
  assert.equal(M.vss.get('vs:/Common/net24').maskLen, 24);
  assert.equal(tr(M, { dst: '192.0.2.10', port: '80' }).vs.name, '/Common/v4', 'host beats network');
  assert.equal(tr(M, { dst: '192.0.2.11', port: '80' }).vs.name, '/Common/net24');
  assert.equal(tr(M, { dst: '2001:db8::100', port: '443' }).vs.name, '/Common/v6');
  assert.deepEqual(M.issues.filter(i => i.sev === 'error').map(i => i.title), []);
  assert(M.issues.some(i => /every member has the same ratio/.test(i.title)) === false);
});
t('older syntax without partitions', () => {
  const M = buildModel(`ltm pool web_pool {
    members {
        10.0.0.1:http {
            address 10.0.0.1
        }
    }
    monitor http
}
ltm virtual web_vs {
    destination 10.0.1.1:http
    ip-protocol tcp
    pool web_pool
    profiles {
        http { }
        tcp { }
    }
    snat automap
}`, { now: NOW });
  assert.deepEqual(M.warnings, []);
  const v = M.vss.get('vs:/Common/web_vs'); assert.equal(v.pool, '/Common/web_pool'); assert.equal(v.snat.type, 'automap'); assert.equal(v.port, 80);
  assert.equal(M.nodes.get('node:/Common/10.0.0.1').implicit, true);
  assert.equal(out(tr(M, { dst: '10.0.1.1', port: '80' })), '10.0.0.1:80 from a self IP on the server VLAN');
  assert.deepEqual(M.issues.filter(i => i.sev !== 'info').map(i => i.title), []);
});
t('iRule reading', () => {
  const a = analyseRule(`when HTTP_REQUEST {
    # pool commented_out
    log local0. "sending to pool fake_pool"
    switch -glob [string tolower [HTTP::uri]] {
        "/a*" { pool /Common/pool_a }
        default { pool pool_b }
    }
    if { [class match [string tolower [HTTP::host]] equals host_dg] } { snatpool sp1 }
    set v [class lookup [IP::client_addr] addr_dg]
    pool $dynamic
}
when CLIENTSSL_HANDSHAKE { log local0. [SSL::cipher name] }`);
  assert.deepEqual(a.pools.sort(), ['/Common/pool_a', '/Common/pool_b']);
  assert.deepEqual(a.snats, ['/Common/sp1']); assert.deepEqual(a.dgs.sort(), ['/Common/addr_dg', '/Common/host_dg']);
  assert.deepEqual(a.events, ['HTTP_REQUEST', 'CLIENTSSL_HANDSHAKE']); assert(a.http && a.cssl && !a.sssl && !a.globals);
});
t('iRule names resolve in their own partition first', () => {
  const M = buildModel(`ltm pool /App1/pool_a { members { /App1/10.0.0.1:80 { address 10.0.0.1 } } monitor /Common/tcp }
ltm data-group internal /App1/dg1 { records { a { } } type string }
ltm rule /App1/r1 {
when HTTP_REQUEST { if { [class match [HTTP::host] equals dg1] } { pool pool_a } }
}`, { now: NOW });
  const r = M.rules.get('rule:/App1/r1'); assert.deepEqual(r.an.pools, ['/App1/pool_a']); assert.deepEqual(r.an.dgs, ['/App1/dg1']);
  assert(!M.issues.some(i => /does not exist/.test(i.title)));
});
t('policy evaluation', () => {
  const M = buildModel(`ltm policy /Common/p { requires { http } controls { forwarding } strategy /Common/first-match rules {
  img { conditions { 0 { http-uri path ends-with values { .png .jpg } } } actions { 0 { forward select pool /Common/img } } ordinal 2 }
  host { conditions { 0 { http-host host equals values { api.example.com } } } actions { 0 { forward select pool /Common/api } } ordinal 1 }
  notadmin { conditions { 0 { http-uri path not starts-with values { /admin } } } actions { 0 { forward select pool /Common/web } } ordinal 3 }
  block { actions { 0 { forward reset } } ordinal 4 } } }`, { now: NOW });
  const p = M.policies.get('policy:/Common/p'), go = (host, path) => { const r = evalPolicy(p, { host, path }); return r ? r.rule.name : null; };
  assert.equal(go('api.example.com', '/x.png'), 'host', 'ordinal decides');
  assert.equal(go('www.example.com', '/x.PNG'), 'img');
  assert.equal(go('www.example.com', '/home'), 'notadmin');
  assert.equal(go('www.example.com', '/admin/x'), 'block');
});
t('helpers', () => {
  assert.deepEqual(splitAddr('/Common/10.1.1.1%2:443'), { pre: '/Common/', host: '10.1.1.1%2', ip: '10.1.1.1', port: '443', rd: '2' });
  assert.deepEqual(splitAddr('/Common/2001:db8::1.https'), { pre: '/Common/', host: '2001:db8::1', ip: '2001:db8::1', port: 'https', rd: '' });
  assert.equal(splitAddr('/Common/any6.any').ip, '::'); assert.equal(splitAddr('/App/app.app/web1:80').pre, '/App/app.app/');
  assert.equal(maskLen('255.255.255.0', 32), 24); assert.equal(maskLen('any', 32), 0); assert.equal(maskLen('', 128), 128);
  assert.equal(portNum('https'), 443); assert.equal(portNum('any'), 0); assert(Number.isNaN(portNum('bogus')));
  assert(ipIn(parseIp('10.1.2.3'), parseCidr('10.0.0.0/255.0.0.0'))); assert(ipIn(parseIp('10.1.2.3'), parseCidr('default')));
});
t('large config stays fast', () => {
  let s = '';
  for (let i = 0; i < 1500; i++) s += `ltm pool /Common/p${i} {\n    members {\n        /Common/10.${i >> 8}.${i & 255}.1:80 {\n            address 10.${i >> 8}.${i & 255}.1\n        }\n        /Common/10.${i >> 8}.${i & 255}.2:80 {\n            address 10.${i >> 8}.${i & 255}.2\n        }\n    }\n    monitor /Common/http\n}\nltm virtual /Common/v${i} {\n    destination /Common/172.${16 + (i >> 8)}.${i & 255}.10:443\n    ip-protocol tcp\n    mask 255.255.255.255\n    pool /Common/p${i}\n    profiles {\n        /Common/tcp { }\n    }\n    source-address-translation {\n        type automap\n    }\n}\n`;
  const a = Date.now(), M = buildModel(s, { now: NOW }), ms = Date.now() - a;
  console.log(`     ${(s.length / 1e6).toFixed(1)} MB, ${M.objects.length} objects, ${M.issues.length} issues in ${ms} ms`);
  assert.equal(M.vss.size, 1500); assert(ms < 4000);
  const b = Date.now(); assert.equal(out(tr(M, { dst: '172.17.4.10', port: '443' })), '10.1.4.1:80,10.1.4.2:80 from a self IP on the server VLAN'); assert(Date.now() - b < 500);
});
t('a policy condition on the whole URI is followed', () => {
  const p = k => `ltm pool /Common/${k} {\n    members {\n        /Common/10.0.0.${k === 'a' ? 1 : 2}:80 {\n            address 10.0.0.${k === 'a' ? 1 : 2}\n        }\n    }\n}\n`;
  const M = buildModel(p('a') + p('b') + 'ltm policy /Common/pol {\n    controls { forwarding }\n    requires { http }\n    rules {\n        one {\n            actions {\n                0 {\n                    forward\n                    select\n                    pool /Common/b\n                }\n            }\n            conditions {\n                0 {\n                    http-uri\n                    all\n                    ends-with\n                    values { x=1 }\n                }\n            }\n        }\n    }\n    strategy /Common/first-match\n}\nltm virtual /Common/v {\n    destination /Common/10.9.9.9:80\n    ip-protocol tcp\n    mask 255.255.255.255\n    policies {\n        /Common/pol { }\n    }\n    pool /Common/a\n    profiles {\n        /Common/http { }\n        /Common/tcp { }\n    }\n}\n', { now: NOW });
  assert(/10\.0\.0\.2:80/.test(out(tr(M, { dst: '10.9.9.9', port: '80', host: 'h', path: '/p?x=1' })))); assert(/10\.0\.0\.1:80/.test(out(tr(M, { dst: '10.9.9.9', port: '80', host: 'h', path: '/p' }))));
});
console.log(`${n} passed`);
