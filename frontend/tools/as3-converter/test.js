// npm run test:as3
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ convertAs3, AS3_SAMPLES, LTM })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const NOW = Date.UTC(2026, 11, 18);
const conv = (text, o) => X.convertAs3(X.LTM.buildModel(text, { now: NOW }), o);
const S = name => conv(X.AS3_SAMPLES.find(s => s.name === name).text);
const walk = (o, f, p = '') => { if (o && typeof o === 'object') for (const [k, v] of Object.entries(o)) { f(k, v, p + '/' + k); walk(v, f, p + '/' + k); } };

t('web app: services, redirect80 and explicit persistence', () => {
  const r = S('Web app with SSL offload'), T = r.decl.declaration.Converted;
  assert.equal(r.decl.class, 'AS3'); assert.equal(r.decl.declaration.class, 'ADC');
  assert.deepEqual(Object.keys(T).filter(k => k !== 'class').sort(), ['vs_dns_udp', 'vs_outbound', 'vs_www_https'], 'the port 80 redirect becomes redirect80');
  const h = T.vs_www_https.vs_www_https;
  assert.equal(h.class, 'Service_HTTPS'); assert.equal(h.redirect80, true); assert.deepEqual(h.virtualAddresses, ['10.1.10.100']); assert.equal(h.virtualPort, 443);
  assert.deepEqual(h.persistenceMethods, [{ use: 'cookie_www' }]); assert.deepEqual(h.serverTLS, { use: 'clientssl_www' }); assert.equal(h.snat, 'auto');
  assert.deepEqual(h.allowVlans, [{ bigip: '/Common/external' }]); assert.deepEqual(h.policyEndpoint, { use: 'policy_www_routing' });
  assert.deepEqual(T.vs_dns_udp.vs_dns_udp.persistenceMethods, [], 'no persistence stays off');
  assert.equal(T.vs_outbound.vs_outbound.class, 'Service_Forwarding'); assert.equal(T.vs_outbound.vs_outbound.forwardingType, 'ip');
  assert.equal(T.vs_www_https.clientssl_www.tls1_0Enabled, false);
  assert.deepEqual(T.vs_www_https.www_example_com_cert.certificate, { bigip: '/Common/www.example.com.crt' });
  const api = T.vs_www_https.pool_api; assert.equal(api.minimumMembersActive, 1); assert.deepEqual(api.members.map(m => m.priorityGroup), [10, 5]);
  assert.equal(T.vs_www_https.pool_web.minimumMembersActive, 0, 'priority group activation stays off');
  assert.equal(T.vs_www_https.http_web_health.send, 'GET /health HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n', 'escapes become real CRLF');
  assert.equal(T.vs_www_https.http_xff.xForwardedFor, true);
  assert(T.vs_www_https.irule_block_clients.iRule.includes('equals /Converted/vs_www_https/dg_blocked_clients'));
  const pol = T.vs_www_https.policy_www_routing; assert.equal(pol.strategy, 'first-match');
  assert.deepEqual(pol.rules[0].conditions[0], { type: 'httpUri', event: 'request', path: { operand: 'starts-with', values: ['/api/'] } });
  assert.deepEqual(pol.rules[0].actions[0].select, { pool: { use: '/Converted/vs_www_https/pool_api' } });
  assert.equal(r.stats.skip, 0);
});
t('every use points at an object that exists', () => {
  for (const s of X.AS3_SAMPLES) for (const o of [{}, { perVs: false }]) {
    const r = conv(s.text, o), D = r.decl.declaration;
    walk(D, (k, v, p) => {
      if (k !== 'use') return;
      const parts = p.split('/').filter(Boolean), [tn, an] = parts, abs = v.startsWith('/') ? v.split('/').filter(Boolean) : [tn, an, v];
      assert(D[abs[0]] && D[abs[0]][abs[1]] && D[abs[0]][abs[1]][abs[2]], `${s.name}: ${p} → ${v} is missing`);
    });
    walk(D, (k) => { if (!/^[A-Za-z][\w-]*$/.test(k) && !/^\d+$/.test(k)) assert.fail(`${s.name}: bad name ${k}`); });
  }
});
t('one application per tenant', () => {
  const r = conv(X.AS3_SAMPLES[0].text, { perVs: false, tenant: 'Web' }), T = r.decl.declaration.Web;
  assert.deepEqual(Object.keys(T).filter(k => k !== 'class'), ['App']);
  assert.equal(T.App.vs_www_https.pool, 'pool_web');
});
t('partition becomes a tenant; names resolve inside it', () => {
  const r = S('Partitioned app'), T = r.decl.declaration.App1;
  assert(T, 'tenant App1'); assert.equal(T.vs_app.vs_app.class, 'Service_HTTPS'); assert.equal(T.vs_app.vs_app.redirect80, false);
  assert.deepEqual(T.vs_app.vs_app.clientTLS, { use: 'serverssl_app' }); assert.equal(T.vs_app.serverssl_app.validateCertificate, true);
  assert.deepEqual(T.vs_app.vs_app.snat, { use: '/App1/Shared/snat_app' }, 'SNAT pool shared by two services');
  assert.equal(T.Shared.template, 'shared');
  assert.equal(T.vs_app.http_app.receive, 'READY'); assert.equal(T.vs_app.http_app.interval, 10, 'inherited from the parent monitor');
  assert(T.vs_app.irule_maint.iRule.includes('pool /App1/vs_app/pool_app member'));
  assert.deepEqual(T.vs_app.dg_maint_ips.records, [{ key: '10.0.0.0/8' }, { key: '192.168.50.10', value: 'ops jump host' }]);
  assert.equal(T.vs_app_ssh.vs_app_ssh.class, 'Service_L4'); assert.equal(T.vs_app_ssh.vs_app_ssh.sourceAddress, '10.0.0.0/8');
  assert.deepEqual(T.vs_app.pool_app.members.map(m => m.ratio || 1), [2, 1]);
  assert(r.notes.some(x => x.kind === 'review' && /different client and server TCP profiles/.test(x.title)));
});
t('broken config: missing objects are reported, not invented', () => {
  const r = S('Broken config'), K = k => r.notes.filter(x => x.kind === k).map(x => x.title).join('\n');
  assert(/pool_shop_v2 is not in this config/.test(K('skip'))); assert(/policy_api is a draft/.test(K('skip'))); assert(/pool_archive is not in this config/.test(K('skip')));
  assert(/The LTM viewer finds 19 errors/.test(K('review')));
  const D = r.decl.declaration.Converted; assert(!JSON.stringify(D).includes('pool_shop_v2'));
});
t('Common tenant puts everything in Shared', () => {
  const r = conv(X.AS3_SAMPLES[0].text, { tenant: 'Common' }), T = r.decl.declaration.Common;
  assert.deepEqual(Object.keys(T).filter(k => k !== 'class'), ['Shared']); assert(T.Shared.vs_www_https);
});
t('unused pools are optional', () => {
  const cfg = X.AS3_SAMPLES[0].text + 'ltm pool /Common/pool_spare {\n    members {\n        /Common/10.9.9.9:80 {\n            address 10.9.9.9\n        }\n    }\n    monitor /Common/tcp\n}\n';
  assert(!JSON.stringify(conv(cfg).decl).includes('pool_spare'));
  const r = conv(cfg, { unused: true }); assert.deepEqual(r.decl.declaration.Converted.Shared.pool_spare.monitors, ['tcp']);
});
t('output is valid JSON and large configs are quick', () => {
  let s = '';
  for (let i = 0; i < 600; i++) s += `ltm pool /Common/p${i} {\n    members {\n        /Common/10.0.${i >> 8}.${i & 255}:80 {\n            address 10.0.${i >> 8}.${i & 255}\n        }\n    }\n    monitor /Common/http\n}\nltm virtual /Common/v${i} {\n    destination /Common/172.16.${i >> 8}.${i & 255}:80\n    ip-protocol tcp\n    pool /Common/p${i}\n    profiles {\n        /Common/http { }\n        /Common/tcp { }\n    }\n    source-address-translation {\n        type automap\n    }\n}\n`;
  const a = Date.now(), r = conv(s), ms = Date.now() - a;
  console.log(`     ${(s.length / 1e6).toFixed(2)} MB, ${r.stats.services} services in ${ms} ms`);
  assert.equal(r.stats.services, 600); assert(ms < 4000); JSON.parse(JSON.stringify(r.decl));
});
console.log(`${n} passed`);
