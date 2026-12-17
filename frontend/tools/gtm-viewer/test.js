// npm run test:gtm
const fs = require('fs'), assert = require('assert'), D = __dirname;
const src = fs.readFileSync(D + '/../apm-visualizer/core.js', 'utf8').split('/* ---------- 2.')[0] + fs.readFileSync(D + '/gtm.js', 'utf8') + fs.readFileSync(D + '/samples.js', 'utf8');
eval(src.replace(/^const /gm, 'var '));
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const ans = r => r.result.kind === 'answer' ? r.result.opts.flatMap(o => o.answers.map(a => a.text)).join(',') : r.result.kind;
const q = (M, name, type = 'a', ldns = {}, down = []) => resolve(M, { name, type, ldns, down: new Set(down) });
const S = name => buildModel(SAMPLES.find(s => s.name === name).text);

t('healthy samples have no errors or warnings', () => {
  for (const s of SAMPLES.slice(0, 2)) { const M = buildModel(s.text); assert.deepEqual(M.warnings, []); assert.deepEqual(M.issues.filter(i => i.sev !== 'info').map(i => i.title), [], s.name); }
});
t('broken sample finds each planted fault', () => {
  const M = S('Broken config'), T = M.issues.filter(i => i.sev !== 'info').map(i => i.title).join('\n');
  for (const re of [/pool_shop_eu1, which does not exist/, /topology, but no topology record names its pools/, /last-resort pool that does not exist/, /legacy.example.com \(A\) has no pools/, /More than one A wide IP answers for www.shop.example.com/, /CNAME loop/,
    /no member that can come up/, /fallback-ip as its fallback mode, but has no fallback IP/, /vs_shop_new, which server bigip_ny does not have/, /has an IPv4 address/, /https_shop, which does not exist/, /share address 10.50.0.10/, /DC_London, which does not exist/,
    /timeout \(30s\) is not longer than interval/, /TTL of 0/, /TTL of 86400/, /no health monitor/, /without the bigip monitor/, /DC_Paris is disabled/, /pool_shop_maint, which does not exist/]) assert(re.test(T), 'missing: ' + re);
  assert.deepEqual(M.warnings, []);
});
t('topology picks the pool for the client region', () => {
  const M = S('Two data centers');
  assert.equal(ans(q(M, 'www.example.com', 'a', { ip: '10.2.3.4' })), '198.51.100.10');
  assert.equal(ans(q(M, 'www.example.com', 'a', { ip: '10.1.3.4' })), '203.0.113.10,203.0.113.11');
  assert.equal(ans(q(M, 'www.example.com', 'a', { ip: '8.8.8.8' })), '203.0.113.10,203.0.113.11|198.51.100.10'.split('|').join(','), 'catch-all /0 ties');
  assert.equal(ans(q(M, 'www.example.com', 'a', { ip: '1.1.1.1', continent: 'AS' })), '198.51.100.10');
  assert.equal(ans(q(M, 'WWW2.Example.com.', 'a', { ip: '10.1.3.4' }, ['dc:/Common/DC_East'])), '198.51.100.10', 'alias, case and trailing dot; east down');
  assert.equal(ans(q(M, 'www.example.com', 'aaaa', { ip: '2001:db8::5', continent: 'EU' })), '2001:db8:10::10');
});
t('failover, last resort, fallback IP and return to DNS', () => {
  const M = S('Active and standby');
  assert.equal(ans(q(M, 'portal.example.com')), '172.16.10.11,172.16.10.12');
  assert.equal(ans(q(M, 'portal.example.com', 'a', {}, ['vs:/Common/web_primary:/Common/web1', 'vs:/Common/web_primary:/Common/web2'])), '172.16.20.11,172.16.20.12');
  assert.equal(ans(q(M, 'portal.example.com', 'a', {}, ['dc:/Common/DC_Primary', 'dc:/Common/DC_DR'])), '192.0.2.250');
  assert.equal(ans(q(M, 'portal.example.com', 'a', {}, ['server:/Common/web_primary', 'vs:/Common/web_dr:/Common/web1', 'vs:/Common/web_dr:/Common/web2'])), '172.16.20.250', 'sorry server is up');
  const r = q(M, 'vpn.example.com'); assert.equal(ans(r), '172.16.10.40,172.16.20.40'); assert(r.result.rotate);
  assert.equal(ans(q(M, 'example.com', 'mx')), 'mx1.example.com,mx2.example.com');
  assert.equal(ans(q(M, 'nothing.example.com')), 'nomatch');
  const M2 = S('Two data centers');
  assert.equal(ans(q(M2, 'api.example.com', 'a', {}, ['vs:/Common/bigip_east:/Common/vs_api_443', 'vs:/Common/bigip_west:/Common/vs_api_443'])), 'none');
  assert.equal(ans(q(M2, 'static.example.com')), 'static.example.com.cdn.example.net');
  assert.equal(ans(q(M2, 'www.example.com', 'a', {}, ['dc:/Common/DC_East', 'dc:/Common/DC_West'])), 'none');
});
t('broken sample answers what BIG-IP would', () => {
  const M = S('Broken config');
  assert.equal(ans(q(M, 'legacy.example.com')), 'dns');
  assert.equal(ans(q(M, 'shop.example.com', 'a', { ip: '10.0.0.1' })), 'none', 'topology with no records scores every pool 0');
  assert.equal(ans(q(M, 'shop-new.example.com')), '203.0.113.80');
});
t('one-line tmsh output', () => {
  const M = buildModel(`gtm datacenter /Common/dc1 { }
gtm server /Common/s1 { addresses { 10.0.0.1 { device-name x } } datacenter /Common/dc1 monitor /Common/bigip product bigip virtual-servers { /Common/v1 { destination 192.0.2.1:80 } /Common/v2 { destination 192.0.2.2:80 } } }
gtm pool a /Common/p1 { load-balancing-mode ratio members { /Common/s1:/Common/v1 { member-order 0 ratio 3 } /Common/s1:/Common/v2 { member-order 1 ratio 1 } } monitor /Common/http }
gtm wideip a /Common/one.example.com { aliases { one-alias.example.com } pool-lb-mode round-robin pools { /Common/p1 { order 0 } } }`);
  assert.deepEqual(M.warnings, []);
  const p = M.pools.get('pool:a:/Common/p1'); assert.equal(p.members.length, 2); assert.equal(p.members[0].ratio, 3); assert.equal(p.lb, 'ratio');
  assert.deepEqual(M.wideips.get('wideip:a:/Common/one.example.com').aliases, ['one-alias.example.com']);
  assert.equal(ans(q(M, 'one-alias.example.com')), '192.0.2.1,192.0.2.2');
  assert.deepEqual(M.issues.filter(i => i.sev === 'error'), []);
});
t('older untyped syntax, no partitions, ip:port members', () => {
  const M = buildModel(`gtm datacenter dc1 { }
gtm server s1 {
    addresses { 10.0.0.1 { } }
    datacenter dc1
    monitor bigip
    virtual-servers {
        v1 { destination 192.0.2.1:443 }
    }
}
gtm pool p1 {
    members {
        192.0.2.1:443 { order 0 }
    }
}
gtm wideip old.example.com {
    pools {
        p1 { order 0 }
    }
}`);
  assert.deepEqual(M.warnings, []);
  assert.equal(M.pools.get('pool:a:/Common/p1').members[0].vsId, 'vs:/Common/s1:/Common/v1');
  assert.equal(ans(q(M, 'old.example.com')), '192.0.2.1');
  assert.deepEqual(M.issues.filter(i => i.sev === 'error').map(i => i.title), []);
});
t('wildcards, CNAME fallback type and disabled objects', () => {
  const M = buildModel(`gtm datacenter /Common/d { }
gtm server /Common/s { addresses { 10.0.0.1 { } } datacenter /Common/d monitor /Common/bigip virtual-servers { /Common/v { destination 192.0.2.9:80 } /Common/off { destination 192.0.2.10:80 disabled } } }
gtm pool a /Common/p { load-balancing-mode global-availability members { /Common/s:/Common/off { member-order 0 } /Common/s:/Common/v { member-order 1 } } }
gtm pool cname /Common/c { members { elsewhere.example.net { member-order 0 } } }
gtm wideip a /Common/*.apps.example.com { pools { /Common/p { order 0 } } }
gtm wideip a /Common/exact.apps.example.com { disabled pools { /Common/p { order 0 } } }
gtm wideip cname /Common/go.example.com { pools { /Common/c { order 0 } } }`);
  assert.equal(ans(q(M, 'foo.apps.example.com')), '192.0.2.9', 'skips the disabled first member');
  assert.equal(ans(q(M, 'exact.apps.example.com')), 'dns', 'exact name wins over wildcard, and it is disabled');
  assert.equal(ans(q(M, 'go.example.com', 'aaaa')), 'elsewhere.example.net');
});
t('IP helpers', () => {
  assert(ipIn(parseIp('10.1.2.3'), parseCidr('10.0.0.0/8'))); assert(!ipIn(parseIp('11.1.2.3'), parseCidr('10.0.0.0/8')));
  assert(ipIn(parseIp('2001:db8::1'), parseCidr('2001:db8::/32'))); assert(!ipIn(parseIp('10.1.1.1'), parseCidr('2001:db8::/32')));
  assert(ipIn(parseIp('::ffff:10.0.0.1'), parseCidr('::ffff:0:0/96'))); assert.equal(parseIp('300.1.1.1'), null); assert.equal(parseIp('1::2::3'), null);
  assert.deepEqual(splitDest('2001:db8::1.443'), { ip: '2001:db8::1', port: '443' }); assert.deepEqual(splitDest('/Common/10.1.1.1%2:80'), { ip: '10.1.1.1', port: '80' });
});
t('large config stays fast', () => {
  let s = 'gtm datacenter /Common/dc1 { }\ngtm datacenter /Common/dc2 { }\n';
  for (let i = 0; i < 40; i++) { s += `gtm server /Common/s${i} {\n    addresses { 10.${i}.0.1 { } }\n    datacenter /Common/dc${i % 2 + 1}\n    monitor /Common/bigip\n    virtual-servers {\n`; for (let j = 0; j < 50; j++) s += `        /Common/v${j} { destination 172.${i}.${j}.1:443 }\n`; s += '    }\n}\n'; }
  for (let i = 0; i < 2000; i++) s += `gtm pool a /Common/p${i} {\n    members {\n        /Common/s${i % 40}:/Common/v${i % 50} { member-order 0 }\n        /Common/s${(i + 1) % 40}:/Common/v${i % 50} { member-order 1 }\n    }\n    monitor /Common/https\n}\ngtm wideip a /Common/w${i}.example.com {\n    pools { /Common/p${i} { order 0 } }\n}\n`;
  const a = Date.now(), M = buildModel(s), ms = Date.now() - a;
  console.log(`     ${(s.length / 1e6).toFixed(1)} MB, ${M.objects.length} objects, ${M.issues.length} issues in ${ms} ms`);
  assert.equal(M.wideips.size, 2000); assert(ms < 4000);
  assert.equal(ans(q(M, 'w7.example.com')), '172.7.7.1,172.8.7.1');
});
console.log(`${n} passed`);
