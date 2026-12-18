// npm run test:dns
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ buildDns, resolveDns, dnsMarkdown, DNS_SAMPLES, dnsUnit })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const S = X.DNS_SAMPLES[0], D = X.buildDns(S.gtm, S.units, { ldns: S.ldns }), W = k => D.wideips.find(x => `${x.w.rtype} ${x.w.name}` === k);

t('GTM virtual servers are joined to the LTM virtual servers behind them', () => {
  const l = D.links.get('vs:/Common/bigip_west:/Common/vs_www_443'); assert(l.found); assert.equal(l.unit.name, 'bigip-west'); assert.equal(l.v.name, '/Common/vs_www_443'); assert(l.ok);
  assert.equal(D.links.get('vs:/Common/bigip_east:/Common/vs_www_v6').v.name, '/Common/vs_www_v6', 'IPv6 destinations too');
  assert.equal(D.links.get('vs:/Common/bigip_east:/Common/vs_www2_443').found, false);
});
t('what LTM cannot serve is down in GTM, and the answer moves', () => {
  assert.deepEqual([...D.down], ['vs:/Common/bigip_east:/Common/vs_api_443']);
  assert.equal(W('a /Common/api.example.com').now, '198.51.100.20'); assert.equal(W('a /Common/api.example.com').cfg, '203.0.113.20'); assert(W('a /Common/api.example.com').changed);
  const r = X.resolveDns(D, { name: 'api.example.com' }); assert.equal(r.changed, '203.0.113.20'); assert.equal(r.ltm[0].unit, 'bigip-west'); assert.equal(r.ltm[0].state, 'ok');
});
t('problems: down behind GTM, no LTM virtual server', () => {
  const T = D.issues.map(i => `${i.sev} ${i.title}`).join('\n');
  assert(/error vs_api_443 on GTM server bigip_east would be down: the live state says vs_api_443 is offline/.test(T)); assert(/warn No LTM virtual server for vs_www2_443 on GTM server bigip_east/.test(T));
  assert(!/vs_www_443|vs_www_v6/.test(T));
});
t('topology needs the client DNS server', () => {
  assert.equal(X.buildDns(S.gtm, S.units).wideips.find(x => x.w.name === '/Common/www.example.com' && x.w.rtype === 'a').now, 'depends on the client DNS server');
  assert.equal(W('a /Common/www.example.com').now, '203.0.113.10, 203.0.113.11');
});
t('a pool with no member up in the config also counts, without live state', () => {
  const east = X.dnsUnit('bigip-east.example.com', '10.10.0.10', '203.0.113', '2001:db8:10::10').replace('ltm pool /Common/pool_api {\n    members {\n        /Common/10.1.20.21:443 {\n            address 10.1.20.21\n        }\n    }', 'ltm pool /Common/pool_api {\n    members {\n        /Common/10.1.20.21:443 {\n            address 10.1.20.21\n            session user-disabled\n        }\n    }');
  const D2 = X.buildDns(S.gtm, [{ name: 'east', text: east }, S.units[1]]);
  assert(D2.down.has('vs:/Common/bigip_east:/Common/vs_api_443')); assert(/would be down: pool: no member is available/.test(D2.issues[0].title));
});
t('GTM alone: same answers, no join problems', () => { const G = X.buildDns(S.gtm, [], { ldns: S.ldns }); assert.deepEqual(G.issues, []); assert.equal(G.wideips.find(x => /api/.test(x.w.name)).now, '203.0.113.20'); assert.equal(X.resolveDns(G, { name: 'api.example.com' }).ltm[0].state, 'info'); });
t('Markdown', () => { const md = X.dnsMarkdown(D); assert(md.startsWith('# DNS end to end')); assert(/\| api.example.com \| A \| 198.51.100.20 \| 203.0.113.20 \|/.test(md)); });
console.log(`${n} passed`);
