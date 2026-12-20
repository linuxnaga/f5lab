// npm run test:search
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ readFleet, searchFleet, retire, parseQuery, ipHit, searchCsv, searchMarkdown, SEARCH_SAMPLES, LTM, FLEET })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 7).join('\n')); process.exitCode = 1; } };
const box = (name, text) => ({ name, files: [{ name: name + '.conf', text }] }), two = X.readFleet(X.SEARCH_SAMPLES[0].boxes), four = X.readFleet(X.SEARCH_SAMPLES[1].boxes);
const bare = s => s.replace(/^\/[^/]+\//, ''), H = (F, q) => X.searchFleet(F, q).boxes.flatMap(x => x.hits.map(h => `${x.b.name}:${h.kind} ${bare(h.name)}:${h.how}`));

t('addresses match whole, with ports, route domains and masks, in IPv4 and IPv6', () => {
  const h = (l, q) => X.ipHit(l, X.parseQuery(q));
  assert.equal(h('destination /Common/10.1.1.1:443', '10.1.1.1'), 'is'); assert.equal(h('destination /Common/10.1.1.10:443', '10.1.1.1'), ''); assert.equal(h('address 110.1.1.1', '10.1.1.1'), '');
  assert.equal(h('address 10.1.1.1%2', '10.1.1.1'), 'is'); assert.equal(h('address 10.1.1.1%2', '10.1.1.1%3'), ''); assert.equal(h('address 10.1.1.1%2', '10.1.1.1%2'), 'is');
  assert.equal(h('address 10.1.1.5/24', '10.1.1.5'), 'is'); assert.equal(h('address 10.1.1.5/24', '10.1.1.9'), 'covers'); assert.equal(h('network 10.1.0.0/255.255.0.0', '10.1.9.9'), 'covers');
  assert.equal(h('source 0.0.0.0/0', '10.1.1.1'), ''); assert.equal(h('if { [IP::addr [IP::client_addr] equals 10.1.1.1] }', '10.1.1.0/24'), 'is');
  assert.equal(h('destination /Common/2001:db8::1.443', '2001:db8::1'), 'is'); assert.equal(h('address 2001:db8:0:0::1', '2001:db8::1'), 'is'); assert.equal(h('address 2001:db8::2', '2001:db8::1'), ''); assert.equal(h('10.1.1.1.5', '10.1.1.1'), '');
  assert.equal(h('time 12:30:45', '2001:db8::1'), '');
});
t('finds a server on every box, and the virtual servers and DNS names it leads to', () => {
  const S = X.searchFleet(two, '10.1.20.11'), hits = S.boxes.flatMap(x => x.hits); assert.deepEqual(S.boxes.filter(x => x.hits.some(h => h.kind === 'ltm pool')).map(x => x.b.name), ['bigip-east', 'bigip-west']);
  const p = hits.find(h => h.kind === 'ltm pool' && h.name.endsWith('pool_www')); assert.deepEqual(p.reach.map(v => bare(v.name)).sort(), ['vs_www_443', 'vs_www_v6']); assert(p.wide.some(w => /^www\./.test(w)), p.wide.join());
});
t('a virtual address is found in the LTM config and in GTM', () => { const h = H(two, '203.0.113.20'); assert(h.some(x => x.startsWith('bigip-east:ltm virtual vs_api_443:is')) && h.some(x => /^gtm1:gtm server/.test(x)), h.join('\n')); });
t('text finds names and mentions', () => { const h = H(four, 'pool_web'); assert(h.includes('web-dc2.qkview:ltm pool pool_web:is') && h.some(x => /ltm virtual .*:uses$/.test(x)), h.join('\n')); });
t('secrets are neither shown nor found', () => {
  const F = X.readFleet([box('a', 'ltm monitor http /Common/m {\n    password hunter22\n    username bob\n}\nsys snmp {\n    communities {\n        /Common/c {\n            community-name s3cretcom\n        }\n    }\n}\n')]);
  assert.equal(X.searchFleet(F, 'hunter22').total, 0); assert.equal(X.searchFleet(F, 's3cretcom').total, 0); const S = X.searchFleet(F, 'password'); assert.equal(S.total, 1); assert(!/hunter22/.test(X.searchCsv(S) + X.searchMarkdown(S, null)));
});
t('taking the only member away stops the virtual server and the DNS answer behind it', () => {
  const F = X.readFleet(X.SEARCH_SAMPLES[0].boxes.slice(0, 2)), R = X.retire(F, '10.1.20.21'), e = R.boxes.find(x => x.b.name === 'bigip-east'), v = [...e.vss.values()];
  assert.deepEqual(v.map(x => [bare(x.v.name), x.level]), [['vs_api_443', 'down']]); assert(R.wide.some(w => /^api\./.test(w.w.name) && w.lost === 1), JSON.stringify(R.wide.map(w => [w.w.name, w.lost, w.of])));
});
t('taking one of two away leaves no spare; one of three keeps working', () => {
  const R = X.retire(two, '10.1.20.11'), v = R.boxes.flatMap(x => [...x.vss.values()]); assert(v.length === 4 && v.every(x => x.level === 'thin')); assert.equal(R.wide.length, 0);
  const W = X.readFleet([box('w', X.LTM.SAMPLES[0].text)]), r = X.retire(W, '10.1.20.11').boxes[0]; assert.equal(r.pools[0].level, 'ok'); assert.equal(r.vss.size, 0); assert(r.cmds[0].startsWith('tmsh modify ltm node /Common/web1 session user-disabled'));
});
t('a disabled member does not count as a spare', () => {
  const c = 'ltm pool /Common/p {\n    members {\n        /Common/10.0.0.1:80 {\n            address 10.0.0.1\n        }\n        /Common/10.0.0.2:80 {\n            address 10.0.0.2\n            session user-disabled\n        }\n    }\n}\nltm virtual /Common/v {\n    destination /Common/10.9.9.9:80\n    ip-protocol tcp\n    mask 255.255.255.255\n    pool /Common/p\n}\n';
  const F = X.readFleet([box('a', c)]); assert.equal([...X.retire(F, '10.0.0.1').boxes[0].vss.values()][0].level, 'down'); assert.equal(X.retire(F, '10.0.0.2').boxes[0].vss.size, 0);
});
t('a pool used only by an iRule affects part of the traffic', () => {
  const c = 'ltm pool /Common/a {\n    members {\n        /Common/10.0.0.1:80 {\n            address 10.0.0.1\n        }\n    }\n}\nltm pool /Common/b {\n    members {\n        /Common/10.0.0.5:80 {\n            address 10.0.0.5\n        }\n        /Common/10.0.0.6:80 {\n            address 10.0.0.6\n        }\n        /Common/10.0.0.7:80 {\n            address 10.0.0.7\n        }\n    }\n}\nltm rule /Common/r {\nwhen HTTP_REQUEST { if { [HTTP::uri] starts_with "/x" } { pool a } }\n}\nltm virtual /Common/v {\n    destination /Common/10.9.9.9:80\n    ip-protocol tcp\n    mask 255.255.255.255\n    pool /Common/b\n    rules {\n        /Common/r\n    }\n}\n';
  const F = X.readFleet([box('a', c)]), v = [...X.retire(F, '10.0.0.1').boxes[0].vss.values()]; assert.equal(v[0].level, 'part');
  const r = X.retire(F, 'b'); assert.equal([...r.boxes[0].vss.values()][0].level, 'down'); assert.equal([...X.retire(F, 'r').boxes[0].vss.values()][0].level, 'part');
});
t('a name nobody has is not something to take away', () => { assert.equal(X.retire(four, 'nothing-here').found, false); assert.equal(X.retire(four, ''), null); });
t('spreadsheet cells cannot become formulas', () => { const F = X.readFleet([box('a', 'ltm node /Common/n {\n    address 10.0.0.1\n    description "=cmd()"\n}\n')]); assert(!/(^|,)"=/.test(X.searchCsv(X.searchFleet(F, 'cmd')))); });
t('a thousand virtual servers are searched quickly', () => {
  let c = ''; for (let i = 0; i < 1000; i++) c += `ltm node /Common/n${i} {\n    address 10.${i >> 8}.${i & 255}.1\n}\nltm pool /Common/p${i} {\n    members {\n        /Common/n${i}:80 {\n            address 10.${i >> 8}.${i & 255}.1\n        }\n    }\n}\nltm virtual /Common/v${i} {\n    destination /Common/172.16.${i >> 8}.${i & 255}:80\n    ip-protocol tcp\n    mask 255.255.255.255\n    pool /Common/p${i}\n}\n`;
  const F = X.readFleet([box('a', c), box('b', c)]), t0 = Date.now(); assert.equal(X.searchFleet(F, '10.2.5.1').total, 4); X.retire(F, '10.2.5.1'); assert(Date.now() - t0 < 1500, `${Date.now() - t0} ms`);
});
console.log(n + ' passed');
