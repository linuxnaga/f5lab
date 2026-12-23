// npm run test:waftuner
const assert = require('assert'), fs = require('fs'), { script, html } = require('./build.js'), { out } = require('../shared/page-build.js');
const { M, SAMPLES } = new Function(`${script()}\nreturn { M: TUNER, SAMPLES: WAF_LOG_SAMPLES };`)();
let n = 0; const test = (name, f) => { try { f(); n++; } catch (e) { console.log(`FAIL ${name}\n${e.stack}`); process.exitCode = 1; } };
const kv = o => `ASM:${Object.entries({ unit_hostname: 'h', policy_name: '/Common/p', violations: 'Attack signature detected', request_status: 'blocked', ip_client: '198.51.100.1', method: 'GET', protocol: 'HTTPS', violation_rating: 2, ...o }).map(([k, v]) => `${k}="${String(v).replace(/"/g, '%22')}"`).join(',')}`;
const req = (l, body = '', type = 'application/x-www-form-urlencoded', extra = '') => `${l} HTTP/1.1\\r\\nHost: h.example\\r\\n${extra}${body ? `Content-Type: ${type}\\r\\n` : ''}\\r\\n${body}`;
const run = l => { const L = M.readLog(l.join('\n')), G = M.groupsOf(L); return { L, G }; }, crowd = (k, f) => Array.from({ length: k }, (_, i) => kv({ ip_client: `198.51.100.${i + 1}`, support_id: i, ...f(i) }));
const S = run([SAMPLES[0].text]), g = t => S.G.find(x => x.title.includes(t)) || assert.fail(t);

test('key-value lines, wrapped over lines as in the F5 documents', () => {
  const L = M.readLog('<131>Sep 19 13:52:30 bigip-4.example.com\nASM:unit_hostname="bigip-4.example.com",\nmanagement_ip_address="192.0.2.34",policy_name="shop",\nviolations="Attack signature detected",support_id="18205",\nrequest_status="blocked",response_code="0",ip_client="10.4.1.101",method="GET",protocol="HTTP",query_string="",\nsig_ids="200021069",sig_names="Automated client access %22wget%22",\ndate_time="2026-09-19 13:52:29",geo_location="N/A",username="N/A",uri="/",\nrequest="GET / HTTP/1.0\\r\\nUser-Agent: Wget/1.12 (linux-gnu)\\r\\nAccept: \n*/*\\r\\n\\r\\n"\n');
  assert.deepStrictEqual([L.events.length, L.skipped], [1, 0]); const e = L.events[0]; assert.deepStrictEqual([e.ip, e.policy, e.sigs, e.geo, e.user, e.agent, e.proto, e.viols], ['10.4.1.101', 'shop', [{ id: '200021069', name: 'Automated client access "wget"' }], '', '', 'Wget/1.12 (linux-gnu)', 'http', ['VIOL_ATTACK_SIGNATURE']]);
});
test('ArcSight CEF', () => {
  const L = M.readLog('<131>Sep 19 13:53:34 h ASM:CEF:0|F5|ASM|11.3.0|200021069|Automated client access "wget"|5|dvchost=h dvc=192.0.2.34 cs1=shop cs1Label=policy_name cs2=/Common/c cs2Label=http_class_name externalId=77 act=blocked cn1=0 cn1Label=response_code src=10.4.1.101 spt=52975 dst=10.4.1.200 dpt=80 requestMethod=GET app=HTTP rt=Sep 19 2026 13:53:33 cs4=Non-browser Client cs4Label=attack_type c6a4=N/A c6a4Label=ip_address_intelligence msg=N/A suser=N/A request=/a?src\\=1 cs3Label=full_request cs3=GET /a?src=1 act=2 HTTP/1.0\\r\\nUser-Agent: Wget/1.12\\r\\n\\r\\n');
  const e = L.events[0]; assert.deepStrictEqual([e.id, e.status, e.policy, e.ip, e.sigs[0].id, e.user, e.ipi, e.path, new Date(e.at).toISOString()], ['77', 'blocked', 'shop', '10.4.1.101', '200021069', '', '', '/a', '2026-09-19T13:53:33.000Z']);
});
test('CSV with a header line', () => { const L = M.readLog('ip_client,violations,uri,request,policy_name\n10.0.0.1,Illegal file type,/a.webp,"GET /a.webp HTTP/1.1\nHost: ""x""",p\n'); assert.deepStrictEqual([L.events.length, L.events[0].path, L.events[0].viols[0]], [1, '/a.webp', 'VIOL_FILETYPE']); });
test('other lines are counted, not read', () => { const L = M.readLog('hello\nMar  1 sshd[1]: x\n' + kv({})); assert.deepStrictEqual([L.events.length, L.skipped], [1, 2]); });
test('violation details name the parameter around the match', () => {
  const buf = Buffer.from('provider=1122&range=2years&startDate=/..%255c../').toString('base64'), d = M.details(`<?xml version='1.0'?><BAD_MSG><request-violations><violation><viol_index>42</viol_index><viol_name>VIOL_ATTACK_SIGNATURE</viol_name><context>request</context><sig_data><sig_id>200007002</sig_id><kw_data><buffer>${buf}</buffer><offset>38</offset><length>8</length></kw_data></sig_data></violation></request-violations></BAD_MSG>`);
  assert.deepStrictEqual(d, [{ viol: 'VIOL_ATTACK_SIGNATURE', sig: '200007002', place: { in: 'param', name: 'startDate' }, match: '..%255c.' }]);
  const h = Buffer.from('User-Agent: Wget/1.12 (linux-gnu)\r\nAccept: */*\r\n').toString('base64'); assert.deepStrictEqual(M.details(`<violation><viol_name>VIOL_ATTACK_SIGNATURE</viol_name><sig_data><sig_id>1</sig_id><kw_data><buffer>${h}</buffer><offset>0</offset><length>16</length></kw_data></sig_data></violation>`)[0].place, { in: 'header', name: 'User-Agent' });
});
test('secrets are not kept', () => { const { L } = run([kv({ request: req('POST /login?token=abc123xyz', 'user=bob&password=hunter2&note=Bearer abcdefghijkl', undefined, 'Authorization: Basic Zm9vOmJhcg==\\r\\nCookie: sid=topsecret1\\r\\n') })]), s = JSON.stringify(L); for (const x of ['hunter2', 'abc123xyz', 'topsecret1', 'Zm9vOmJhcg', 'abcdefghijkl']) assert(!s.includes(x), x); assert(s.includes('bob')); });

test('the sample sorts into what it was made to show', () => {
  const v = Object.fromEntries(['select from', 'Illegal file type', 'Illegal method', 'meta character', 'wget', 'HTTP protocol', 'UNION SELECT', 'always true', 'JNDI', 'Threat campaign'].map(t => [t, g(t).verdict]));
  assert.deepStrictEqual(v, { 'select from': 'fp', 'Illegal file type': 'fp', 'Illegal method': 'fp', 'meta character': 'fp', wget: 'look', 'HTTP protocol': 'look', 'UNION SELECT': 'look', 'always true': 'attack', JNDI: 'attack', 'Threat campaign': 'attack' });
  assert.deepStrictEqual([g('select from').at.name, g('select from').events.length, g('UNION SELECT').mixed], ['comment', 14, true]);
});
test('prose about unions is not SQL injection, and SQL with comments is', () => { const bad = q => run([kv({ request: req(`GET /s?q=${encodeURIComponent(q)}`) })]).L.events[0].bad; assert.deepStrictEqual(bad('european union rules on how to select a supplier'), []); for (const q of ["1' UNION SELECT 1", '1 union/**/all/**/select 2', 'union(select 1)', "x' or '1'='1", '../../etc/passwd', '${jndi:ldap://x}', '%2e%2e%2f%2e%2e%2f']) assert(bad(q).length, q); });
test('one busy client is not a crowd', () => { const { G } = run(Array.from({ length: 40 }, (_, i) => kv({ violations: 'Illegal method', method: 'PUT', uri: '/x', date_time: `2026-01-0${1 + i % 9} 10:00:00`, violation_rating: 3 }))); assert.strictEqual(G[0].verdict, 'look'); });
test('a high rating argues against a false positive', () => { const { G } = run(crowd(6, i => ({ violations: 'Illegal URL', uri: '/x', violation_rating: 5 }))); assert.notStrictEqual(G[0].verdict, 'fp'); });
test('a client that tries many attacks is a scanner in all it does', () => { const { L } = run([...["/a?x='+or+'1'='1", '/b?x=../../../etc/passwd', '/c?x=<script>', '/d?x=;cat+/etc/passwd', '/e?x=plain'].map(u => kv({ request: req(`GET ${u}`) }))]); assert.deepStrictEqual(L.events.at(-1).attack, ['a client that tries many attacks']); });
test('behind one proxy, clients are told apart by X-Forwarded-For', () => { const { L, G } = run(Array.from({ length: 6 }, (_, i) => kv({ ip_client: '10.0.0.1', x_forwarded_for_header_value: `198.51.100.${i}`, violations: 'Illegal method', method: 'PUT', uri: '/x' }))); assert(L.proxied); assert.deepStrictEqual([G[0].clients, G[0].verdict], [6, 'fp']); });

test('an exception is for one check in one place', () => {
  const m = g('select from').draft.mods; assert.deepStrictEqual(m, [{ action: 'update-append', entityType: 'parameter', entity: { name: 'comment', level: 'url', url: { name: '/support/ticket', method: '*', protocol: 'https', type: 'explicit' } }, entityChanges: { type: 'explicit', performStaging: false, signatureOverrides: [{ signatureId: 200002147, enabled: false }], attackSignaturesCheck: true }, description: 'False positive: signature 200002147 on parameter comment of /support/ticket' }]);
  const p = g('Illegal method').draft.mods[0]; assert.deepStrictEqual([p.entity.name, p.entityChanges.methodOverrides, p.entityChanges.type], ['/api/orders/*', [{ method: 'PATCH', allowed: true }], 'wildcard']);
  assert.deepStrictEqual(g('meta character').draft.mods[0].entityChanges.valueMetacharOverrides, [{ metachar: '0x27', isAllowed: true }]);
});
test('nothing is ever switched off for the whole policy', () => { for (const x of S.G) for (const m of x.draft.mods || []) { assert(['parameter', 'url', 'filetype', 'header', 'cookie'].includes(m.entityType), m.entityType); assert(!('enforcementMode' in m.entityChanges)); assert.notStrictEqual(m.entity.name, '*'); assert.notStrictEqual(m.entityChanges.attackSignaturesCheck, false); } });
test('no exception without a place, for a campaign, or for a policy-wide check', () => {
  assert.match(g('Threat campaign').draft.none, /keep it blocking/); assert.match(g('HTTP protocol').draft.none, /whole policy/);
  const { G } = run(crowd(6, () => ({ sig_ids: '200000001', sig_names: 'Some thing (Parameter)', request: req('GET /x?a=1;2&b=3;4') }))); assert.match(G[0].draft.none, /does not say in which parameter/);
});
test('a length limit follows the longest legitimate request, not the attack', () => { const { G } = run([...crowd(5, i => ({ violations: 'Illegal query string length', uri: '/x.php', query_string: 'q='.padEnd(300 + i, 'a') })), kv({ ip_client: '203.0.113.9', violations: 'Illegal query string length', uri: '/x.php', query_string: `q=../../${'a'.repeat(5000)}` })]); assert.strictEqual(G[0].draft.mods[0].entityChanges.queryStringLength, 384); });
test('the effect counts who gets through, and warns about attacks', () => {
  const ids = t => S.G.filter(x => t.includes(x.verdict) && x.draft.mods).map(x => x.id), a = M.effect(S.L, S.G, ids(['fp'])); assert.deepStrictEqual([a.freed, a.freedBad.length], [36, 0]);
  const b = M.effect(S.L, S.G, [...ids(['fp']), g('UNION SELECT').id]); assert.deepStrictEqual([b.freed, b.freedBad.length], [40, 1]);
});
test('two exceptions for one parameter become one entry', () => { const l = crowd(6, () => ({ sig_ids: '200000001,200000002', sig_names: 'A (Parameter),B (Parameter)', request: req('GET /x?a=1;2') })), { G } = run(l), P = M.modifications(G, G.map(x => x.id)); assert.deepStrictEqual([P.length, P[0].modifications.length, P[0].modifications[0].entityChanges.signatureOverrides.map(x => x.signatureId)], [1, 1, [200000001, 200000002]]); });
test('long hostile input is read quickly', () => { const t = Date.now(); M.readLog(kv({ request: `GET /${'../'.repeat(5e4)}?${'a=b&'.repeat(5e4)}`, violation_details: `<violation>${'<sig_data>'.repeat(3e4)}` })); M.readLog('a="'.repeat(7e4)); M.readLog(`ASM:CEF:0|F5|ASM|1|2|3|4|${' cs1'.repeat(5e4)}`); M.readLog(kv({ uri: '/'.repeat(1e5), request: `X ${'union '.repeat(3e4)}` })); assert(Date.now() - t < 3000, `${Date.now() - t} ms`); });
test('names from the log cannot reach Object.prototype', () => { const { G } = run(crowd(4, () => ({ violations: 'constructor', uri: '/__proto__' }))); assert.strictEqual(G[0].title, 'constructor'); });
test('the page is built from these sources and stays offline', () => { const h = fs.readFileSync(out('waf-tuner.html'), 'utf8'); assert.strictEqual(h, html()); assert.match(h, /connect-src 'none'/); });
console.log(`${n} passed`);
