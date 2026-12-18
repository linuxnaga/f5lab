// npm run test:afm
const assert = require('assert'), { script } = require('./build.js');
const X = eval(script() + '\n;({ buildFw, flowTest, fwMarkdown, covers, addrRange, FW_SAMPLES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 6).join('\n')); process.exitCode = 1; } };
const S = name => X.buildFw(X.FW_SAMPLES.find(s => s.name === name).text);
const T = F => F.findings.map(f => f.sev + ' ' + f.title).join('\n');
const pol = (rules, extra = '') => X.buildFw(`security firewall policy /Common/p {\n    rules {\n${rules}\n    }\n}\nltm virtual /Common/vs {\n    destination /Common/10.0.0.10:443\n    ip-protocol tcp\n    fw-enforced-policy /Common/p\n}\n${extra}`);

t('policies with problems: every planted fault', () => {
  const F = S('Policies with problems'), s = T(F);
  for (const re of [/error Policy legacy_policy, rule allow_partners uses address list partner_nets, which does not exist/, /error Policy dns_policy, rule allow_all allows all traffic/,
    /warn Policy web_policy, rule block_bad_host never matches/, /warn Policy web_policy, rule allow_admin opens SSH \(22\), RDP \(3389\) to any source/, /warn Policy dns_policy, rule reject_rest never matches/,
    /info Policy web_policy, rule allow_https_again is redundant/, /info Policy web_policy, rule temp_debug is disabled/, /info Policy web_policy, rule deny_all blocks without logging/,
    /info Policy legacy_policy is not enforced or staged anywhere/, /info Policy new_policy is only staged/, /info Address list old_partners is not used/]) assert(re.test(s), 'missing: ' + re);
  assert(!/global_policy is not enforced/.test(s), 'global-rules enforces it'); assert(!/admins is not used|internal_nets is not used|blocked_countries is not used/.test(s), 'nested and rule-list use counts');
  assert(!/block_geo.*never|allow_icmp.*never/.test(s), 'geo and ICMP rules are not judged');
  assert.equal(F.defaultAction, 'drop'); assert.equal(F.contexts.length, 6);
});
t('clean policy has no findings', () => assert.deepEqual(S('Clean policy').findings.map(f => f.title), []));
t('address and port sets: CIDR, ranges, IPv6, nesting, loops', () => {
  assert.deepEqual(X.addrRange('10.1.2.3/24').r, [167838208n, 167838463n]); assert.deepEqual(X.addrRange('10.0.0.9-10.0.0.1').r, [167772161n, 167772169n]);
  assert.equal(X.addrRange('2001:db8::/32').fam, 128); assert.equal(X.addrRange('10.0.0.1%3').r[0], 167772161n); assert.equal(X.addrRange('nope'), null);
  const F = X.buildFw(`security firewall address-list /Common/a { address-lists { /Common/b } addresses { 10.0.0.0/25 { } } }
security firewall address-list /Common/b { address-lists { /Common/a } addresses { 10.0.0.128/25 { } } }
security firewall policy /Common/p { rules { r1 { action accept source { addresses { 10.0.0.0/24 { } } } } r2 { action drop log yes source { address-lists { /Common/a } } } } }
`);
  assert(/r2 never matches/.test(T(F)), 'a + b loop resolves to the whole /24, which r1 covers');
});
t('shadowing needs every field covered', () => {
  const s = T(pol(`        a { action accept ip-protocol tcp destination { ports { 443 { } } } }
        b { action drop log yes ip-protocol udp destination { ports { 443 { } } } }
        c { action drop log yes ip-protocol tcp destination { ports { 400-500 { } } } }
        d { action drop log yes ip-protocol tcp source { addresses { 10.0.0.0/8 { } } } destination { ports { 443 { } } } }
        e { action drop log yes ip-protocol tcp source { vlans { /Common/ext } } destination { ports { 443 { } } } }
        f { action drop log yes }`));
  assert(!/rule b never|rule c never/.test(s), 'udp, and a wider port range, are not covered'); assert(/rule d never matches/.test(s)); assert(/rule e never matches/.test(s)); assert(!/rule f never/.test(s));
  const v = T(pol(`        a { action accept source { vlans { /Common/ext } } }\n        b { action drop log yes }`)); assert(!/never/.test(v), 'a VLAN-limited rule does not cover all traffic');
});
t('scheduled and disabled rules shadow nothing', () => {
  const s = T(pol(`        a { action accept schedule /Common/night }\n        b { action accept status disabled }\n        c { action drop log yes }`));
  assert(!/rule c never|rule c is redundant/.test(s)); assert(/rule b is disabled/.test(s));
});
t('admin ports from any source, only for accepts', () => {
  const s = T(pol(`        a { action accept ip-protocol tcp destination { ports { 3300-3400 { } } } }\n        b { action drop log yes ip-protocol tcp destination { ports { 22 { } } } }\n        c { action accept ip-protocol tcp source { addresses { 10.0.0.0/8 { } } } destination { ports { 22 { } } } }`));
  assert(/rule a opens MySQL \(3306\), RDP \(3389\) to any source/.test(s)); assert(!/rule b opens|rule c opens/.test(s));
});
t('flow test: contexts, decisive accept, reject, staged, default action', () => {
  const F = S('Policies with problems'), f = q => X.flowTest(F, q);
  let r = f({ src: '203.0.113.66', dst: '10.1.10.100', proto: 'tcp', dport: 443 }); assert.equal(r.target.name, '/Common/vs_web'); assert(r.steps.some(s => /allow_web accepts it/.test(s.t)), 'the shadowed drop never runs');
  r = f({ src: '10.5.5.5', dst: '10.1.10.53', proto: 'udp', dport: 53 }); assert.equal(r.verdict, 'allowed'); assert(/allow_internal/.test(r.by)); assert(!r.steps.some(s => /vs_dns/.test(s.t) && s.s === 'ok'), 'later contexts skipped');
  r = f({ src: '8.8.8.8', dst: '10.1.10.53', proto: 'tcp', dport: 53 }); assert.equal(r.verdict, 'allowed'); assert(/allow_all/.test(r.by));
  r = f({ src: '8.8.8.8', dst: '10.1.10.5', proto: 'tcp', dport: 22 }); assert.equal(r.target.name, '/Common/self_external'); assert.equal(r.verdict, 'allowed'); assert(/allow_admin/.test(r.by), 'SSH from anywhere reaches the self IP');
  r = f({ src: '8.8.8.8', dst: '10.1.10.5', proto: 'tcp', dport: 8080 }); assert.equal(r.verdict, 'blocked'); assert(/deny_all/.test(r.by));
  r = f({ src: '8.8.8.8', dst: '10.9.9.9', proto: 'tcp', dport: 80 }); assert.equal(r.verdict, 'default drop', 'nothing matched anywhere');
});
t('flow test: staged drop is only logged; management port; bad input', () => {
  const F = S('Policies with problems');
  let r = X.flowTest(F, { src: '8.8.8.8', dst: '10.9.9.9', proto: 'tcp', dport: 23 }); assert(r.steps.some(s => /staged policy new_policy rule drop_telnet would drop it/.test(s.t))); assert.notEqual(r.verdict, 'blocked');
  r = X.flowTest(F, { src: '10.50.0.7', dst: '192.0.2.1', proto: 'tcp', dport: 22, target: 'management' }); assert.equal(r.verdict, 'allowed'); assert(r.steps.some(s => /allow_admins_ssh accepts it/.test(s.t)));
  r = X.flowTest(F, { src: '8.8.8.8', dst: '192.0.2.1', proto: 'tcp', dport: 22, target: 'management' }); assert.equal(r.verdict, 'blocked');
  assert(X.flowTest(F, { src: 'x', dst: '1.1.1.1' }).error); assert(X.flowTest(F, { src: '::1', dst: '1.1.1.1' }).error);
});
t('rule lists expand in place, and a missing one is reported', () => {
  const F = pol(`        a { rule-list /Common/rl }\n        b { rule-list /Common/gone }\n        c { action drop log yes }`, `security firewall rule-list /Common/rl { rules { x { action accept ip-protocol tcp destination { ports { 443 { } } } } } }\n`);
  assert.deepEqual(F.policies.get('/Common/p').flat.map(r => r.name), ['x', 'c']); assert(/rule b uses rule list gone, which does not exist/.test(T(F)));
  assert.equal(X.flowTest(F, { src: '1.2.3.4', dst: '10.0.0.10', proto: 'tcp', dport: 443 }).steps.find(s => s.s === 'ok').t.includes('a → rl → x'), true);
});
t('Markdown report', () => { const md = X.fwMarkdown(S('Policies with problems')); assert(md.startsWith('# Firewall (AFM) report')); assert(/\| Virtual server vs_web \| web_policy \| enforced \|/.test(md)); });
t('big policies stay quick', () => {
  let r = ''; for (let i = 0; i < 1500; i++) r += `        r${i} { action accept ip-protocol tcp source { addresses { 10.${i >> 8}.${i & 255}.0/24 { } } } destination { ports { ${1000 + i} { } } } }\n`;
  const a = Date.now(), F = pol(r + '        last { action drop log yes }'), ms = Date.now() - a; console.log(`     1500 rules in ${ms} ms`); assert(ms < 4000); assert(!/never|redundant/.test(T(F)));
});
console.log(`${n} passed`);
