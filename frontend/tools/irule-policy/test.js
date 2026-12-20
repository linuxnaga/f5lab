// npm run test:policy
const assert = require('assert'), { spawnSync } = require('child_process'), { script } = require('./build.js');
const X = eval(script() + '\n;({ convertRules, rulesMarkdown, readRule, parseConfig, sub, val, ent, words: LTM.words, LTM, POLICY_SAMPLES })');
let n = 0; const t = (name, f) => { try { f(); n++; console.log('ok  ', name); } catch (e) { console.log('FAIL', name, '\n', e.stack.split('\n').slice(0, 9).join('\n')); process.exitCode = 1; } };
const conv = raw => X.convertRules(raw)[0], why = raw => { const r = conv(raw); assert(!r.policy, 'it was converted: ' + r.policy); return r.stops.map(s => `${s.line}: ${s.why}`).join('\n'); }, H = b => `when HTTP_REQUEST {\n${b}\n}`;
const flat = es => es.flatMap(e => [...(e.key !== null ? [e.key] : []), ...e.vals, ...(e.block ? flat(e.block) : [])]);

/* A policy engine of its own, reading the text that was written: first matching rule wins. */
function runPolicy(text, q) {
  const { objects, warnings } = X.parseConfig(text); assert.deepEqual(warnings, []); const o = objects[0];
  const fill = s => s.startsWith('tcl:') ? s.slice(4).replace(/\[string tolower (\[[^\]]+\])\]|\[getfield \[HTTP::host\] ":" 1\]|\[HTTP::header ([\w-]+)\]|\[(\w+::\w+)\]|\\(.)/g, (m, low, h, f, esc) => low ? fill('tcl:' + low).toLowerCase() : esc !== undefined ? esc : h ? q.headers[h.toLowerCase()] || '' : f ? { 'HTTP::host': q.host, 'HTTP::uri': q.uri, 'HTTP::path': q.uri.split('?')[0], 'HTTP::query': q.uri.split('?')[1] || '', 'HTTP::method': q.method, 'IP::client_addr': q.addr }[f] : q.host.split(':')[0]) : s;
  for (const r of X.sub(o.entries, 'rules').sort((a, b) => +X.val(a.block, 'ordinal') - +X.val(b.block, 'ordinal'))) {
    const ok = X.sub(r.block, 'conditions').every(c => {
      const w = flat(c.block), vi = w.indexOf('values'), head = vi < 0 ? w : w.slice(0, vi), vals = vi < 0 ? [] : w.slice(vi + 1), not = head.includes('not'), ci = !head.includes('case-sensitive'); let have;
      if (head[0] === 'http-host') have = head[1] === 'all' ? q.host : q.host.split(':')[0]; else if (head[0] === 'http-uri') have = { all: q.uri, path: q.uri.split('?')[0], 'query-string': q.uri.split('?')[1] || '' }[head[1]]; else if (head[0] === 'http-method') have = q.method; else if (head[0] === 'http-header') have = q.headers[head[2].toLowerCase()]; else if (head[0] === 'tcp') have = q.addr; assert(have !== undefined || head[0] === 'http-header', head.join(' '));
      if (head.includes('exists')) return (have !== undefined) !== not; if (head[0] === 'tcp') return vals.some(v => X.LTM.ipIn(X.LTM.parseIp(have), X.LTM.parseCidr(v))) !== not;
      const h = ci ? (have || '').toLowerCase() : have || '', op = head.find(x => /^(equals|starts-with|ends-with|contains)$/.test(x)); assert(op, head.join(' '));
      return vals.some(v0 => { const v = ci ? v0.toLowerCase() : v0; return op === 'equals' ? h === v : op === 'starts-with' ? h.startsWith(v) : op === 'ends-with' ? h.endsWith(v) : h.includes(v); }) !== not;
    });
    if (ok) return norm(X.sub(r.block, 'actions').map(a => { const w = flat(a.block), g = k => w[w.indexOf(k) + 1]; return w[0] === 'forward' ? w[1] === 'reset' ? ['reset'] : ['pool', g('pool')] : w[0] === 'http-reply' ? ['redirect', fill(g('location'))] : w[0] === 'http-header' ? ['header', w[2], g('name'), fill(g('value'))] : w; }));
  }
  return '[]';
}
// What counts at the end: a reset beats all, a redirect beats a pool and headers.
const norm = l => { const has = k => l.some(a => a[0] === k), p = l.filter(a => a[0] === 'pool').slice(-1), h = l.filter(a => a[0] === 'header'); return JSON.stringify(has('reset') ? [['reset']] : has('redirect') ? l.filter(a => a[0] === 'redirect') : [...p, ...h]); };

t('random iRules and their policies decide the same for every request', () => {
  let seed = 11; const rnd = k => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return Math.floor(seed / 0x80000000 * k); }, pick = l => l[rnd(l.length)];
  const hosts = ['a.com', 'A.com', 'b.com', 'a.com:8080'], uris = ['/', '/api/x', '/API/x', '/img/a.png', '/img/a.png?x=/api', '/admin', '/x?y=1'], addrs = ['10.1.1.1', '192.0.2.5'], hdr = [{}, { 'x-beta': '1' }, { 'x-beta': 'no' }];
  const S = [['[HTTP::host]', q => q.host], ['[HTTP::uri]', q => q.uri], ['[HTTP::path]', q => q.uri.split('?')[0]], ['[string tolower [HTTP::host]]', q => q.host.toLowerCase(), 1], ['[string tolower [HTTP::uri]]', q => q.uri.toLowerCase(), 1], ['[HTTP::method]', q => q.method], ['[HTTP::header "X-Beta"]', q => q.headers['x-beta'] || ''], ['[getfield [HTTP::host] ":" 1]', q => q.host.split(':')[0]]];
  const vals = ['a.com', 'b.com', '/api', '/', 'img', '.png', '/admin', 'GET', '1', 'x'], OP = { eq: (a, b) => a === b, equals: (a, b) => a === b, '==': (a, b) => a === b, ne: (a, b) => a !== b, '!=': (a, b) => a !== b, starts_with: (a, b) => a.startsWith(b), ends_with: (a, b) => a.endsWith(b), contains: (a, b) => a.includes(b) };
  const cond = d => {
    const k = rnd(d > 0 ? 10 : 6); if (k < 4) { const s = pick(S), o = pick(Object.keys(OP)), v = pick(vals); return [`${s[0]} ${o} "${v}"`, q => OP[o](s[1](q), v)]; }
    if (k === 4) return ['[HTTP::header exists X-Beta]', q => q.headers['x-beta'] !== undefined]; if (k === 5) return ['[IP::addr [IP::client_addr] equals 10.0.0.0/8]', q => q.addr.startsWith('10.')];
    const a = cond(d - 1), b = cond(d - 1); if (k === 6) return [`!(${a[0]})`, q => !a[1](q)]; if (k === 7) return [`not (${a[0]})`, q => !a[1](q)]; return k === 8 ? [`(${a[0]}) ${pick(['&&', 'and'])} (${b[0]})`, q => a[1](q) && b[1](q)] : [`(${a[0]}) ${pick(['||', 'or'])} (${b[0]})`, q => a[1](q) || b[1](q)];
  };
  // body(d) -> [text, run(q, out)] where run returns true when the rest is skipped
  const stmt = d => {
    const k = rnd(d > 0 ? 10 : 5);
    if (k < 2) { const p = pick(['p1', 'p2', 'p3']); return [`pool ${p}`, (q, o) => { o.push(['pool', '/Common/' + p]); }]; } if (k === 2) return ['reject\nreturn', (q, o) => { o.push(['reset']); return true; }];
    if (k === 3) { const v = pick(['1', 'two']), N = 'X-' + pick(['A', 'B']); return [`HTTP::header insert ${N} "${v}-[HTTP::method]"`, (q, o) => { o.push(['header', 'insert', N, `${v}-${q.method}`]); }]; } if (k === 4) return ['HTTP::redirect "https://[HTTP::host]/n[HTTP::uri]"\nreturn', (q, o) => { o.push(['redirect', `https://${q.host}/n${q.uri}`]); return true; }];
    if (k < 8) { const c = cond(2), a = body(d - 1), e = rnd(2) ? [cond(1), body(d - 1)] : null, z = rnd(2) ? body(d - 1) : null; return [`if { ${c[0]} } {\n${a[0]}\n}${e ? ` elseif { ${e[0][0]} } {\n${e[1][0]}\n}` : ''}${z ? ` else {\n${z[0]}\n}` : ''}`, (q, o) => c[1](q) ? a[1](q, o) : e && e[0][1](q) ? e[1][1](q, o) : z ? z[1](q, o) : undefined]; }
    const s = pick(S.slice(0, 5)), g = rnd(2), P = g ? [['/api*', x => x.startsWith('/api')], ['*.png', x => x.endsWith('.png')], ['*a*', x => x.includes('a')], ['b.com', x => x === 'b.com']] : [['a.com', x => x === 'a.com'], ['/', x => x === '/'], ['/admin', x => x === '/admin']], arms = [0, 1, 2].map(() => [pick(P), pick(P), body(d - 1)]), z = rnd(2) ? body(d - 1) : null;
    return [`switch${g ? ' -glob' : ''} ${s[0]} {\n${arms.map(a => `"${a[0][0]}" -\n"${a[1][0]}" {\n${a[2][0]}\n}`).join('\n')}${z ? `\ndefault {\n${z[0]}\n}` : ''}\n}`, (q, o) => { const v = s[1](q), a = arms.find(x => x[0][1](v) || x[1][1](v)); return a ? a[2][1](q, o) : z ? z[1](q, o) : undefined; }];
  };
  const body = d => { const l = Array.from({ length: 1 + rnd(2) }, () => stmt(d)); return [l.map(x => x[0]).join('\n'), (q, o) => l.some(x => x[1](q, o) === true)]; };
  let done = 0, big = 0, checked = 0;
  for (let i = 0; i < 900; i++) {
    const b = body(2), r = conv(H(b[0])); if (!r.policy) { assert(r.stops.every(s => /too many|combinations|nothing that a policy|can never match/.test(s.why)), r.stops.map(s => s.why).join('\n') + '\n' + b[0]); big++; continue; }
    done++; for (const host of hosts) for (const uri of uris) for (const method of ['GET', 'POST']) for (const headers of hdr) { const q = { host, uri, method, headers, addr: addrs[(checked++) % 2] }, o = []; b[1](q, o); assert.equal(runPolicy(r.policy, q), norm(o), `${JSON.stringify(q)}\n${b[0]}\n${r.policy}`); }
  }
  assert(done > 500, `${done} converted, ${big} refused`); console.log(`     (${done} iRules, ${checked} requests)`);
});
t('what a policy cannot do is refused, with the line', () => {
  for (const [b, re] of [['table set a b', /^2: It keeps state/], ['HTTP::collect 100', /^2: It reads or changes the body/], ['HTTP::respond 403 content "no"', /page of its own/], ['if { [HTTP::uri] matches_regex "^/a" } { pool a }', /Regular expressions/], ['if { [HTTP::cookie "x"] eq "1" } { pool a }', /Cookies/], ['pool a member 10.0.0.1 80', /pool member/], ['drop', /silently/], ['persist source_addr', /steers the connection/], ['if { [active_members a] < 1 } { pool b }', /state of a pool/], ['set x [clock seconds]\nif { $x eq "1" } { pool a }', /^2: It computes a value.*\n3: The value of \$x/s], ['HTTP::uri "/x[HTTP::uri]"\nif { [HTTP::uri] starts_with "/x" } { pool a }', /changed before/], ['HTTP::redirect "http://a"\nHTTP::redirect "http://b"', /redirect the same request twice/], ['switch -regexp [HTTP::uri] { "a" { pool a } }', /switch -regexp/], ['foreach a {1 2} { pool a }', /computes/], ['if { [class match [HTTP::host] equals nogroup] } { pool a }', /not in this config/], ['if { [string tolower [HTTP::host]] eq "A.com" } { pool a }', /can never match/]]) assert(re.test(why(H(b))), `${b}\n${why(H(b))}`);
  assert(/CLIENT_ACCEPTED runs/.test(why('when CLIENT_ACCEPTED {\n  pool a\n}'))); assert(/depends on something/.test(why('when HTTP_RESPONSE {\n  if { [HTTP::uri] eq "/a" } { HTTP::header remove Server }\n}'))); assert(/never closed/.test(why('when HTTP_REQUEST {\n  pool a\n')));
  assert.equal(conv(H('table set a b\nHTTP::collect 5')).stops.length, 2, 'every reason is listed, not only the first');
});
t('variables: known values are followed, changed ones are not trusted', () => {
  assert(/values \{ a\.com \}/.test(conv(H('set h [string tolower [HTTP::host]]\nif { $h eq "a.com" } { pool a }')).policy)); assert(/pool \/Common\/a/.test(conv('when RULE_INIT {\n  set static::p "/x"\n}\n' + H('if { [HTTP::uri] eq $static::p } { pool a }')).policy));
  assert(/value of \$p/.test(why(H('set p "/a"\nif { [HTTP::method] eq "GET" } { set p "/b" }\nif { [HTTP::uri] eq $p } { pool a }'))));
});
t('data groups are copied in, by the kind they are', () => {
  const g = (type, recs) => `ltm data-group internal /Common/dg {\n    records {\n${recs.map(r => `        ${r} { }\n`).join('')}    }\n    type ${type}\n}\nltm rule /Common/r {\nwhen HTTP_REQUEST { if { [class match [${type === 'ip' ? 'IP::client_addr' : 'HTTP::path'}] ${type === 'ip' ? 'equals' : 'starts_with'} dg] } { reject } }\n}\n`;
  assert(/address\n\s+matches\n\s+values \{ 10\.0\.0\.0\/8 192\.0\.2\.1\/32 \}/.test(conv(g('ip', ['10.0.0.0/8', '192.0.2.1/32'])).policy)); const r = conv(g('string', ['/a', '/b'])); assert(/starts-with\n\s+case-sensitive\n\s+values \{ \/a \/b \}/.test(r.policy)); assert(r.notes.some(x => /copied/.test(x)));
  assert(/201 entries/.test(why(g('string', Array.from({ length: 201 }, (_, i) => '/p' + i)))));
});
t('fixed header changes on the answer go into every rule that reaches a server', () => {
  const r = conv(H('if { [HTTP::uri] starts_with "/old" } { HTTP::redirect "/new" } elseif { [HTTP::uri] starts_with "/api" } { pool a }') + '\nwhen HTTP_RESPONSE {\n  HTTP::header remove Server\n}'); assert.equal((r.policy.match(/name Server/g) || []).length, 2); assert.equal(r.rules.length, 3);
});
t('the sample: two convert, one stays, and the scripts only touch the iRule they replace', () => {
  const l = X.convertRules(X.POLICY_SAMPLES[0].text); assert.deepEqual(l.map(r => !!r.policy), [true, true, false]); assert(l[0].swap.includes('rules { /Common/canonical_host /Common/rate_limit }') && l[0].undo.includes('rules { /Common/canonical_host /Common/route_by_path /Common/rate_limit }')); assert(l[0].notes.some(x => /2 other iRules/.test(x)));
  for (const r of l.filter(x => x.swap)) for (const s of [r.swap, r.undo]) assert.equal(spawnSync('bash', ['-n'], { input: s }).status, 0); assert(/Stay iRules/.test(X.rulesMarkdown(l)));
});
t('the toolkit\'s own tracer follows the written policy', () => {
  const l = X.convertRules(X.POLICY_SAMPLES[0].text)[0], P = X.LTM.buildModel(l.policy).policies.get('policy:/Common/route_by_path_policy'); assert.equal(P.rules.length, 4); assert.deepEqual(P.rules[0].conds[0].values, ['/api/', '/v2/']); assert.equal(P.rules[0].acts[0].pool, '/Common/pool_api');
});
t('text in an iRule cannot end the script\'s here document or run anything', () => {
  const r = conv(H('HTTP::header insert X "a\\nF5_TOOLKIT_POLICY\\ntouch /tmp/pwn $(id)"')); assert(!/^F5_TOOLKIT_POLICY\ntouch/m.test(r.swap), r.swap); assert.equal((r.swap.match(/^F5_TOOLKIT_POLICY$/gm) || []).length, 1); assert(!conv(H('pool "a\\nb"')).policy); assert(!conv(H('pool "a;id"')).policy);
});
t('every iRule in the other samples is read without trouble', () => { for (const s of X.LTM.SAMPLES) X.rulesMarkdown(X.convertRules(s.text)); assert.deepEqual(X.convertRules(''), []); });
console.log(n + ' passed');
