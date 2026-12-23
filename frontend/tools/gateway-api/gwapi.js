/* ---------- LTM to Kubernetes Gateway API ----------
 * Each virtual address becomes a Gateway, each virtual server its listeners and routes, each pool a Service with its
 * servers. iRules and policies go through the toolkit's decision list. BIG-IP takes the first rule that matches, a
 * Gateway the most specific one, so a rule-by-rule copy would send requests elsewhere: the rules are split by host
 * name and get extra matches until the most specific match is also the first. What has no match is listed.
 */
const kb = n => String(n || '').replace(/^\/[^/]+\//, ''), cnt = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const HOSTRE = /^(\*\.)?[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/, PATHRE = /^(?:[-A-Za-z0-9/._~!$&'()*+,;=:@]|%[0-9a-fA-F]{2})+$/, HNAME = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/, METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'CONNECT', 'OPTIONS', 'TRACE', 'PATCH'];
const no = why => { throw new Stop(0, why); }, CAP = 300;

/* ---------- 1. Rules without "not" ---------- */
// "Not X" cannot be said in a route. Requests with X go to what comes after the rule, so that part is put before it, asking for X.
function positive(list) {
  let out = [];
  for (let i = list.length - 1; i >= 0; i--) {
    const r = list[i], isHost = t => t.fn === 'host' || t.fn === 'hostname', negs = r.when.filter(t => t.neg && !isHost(t)), rest = r.when.filter(t => !negs.includes(t)), head = [];
    for (const t of negs) for (const x of out) { const when = merge([{ ...t, neg: false }], x.when); if (when) head.push({ ...x, when }); }
    out = [...head, { ...r, when: rest }, ...out]; if (out.length > CAP) no('The rules multiply into too many combinations.');
  }
  return out;
}

/* ---------- 2. Tests as matches ---------- */
const norm = p => p.length > 1 ? p.replace(/\/+$/, '') || '/' : p, under = (pre, p) => pre === '/' || p === pre || p.startsWith(pre + '/'), rxq = s => s.replace(/[\\^$.|?*+()[\]{}]/g, '\\$&');
function pathOf(t, v, o, say) {
  const uri = t.fn === 'uri'; if (uri && v.includes('?')) no(`It compares the query string in "${v}".`); if (t.ci && /[a-z]/i.test(v)) say('case');
  if (t.op === 'starts-with' || t.op === 'equals') { if (!v.startsWith('/')) no(`A path always starts with "/", so "${v}" never matches.`); if (!PATHRE.test(v) || /\/\/|\/\.\.?(\/|$)|%2f/i.test(v)) no(`"${v}" is not a path a route may ask for.`); if (v.length > 1024) no('A path is too long.'); }
  if (t.op === 'equals') { if (uri) say('uri'); return { type: 'Exact', value: v }; } if (t.op === 'starts-with') { if (v !== '/') say('prefix'); return { type: 'PathPrefix', value: norm(v) }; }
  if (!o.regex) no(`It asks for a path that ${t.op === 'ends-with' ? 'ends with' : 'contains'} "${v}". Only regular expressions can say that, and not every implementation has them. Turn on "Use regular expressions" if yours does.`);
  say('regex'); return { type: 'RegularExpression', value: `.*${rxq(v)}${t.op === 'contains' ? '.*' : ''}` };
}
function toMatches(when, o, say) {
  let L = [{ path: null, method: '', headers: new Map() }];
  for (const t of when) {
    if (t.fn === 'host' || t.fn === 'hostname') continue; const next = [];
    const alts = t.fn === 'path' || t.fn === 'uri' ? t.op === 'exists' ? [{}] : t.vals.map(v => ({ path: pathOf(t, v, o, say) }))
      : t.fn === 'method' ? t.op !== 'equals' ? no('It compares only a part of the method.') : t.vals.map(v => METHODS.includes(v.toUpperCase()) ? { method: v.toUpperCase() } : no(`${v} is not a method a route may ask for.`))
        : t.fn === 'header' ? (n => t.op === 'exists' ? [{ h: [n, o.regex ? (say('regex'), { type: 'RegularExpression', value: '.+' }) : no(`It asks whether the header ${t.name} is there. Only regular expressions can say that. Turn on "Use regular expressions" if your implementation has them.`)] }]
          : t.vals.map(v => { if (t.ci && /[a-z]/i.test(v)) say('case'); if (t.op === 'equals') return v ? { h: [n, { type: 'Exact', value: v }] } : no('It compares a header with an empty value.'); if (!o.regex) no(`It asks for a header ${t.name} that ${t.op.replace('-', 's ').replace(/^contains$/, 'contains')} "${v}". Only regular expressions can say that. Turn on "Use regular expressions" if your implementation has them.`); say('regex'); return { h: [n, { type: 'RegularExpression', value: `${t.op === 'starts-with' ? '' : '.*'}${rxq(v)}${t.op === 'ends-with' ? '' : '.*'}` }] }; }))(t.name)
          : t.fn === 'addr' ? no('It looks at the client address. Routes cannot.') : no('It looks at the query string as a whole.');
    for (const m of L) for (const a of alts) {
      const x = { path: m.path, method: m.method, headers: new Map(m.headers) };
      if (a.path) { const p = m.path ? meetPath(m.path, a.path) : a.path; if (p === 'unknown') no('It asks two things about the path at once.'); if (!p) continue; x.path = p; }
      if (a.method) { if (x.method && x.method !== a.method) continue; x.method = a.method; }
      if (a.h) { const k = a.h[0].toLowerCase(), h = x.headers.get(k); if (h && (h.type !== a.h[1].type || h.value !== a.h[1].value)) { if (h.type === 'Exact' && a.h[1].type === 'Exact') continue; no(`It asks two things about the header ${a.h[0]}.`); } x.headers.set(k, { name: a.h[0], ...a.h[1] }); }
      next.push(x);
    }
    L = next; if (L.length > CAP) no('The rules multiply into too many combinations.');
  }
  return L;
}
const key = m => JSON.stringify([m.path && m.path.value === '/' && m.path.type === 'PathPrefix' ? null : m.path, m.method, [...m.headers].sort((a, b) => a[0] < b[0] ? -1 : 1).map(([k, h]) => [k, h.type, h.value])]);
function meetPath(a, b) {
  if (!a) return b; if (!b) return a; if (a.type === b.type && a.value === b.value) return a; if (a.type === 'RegularExpression' || b.type === 'RegularExpression') return a.type === 'PathPrefix' && a.value === '/' ? b : b.type === 'PathPrefix' && b.value === '/' ? a : 'unknown';
  if (a.type === 'Exact') return b.type === 'PathPrefix' && under(b.value, a.value) ? a : null; if (b.type === 'Exact') return under(a.value, b.value) ? b : null; return under(a.value, b.value) ? b : under(b.value, a.value) ? a : null;
}
function meet(a, b) {        // a request that fits both: the match for it, null when there is none
  const path = meetPath(a.path, b.path); if (!path && (a.path || b.path)) return null; if (path === 'unknown') return path; if (a.method && b.method && a.method !== b.method) return null;
  const headers = new Map(a.headers); for (const [k, h] of b.headers) { const g = headers.get(k); if (g && (g.type !== h.type || g.value !== h.value)) return g.type === 'Exact' && h.type === 'Exact' ? null : 'unknown'; headers.set(k, h); } return { path, method: a.method || b.method, headers };
}
const covers = (a, b) => { const m = meet(a, b); return !!m && m !== 'unknown' && key(m) === key(b); };
// The order of the specification: exact path, longer prefix, method, number of headers. More than 0: b wins over a.
const rank = m => [m.path && m.path.type === 'Exact' ? 1 : 0, m.path && m.path.type === 'PathPrefix' ? m.path.value.length : m.path ? 0 : 1, m.method ? 1 : 0, m.headers.size];
const wins = (b, a) => { const x = rank(b), y = rank(a); for (let i = 0; i < 4; i++) { if (i === 1 && x[0]) continue; if (x[i] !== y[i]) return x[i] - y[i]; } return 0; };

/* ---------- 3. First match becomes most specific match ---------- */
function order(rules, say) {
  const R = rules.map(r => ({ ...r, m: [...new Map(r.m.map(m => [key(m), m])).values()] })), seen = new Set(); let more = true, total = 0;
  while (more) {
    more = false;
    for (let i = 0; i < R.length; i++) for (const a of [...R[i].m]) for (let j = i + 1; j < R.length; j++) for (const b of [...R[j].m]) {
      const id = `${i}${key(a)}${j}${key(b)}`; if (seen.has(id)) continue; seen.add(id); if (covers(a, b)) { R[j].m = R[j].m.filter(x => x !== b); continue; }
      const rx = [a, b].some(m => m.path && m.path.type === 'RegularExpression'), both = meet(a, b); if (!both) continue; if (both === 'unknown' || rx) { say('order'); if (both === 'unknown') continue; }
      if (wins(b, a) <= 0) continue; const k = key(both); if (!R[i].m.some(x => key(x) === k)) { R[i].m.push(both); more = true; if (++total > CAP) no('Keeping the order of these rules needs too many matches.'); }
    }
  }
  return R.filter(r => r.m.length);
}

/* ---------- 4. Host names ---------- */
function hostPats(t, say) {
  if (t.op === 'exists') no('It asks whether there is a Host header.'); if (!/^(equals|ends-with)$/.test(t.op)) no(`It asks for a host name that ${t.op === 'contains' ? 'contains' : 'starts with'} "${t.vals[0]}". A route can only name whole hosts or *.domain.`);
  return t.vals.flatMap(v0 => { const v = v0.toLowerCase().replace(/:\d+$/, ''); if (/^[\d.]+$/.test(v) || v.includes(':')) no('It compares the Host header with an address. A route may only name hosts.'); if (t.op === 'equals') return HOSTRE.test(v) && !v.includes('*') ? [v] : no(`"${v}" is not a host name.`); if (v[0] === '.' && HOSTRE.test('*' + v)) return ['*' + v]; if (!HOSTRE.test(v)) no(`"${v}" is not a host name.`); say('suffix', v); return [v, '*.' + v]; });
}
const inPat = (p, h) => p === h || p[0] === '*' && (h[0] === '*' ? h.endsWith(p.slice(1)) : h.endsWith(p.slice(1)) && h.length > p.length - 1);
function byHost(list, o, say) {
  const hs = list.map(r => r.when.filter(t => t.fn === 'host' || t.fn === 'hostname').map(t => ({ neg: t.neg, pats: hostPats(t, say) }))), all = [...new Set(hs.flatMap(l => l.flatMap(t => t.pats)))]; if (all.length > 100) no(`It names ${all.length} hosts.`);
  const build = h => { const L = []; for (let i = 0; i < list.length; i++) { const ok = hs[i].every(t => (h !== '' && t.pats.some(p => inPat(p, h))) !== t.neg); if (!ok) continue; const m = toMatches(list[i].when, o, say); if (m.length) L.push({ m, acts: list[i].acts, src: list[i].src }); if (m.some(x => key(x) === EMPTY)) break; } return order(L, say); };
  const sig = R => JSON.stringify(R.map(r => [r.m.map(key), r.acts])), any = { host: '', rules: build('') }, out = [any], S = new Map([['', sig(any.rules)]]), wide = all.sort((a, b) => a.replace(/^\*/, '').length - b.replace(/^\*/, '').length || (a[0] === '*' ? -1 : 1));
  for (const h of wide) { const rules = build(h), s = sig(rules), up = wide.filter(p => p !== h && p[0] === '*' && inPat(p, h)).sort((a, b) => b.length - a.length)[0] || ''; S.set(h, s); if (s !== S.get(up)) out.push({ host: h, rules }); }
  const groups = []; for (const p of out) { const g = p.host && groups.find(x => x.hosts[0] && x.s === S.get(p.host) && x.hosts.length < 16); if (g) g.hosts.push(p.host); else groups.push({ hosts: p.host ? [p.host] : [], rules: p.rules, s: S.get(p.host) }); } return groups;
}
// Rules just before the last one that do the same as it add nothing.
const simple = R => { const s = r => JSON.stringify(r.acts), l = [...R]; while (l.length > 1 && l[l.length - 1].m.some(m => key(m) === EMPTY) && s(l[l.length - 2]) === s(l[l.length - 1])) l.splice(l.length - 2, 1); if (l.length === 1 && l[0].m.some(m => key(m) === EMPTY)) l[0] = { ...l[0], m: l[0].m.filter(m => key(m) === EMPTY) }; return l; };
const EMPTY = key({ path: null, method: '', headers: new Map() });

/* ---------- 5. What a rule does ---------- */
function filtersOf(acts, say) {
  const f = [], mod = { request: {}, response: {} }; let pool = null, reset = false, redirect = null, rewrite = null; const lit = (T, what) => { const l = litOf(T); if (l === null) no(`${what} is put together from the request. A route can only set fixed values.`); return l; };
  for (const a of acts) {
    if (a.k === 'pool') pool = a.pool; else if (a.k === 'reset') reset = true; else if (a.k === 'log') say('log'); else if (a.k === 'redirect') redirect = redir(a, say); else if (a.k === 'respond') no('It sends a page of its own.');
    else if (a.k === 'uri') { const v = lit(a.value, 'The new URI'); if (!v.startsWith('/') || v.includes('?') || !PATHRE.test(v)) no(`"${v}" cannot be set as a path.`); if (a.part === 'uri') say('query'); rewrite = { ...rewrite, path: { type: 'ReplaceFullPath', replaceFullPath: v } }; }
    else if (a.k === 'header') {
      if (!HNAME.test(a.name)) no(`${a.name} is not a header name.`); if (a.name.toLowerCase() === 'host' && a.on === 'request') { if (a.op !== 'replace') no('It adds or removes the Host header.'); const h = lit(a.value, 'The new Host header').toLowerCase(); if (!HOSTRE.test(h) || h[0] === '*') no(`"${h}" cannot be set as the host.`); rewrite = { ...rewrite, hostname: h }; continue; }
      const M = mod[a.on], g = { insert: 'add', replace: 'set', remove: 'remove' }[a.op], v = a.op === 'remove' ? a.name : { name: a.name, value: lit(a.value, `Header ${a.name}`) }; if (a.op !== 'remove' && (!v.value || v.value.length > 4096 || /[\r\n]/.test(v.value))) no(`The value of header ${a.name} cannot be set.`); (M[g] = M[g] || []).push(v); if (M[g].length > 16) no('It changes more than 16 headers.');
    }
  }
  for (const [k, n] of [['request', 'RequestHeaderModifier'], ['response', 'ResponseHeaderModifier']]) if (Object.keys(mod[k]).length) f.push({ type: n, [n[0].toLowerCase() + n.slice(1)]: mod[k] });
  if (rewrite) f.push({ type: 'URLRewrite', urlRewrite: rewrite }); if (redirect) f.push({ type: 'RequestRedirect', requestRedirect: redirect }); return { pool, reset, redirect: !!redirect, filters: reset ? [] : f };
}
function redir(a, say) {
  const T = a.to, R = {}; let s = T.map(p => p.lit !== undefined ? p.lit : `\0${p.fn === 'hostname' || p.fn === 'host' ? 'H' : p.fn === 'uri' ? 'U' : p.fn === 'path' ? 'P' : '?'}`).join(''); if (s.includes('\0?')) no('It redirects to an address put together from other parts of the request.');
  // eslint-disable-next-line no-control-regex
  const m = /^(https?):\/\/(\0H|[^/\0:?#]+)(?::(\d+))?([\s\S]*)$/i.exec(s); let rest = s; if (m) { R.scheme = m[1].toLowerCase(); if (m[2] !== '\0H') { const h = m[2].toLowerCase(); if (!HOSTRE.test(h) || h[0] === '*' || /^[\d.]+$/.test(h)) no(`A redirect can only name a host, not "${h}".`); R.hostname = h; } if (m[3]) { if (+m[3] < 1 || +m[3] > 65535) no('The port of the redirect is not valid.'); R.port = +m[3]; } rest = m[4]; } else if (!s.startsWith('/') && s !== '\0U') no(`It redirects to "${s.replace(/\0./g, '…')}".`);
  if (rest === '\0P') say('keepq'); else if (rest !== '\0U') { if (rest.includes('\0')) no('It puts something before or after the path. A route can only replace the whole path or its matched part.'); const p = rest || '/'; if (p.includes('?') || p.includes('#')) no('It redirects to an address with a query string.'); if (!PATHRE.test(p) || p.length > 1024) no('The path of the redirect cannot be written.'); say('fixed'); R.path = { type: 'ReplaceFullPath', replaceFullPath: p }; }
  R.statusCode = a.code; return R;
}

/* ---------- 6. The whole config ---------- */
function toGateway(text, opts = {}) {
  const M = LTM.buildModel(String(text || '')), S = SSL.sslReport(M, opts.now || Date.now()), o = { cls: 'change-me', ns: 'default', mode: 'outside', addr: false, regex: false, ...opts }, notes = [], docs = [], groups = groupsOf(M), once = new Set(), checks = { n: 0, bad: 0 };
  const note = (kind, name, title, detail = '') => { const k = `${kind}|${title}|${detail}`; if (!once.has(k)) { once.add(k); notes.push({ kind, name, title, detail }); } };
  const used = new Map(), nameFor = (kind, raw, max = 63) => { const S1 = used.get(kind) || new Set(); used.set(kind, S1); let b = String(raw).replace(/^\/Common\//, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'x'; if (!/^[a-z]/.test(b)) b = 'x-' + b; b = b.slice(0, max - 4).replace(/-+$/, ''); let n = b, i = 2; while (S1.has(n)) n = `${b}-${i++}`; S1.add(n); return n; };
  const doc = (kind, api, name, spec, more = {}, why = '') => { const d = { apiVersion: api, kind, metadata: { name, namespace: o.ns, ...(more.labels ? { labels: more.labels } : {}) }, ...(more.top || {}), ...(spec ? { spec } : {}) }; docs.push({ d, why }); return d; };
  const vss = [...M.vss.values()].filter(v => !v.ghost).sort((a, b) => a.name.localeCompare(b.name)), gws = new Map(), pools = new Map(), GW = 'gateway.networking.k8s.io'; let done = 0;

  function services(pname, v, sslName) {
    const proto = v.proto === 'udp' ? 'UDP' : 'TCP', kk = `${pname}|${proto}|${sslName || ''}|${(M.pools.get('pool:' + pname) || { members: [] }).members.some(m => !m.port) ? v.port : ''}`; if (pools.has(kk)) return pools.get(kk); const P = M.pools.get('pool:' + pname), refs = []; pools.set(kk, refs);
    if (!P || P.ghost) { note('skip', pname, `Pool ${kb(pname)} is not in this config`, 'Its routes have no backend, so they answer with an error (500).'); return refs; }
    const pgs = [...new Set(P.members.map(m => m.pg))].sort((a, b) => b - a), tier = P.minActive > 0 && pgs.length > 1; let mem = P.members; if (tier) { mem = mem.filter(m => m.pg === pgs[0]); note('skip', pname, `Pool ${kb(pname)}: the standby servers are left out`, `Gateway API has no priority groups. Only group ${pgs[0]} is written; ${P.members.filter(m => m.pg !== pgs[0]).map(m => kb(m.key)).join(', ')} would take over on the BIG-IP.`); }
    if (P.monitor.length) note('skip', pname, `Pool ${kb(pname)}: health monitor ${P.monitor.map(kb).join(', ')} is not converted`, o.mode === 'outside' ? 'Gateway API has no health checks. A dead server keeps getting traffic until it is taken out of its EndpointSlice, or your implementation adds checks of its own.' : 'Give the pods a readiness probe that asks the same thing.');
    if (!/^(round-robin|ratio-(member|node))$/.test(P.lb)) note('review', pname, `Pool ${kb(pname)}: ${P.lb} is not converted`, 'The implementation decides how it spreads requests over the servers of a Service.'); if (P.members.some(m => m.connLimit)) note('skip', pname, `Pool ${kb(pname)}: connection limits are not converted`, 'Gateway API has none. Some implementations have a policy of their own for it.');
    const w = m => /^ratio-/.test(P.lb) ? P.lb === 'ratio-node' ? (M.nodes.get(m.nodeId) || {}).ratio || 1 : m.ratio : 1, by = new Map(), base = `${pname}${proto === 'UDP' ? '-udp' : ''}${sslName ? '-tls' : ''}`; if (o.mode === 'outside') for (const m of mem) (by.get(w(m)) || by.set(w(m), []).get(w(m))).push(m); else by.set(1, mem);
    if (o.mode !== 'outside' && new Set(mem.map(w)).size > 1) note('review', pname, `Pool ${kb(pname)}: the ratios are left out`, 'All pods of a Service are equal.');
    const ports = [...new Set(mem.map(m => m.port || v.port))].filter(p => p > 0 && p < 65536), sport = ports[0] || (v.port > 0 ? v.port : 80);
    for (const [ratio, l] of by.size ? by : [[1, []]]) {
      const name = nameFor('Service', by.size > 1 ? `${base}-w${ratio}` : base), port = { name: 'main', port: sport, targetPort: o.mode === 'outside' ? sport : ports[0] || 80, protocol: proto };
      doc('Service', 'v1', name, { ...(o.mode === 'outside' ? {} : { selector: { app: name } }), ports: [port] }, {}, `Pool ${kb(pname)}${by.size > 1 ? `, the servers with ratio ${ratio}` : ''}`); const live = [];
      if (o.mode === 'outside') {
        const sets = new Map(); for (const m of l) { const node = M.nodes.get(m.nodeId) || {}, ip = LTM.parseIp(m.ip || ''), p = m.port || v.port; if (!ip) { note('skip', pname, `Pool ${kb(pname)}: server ${kb(m.key)} has no fixed address`, 'An EndpointSlice needs addresses. Servers found by name need something that keeps the slice up to date.'); continue; } if (!(p > 0 && p < 65536)) { note('skip', pname, `Pool ${kb(pname)}: server ${kb(m.key)} has no port`); continue; } if (/%\d+/.test(m.ip)) note('review', pname, `Pool ${kb(pname)} uses a route domain`, 'Kubernetes has none. Check that the addresses are unique and reachable from the cluster.'); const k = `${ip.bits === 128 ? 'IPv6' : 'IPv4'}|${p}`; (sets.get(k) || sets.set(k, []).get(k)).push({ addresses: [m.ip.replace(/%\d+$/, '')], conditions: { ready: !(m.disabled || m.forced || node.disabled || node.forced) } }); live.push(m); }
        let i = 0; for (const [k, eps] of sets) for (let c = 0; c < eps.length; c += 1000) { const [fam, p] = k.split('|'); doc('EndpointSlice', 'discovery.k8s.io/v1', nameFor('EndpointSlice', `${name}-${++i}`), null, { labels: { 'kubernetes.io/service-name': name, 'endpointslice.kubernetes.io/managed-by': 'f5-toolkit' }, top: { addressType: fam, ports: [{ name: 'main', port: +p, protocol: proto }], endpoints: eps.slice(c, c + 1000) } }); }
      }
      refs.push({ name, port: sport, ...(by.size > 1 ? { weight: Math.min(1000000, ratio * live.length) } : {}) });
      if (sslName) { const sn = String(M.pval(sslName, 'server-name') || '').toLowerCase(), ok = HOSTRE.test(sn) && sn !== 'none' && sn[0] !== '*', ca = M.pval(sslName, 'ca-file'); doc('BackendTLSPolicy', `${GW}/v1`, nameFor('BackendTLSPolicy', name), { targetRefs: [{ group: '', kind: 'Service', name }], validation: { caCertificateRefs: [{ group: '', kind: 'ConfigMap', name: ca && ca !== 'none' ? nameFor('ConfigMapRef', kb(ca).replace(/\.crt$/, '')) : 'backend-ca' }], hostname: ok ? sn : 'change-me.invalid' } }, {}, `Server SSL profile ${kb(sslName)}`); }
    }
    if (o.mode !== 'outside') note('review', pname, `Pool ${kb(pname)}: label the pods`, `The Service looks for pods with app: ${refs[0].name}.`);
    if (sslName) note('review', pname, `Pool ${kb(pname)}: the servers' certificates are checked now`, `Gateway API always checks them; ${M.pval(sslName, 'peer-cert-mode') === 'require' ? 'your BIG-IP does too' : 'a BIG-IP does not unless told to'}. Put the CA into the ConfigMap (key ca.crt) and set the host name their certificate has.`);
    return refs;
  }

  for (const v of vss) {
    const L = kb(v.name), T = v.types, isHttp = T.has('http') || T.has('fasthttp');
    if (v.type !== 'standard' && !v.type.startsWith('performance')) { note('skip', v.name, `${L} is a ${v.type} virtual server`, 'A Gateway forwards connections to Services, not packets.'); continue; }
    if (!v.ipv) { note('skip', v.name, `${L} has no address that can be read`); continue; } if (!(v.port > 0)) { note('skip', v.name, `${L} listens on every port`, 'A listener needs one port. Write one per port.'); continue; } if (v.maskLen < v.ipv.bits && v.ipv.v !== 0n) { note('skip', v.name, `${L} listens on a whole network (${v.ip}/${v.maskLen})`, 'A Gateway listens on single addresses.'); continue; }
    if (v.disabled) { note('skip', v.name, `${L} is disabled`, 'It is left out.'); continue; } if (!/^(tcp|udp)$/.test(v.proto || 'tcp')) { note('skip', v.name, `${L} takes protocol ${v.proto}`, 'Listeners are HTTP, HTTPS, TLS, TCP or UDP.'); continue; }
    const other = [...T.keys()].filter(t => !/^(http|fasthttp|tcp|udp|fastl4|client-ssl|server-ssl|one-connect|http2|statistics|websocket)$/.test(t)); if (other.length) note('skip', v.name, `${L}: ${other.join(', ')} ${other.length === 1 ? 'profile is' : 'profiles are'} not converted`, other.some(t => /web-security|bot-defense|dos/.test(t)) ? 'The web application firewall does not come along. Put one in front, or use an implementation that has one.' : 'Check whether the application needs what they do.');
    if (v.persist.length) note('skip', v.name, `${L}: persistence ${kb(v.persist[0])} is not converted`, 'Session persistence is not in the standard channel of Gateway API. Look for a policy of your implementation, or make the application work without it.');
    if (v.connLimit) note('skip', v.name, `${L}: the connection limit of ${v.connLimit} is not converted`); if (v.src && v.src.len) note('skip', v.name, `${L} accepts only ${v.source}`, 'Routes cannot limit clients by address. Use loadBalancerSourceRanges or a firewall. Without it the Gateway is open to everybody.'); if (v.vlanMode !== 'all' && v.vlans.length) note('review', v.name, `${L} listens only on some VLANs`, 'Which networks reach the Gateway is decided outside Gateway API.');
    note('review', v.name, v.snat.type === 'none' ? `${L} has no SNAT: servers see the client address` : `${L}: the servers see other source addresses`, isHttp ? 'Behind a Gateway they see an address of the cluster. Most implementations add X-Forwarded-For.' : 'Behind a Gateway they see an address of the cluster, and a plain TCP or UDP route has no place for the client address.');
    const cs = (T.get('client-ssl') || []).map(n => S.profiles.find(p => p.name === n) || { name: n, chain: [] }), ss = (T.get('server-ssl') || [])[0];
    const fam = v.ip.replace(/%\d+$/, ''); let G = gws.get(fam); if (!G) { G = { ip: fam, any: v.ipv.v === 0n, listeners: [], names: new Set(), vss: [] }; gws.set(fam, G); } G.vss.push(v.name);
    const lname = b => { let n = String(b).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 58) || 'x', i = 2, r = n; while (G.names.has(r)) r = `${n}-${i++}`; G.names.add(r); return r; }, secret = p => { const c = p.chain && p.chain[0] && p.chain[0].cert || p.name; return `${kb(c).toLowerCase().replace(/\.(crt|pem)$/, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 59) || 'cert'}-tls`; };
    if (cs.length) { const names = [...new Set(cs.map(secret))]; note('review', v.name, `${L}: create the Secret${names.length > 1 ? 's' : ''} with the certificate and key`, names.map(n => `kubectl create secret tls ${n} -n ${o.ns} --cert=<chain.crt> --key=<key.pem>`).join('; ')); note('review', v.name, `${L}: TLS versions and ciphers are not converted`, 'Gateway API leaves them to the implementation. CipherLab shows which clients depend on them.'); if (cs.some(p => /^(require|request)$/.test(M.pval(p.name, 'peer-cert-mode') || ''))) note('skip', v.name, `${L}: client certificates are not converted`, 'Add spec.tls.frontend to the Gateway with your CA, if your implementation has it. Until then nobody is asked for a certificate.'); }
    const secs = []; const listen = (protocol, p, host) => { const n = lname(`${protocol}-${v.port}${host ? '-' + host.replace(/^\*/, 'any') : ''}`), l = { name: n, port: v.port, protocol, ...(host ? { hostname: host } : {}), ...(p ? { tls: { mode: 'Terminate', certificateRefs: [{ kind: 'Secret', name: secret(p) }] } } : {}) }; G.listeners.push(l); secs.push(n); return l; };
    const clash = G.listeners.find(l => l.port === v.port && (l.protocol === 'UDP') === (v.proto === 'udp')); if (clash) { note('skip', v.name, `${L} shares ${v.ip}:${v.port} with another virtual server`, 'BIG-IP tells them apart by source or VLAN. A Gateway cannot, so only the first is written.'); continue; }
    const parents = () => secs.map(s => ({ name: '\0' + fam, sectionName: s }));

    if (!isHttp) {
      if (v.rules.length || v.policies.length) note('skip', v.name, `${L}: iRules and policies are not converted`, `${[...v.rules, ...v.policies].map(kb).join(', ')} work below HTTP.`); if (!v.pool) { note('skip', v.name, `${L} has no pool`, 'There is nothing to send traffic to.'); if (!G.listeners.length) gws.delete(fam); continue; }
      const kind = v.proto === 'udp' ? 'UDPRoute' : 'TCPRoute', l = listen(v.proto === 'udp' ? 'UDP' : cs.length ? 'TLS' : 'TCP', cs[0]); if (cs.length) { l.allowedRoutes = { kinds: [{ kind: 'TCPRoute' }] }; note('review', v.name, `${L}: TLS ends at the Gateway and plain TCP goes on`, 'Not every implementation takes a TCPRoute on a TLS listener. If yours does not, use a TLSRoute with the host names.'); if (cs.length > 1) note('review', v.name, `${L} has several client SSL profiles`, 'Only the first is written.'); }
      const refs = services(v.pool, v, ss); doc(kind, `${GW}/v1`, nameFor(kind, v.name), { parentRefs: parents(), rules: [{ backendRefs: refs }] }, {}, `Virtual server ${L}`); if (!refs.length) docs.pop(); note('ok', v.name, `${L} becomes a ${kind}`); done++; continue;
    }
    // Rules: policies first, then iRules in their order. Each has to be convertible by itself.
    const said = new Map(), say = (k, x = '') => { (said.get(k) || said.set(k, new Set()).get(k)).add(x); }, quiet = () => {}, left = []; let list = NOP;
    for (const [kind, name] of [...v.policies.map(p => ['policy', p]), ...v.rules.map(r => ['iRule', r])]) try {
      let r; if (kind === 'iRule' && name === '/Common/_sys_https_redirect') r = [{ when: [], acts: [{ k: 'redirect', to: [{ lit: 'https://' }, { fn: 'hostname' }, { fn: 'uri' }], code: 302 }], end: true }];
      else { const x = kind === 'policy' ? M.policies.get('policy:' + name) : M.rules.get('rule:' + name); if (!x || x.ghost) no('It is not in this config.'); if (x.draft) continue; if (kind === 'policy') r = NGX.policyRules(x); else { const q = readRule(x.raw, { groups, anyLog: true }); if (!q.rules) throw new Stop(0, q.stops.map(s => `Line ${s.line}: ${s.why}`).join(' ')); if (q.copied.length) note('review', v.name, `${L}: data group ${q.copied.map(kb).join(', ')} is copied`, 'A later change on the BIG-IP does not reach the routes.'); r = q.rules; } }
      const one = r.map((x, i) => ({ ...x, src: i })), alive = new Set(byHost(positive(one), o, quiet).flatMap(p => p.rules.map(x => x.src))); for (const x of one) if (!alive.has(x.src) && x.acts.length) say('dead', `${kind} ${kb(name)}, ${sayWhen(x)}`); one.forEach(x => filtersOf(x.acts, quiet)); list = seq(list, one, 0);
    } catch (e) { if (!(e instanceof Stop)) throw e; left.push(`${kind} ${kb(name)}`); note('skip', v.name, `${L}: ${kind} ${kb(name)} is not converted`, why(e.why)); }
    const flat = l => { const i = l.findIndex(r => !r.when.length); return tidy(i < 0 ? [...l, ...NOP] : l.slice(0, i + 1)); }; let parts, src = flat(list);
    try { parts = byHost(positive(src), o, say); parts.forEach(p => { p.rules = simple(p.rules); }); parts.forEach(p => p.rules.forEach(r => { r.f = filtersOf(r.acts, say); })); } catch (e) { if (!(e instanceof Stop)) throw e; left.push('the rules together'); note('skip', v.name, `${L}: its rules are not converted`, why(e.why)); src = NOP; parts = byHost(NOP, o, quiet); parts.forEach(p => p.rules.forEach(r => { r.f = filtersOf(r.acts, quiet); })); }
    const C = selfCheck(src, parts); checks.n += C.n; checks.bad += C.bad.length; if (C.bad.length) note('skip', v.name, `${L}: some requests would go elsewhere`, `Tried by this page: ${C.bad.slice(0, 3).map(b => `${b.q.method} ${b.q.host}${b.q.path}`).join(', ')}. Do not use these routes without fixing them.`);
    if (cs.length > 1) { const d = cs.find(p => p.sniDefault) || cs.find(p => !p.serverName || p.serverName === 'none') || cs[0]; for (const p of cs) { const h = String(p.serverName || '').toLowerCase(); listen('HTTPS', p, p !== d && HOSTRE.test(h) && h !== 'none' ? h : ''); if (p !== d && !(HOSTRE.test(h) && h !== 'none')) { G.listeners.pop(); G.names.delete(secs.pop()); note('review', v.name, `${L}: client SSL profile ${kb(p.name)} has no server name`, 'It is left out, because it is never chosen.'); } } } else listen(cs.length ? 'HTTPS' : 'HTTP', cs[0]);
    if (cs.length > 1 && parts.length > 1) note('review', v.name, `${L}: host names on listeners and on routes`, 'Some implementations do not prefer the route with the exact host when its listener has that name already. Try the hosts named in the rules.');
    const def = v.pool; let wrote = false; for (const p of parts) {
      const rules = []; for (const r of p.rules) {
        const F = r.f, pool = F.redirect || F.reset ? '' : F.pool || def, refs = pool ? services(pool, v, ss) : []; if (F.reset) say('reset'); if (!pool && !F.redirect && !F.reset) say('nopool');
        for (let i = 0; i < r.m.length; i += 64) rules.push({ ...(r.m.length === 1 && key(r.m[0]) === EMPTY ? {} : { matches: r.m.slice(i, i + 64).map(matchYaml) }), ...(F.filters.length ? { filters: F.filters } : {}), ...(refs.length ? { backendRefs: refs } : {}) });
      }
      const chunks = [[]]; let n = 0; for (const r of rules) { const c = (r.matches || [1]).length; if (chunks[chunks.length - 1].length >= 16 || n + c > 127) { chunks.push([]); n = 0; } chunks[chunks.length - 1].push(r); n += c; } if (chunks.length > 1) say('split');
      const base = `${v.name}${p.hosts.length ? '-' + p.hosts[0].replace(/^\*/, 'any') : ''}`; chunks.forEach((c, i) => { if (!c.length) return; doc('HTTPRoute', `${GW}/v1`, nameFor('HTTPRoute', chunks.length > 1 ? `${base.slice(0, 52)}-${String(i + 1).padStart(2, '0')}` : base), { parentRefs: parents(), ...(p.hosts.length ? { hostnames: p.hosts } : {}), rules: c }, {}, `Virtual server ${L}${p.hosts.length ? `, ${p.hosts.length > 3 ? `${p.hosts.slice(0, 3).join(', ')} and ${p.hosts.length - 3} more` : p.hosts.join(', ')}` : ''}${i ? '' : left.map(x => `\nNot converted: ${x}`).join('')}`); wrote = true; });
    }
    const W = { case: [`${L}: upper and lower case count now`, 'The BIG-IP rules ignore case in some paths or headers. Routes do not: /API is not /api.'], prefix: [`${L}: "starts with" means whole path parts now`, 'On the BIG-IP a rule for /api also takes /apix. In a route it takes /api and /api/… only.'], uri: [`${L}: a rule compares the whole URI`, 'The route compares the path only, so a request with a query string matches too.'], regex: [`${L} uses regular expressions`, 'Support and syntax differ between implementations. Check yours.'], order: [`${L}: the order of regular expressions is not fixed`, 'Rules with regular expressions overlap others. Which one wins depends on the implementation.'], dead: [`${L}: some rules never matched`, `An earlier rule takes all their requests, on the BIG-IP too: ${[...(said.get('dead') || [])].join('; ')}.`], log: [`${L}: log messages are not written`, 'Use the access log of the implementation.'], reset: [`${L}: rejected requests get an error now`, 'BIG-IP resets the connection. The route has no backend, so the Gateway answers 500.'], nopool: [`${L}: some requests have no pool`, 'BIG-IP resets them. The Gateway answers 500.'], split: [`${L} needs several routes`, 'A route holds 16 rules. Between equal matches the older route wins, then the first by name, so apply them together.'], keepq: [`${L}: a redirect keeps the query string`, 'The BIG-IP rule drops it.'], fixed: [`${L}: a redirect to a fixed page`, 'Check whether your implementation keeps the query string.'], query: [`${L}: a rewritten URI keeps its query string`, 'The BIG-IP rule replaces it too.'], suffix: [`${L}: "ends with" a domain`, `It becomes the domain and all names below it: ${[...(said.get('suffix') || [])].join(', ')}.`] };
    for (const k of said.keys()) if (W[k]) note('review', v.name, ...W[k]); note('ok', v.name, `${L} becomes ${cnt(parts.length, 'HTTPRoute')}${wrote ? '' : ' without rules'}`, C.n ? `${C.n} made-up requests were sent through the BIG-IP rules and the routes: ${C.bad.length ? `${C.bad.length} differ.` : 'both decide the same.'}` : ''); done++;
  }
  // Gateways, one per address, first in the file
  const gdocs = []; for (const G of gws.values()) { if (!G.listeners.length) continue; const n = nameFor('Gateway', G.any ? 'gateway-any' : `gateway-${G.ip}`); if (G.listeners.length > 64) note('skip', n, `Gateway ${n} has more than 64 listeners`, 'Split them with ListenerSets.'); for (const d of docs) for (const r of d.d.spec && d.d.spec.parentRefs || []) if (r.name === '\0' + G.ip) r.name = n; gdocs.push({ d: { apiVersion: `${GW}/v1`, kind: 'Gateway', metadata: { name: n, namespace: o.ns }, spec: { gatewayClassName: o.cls, ...(o.addr && !G.any ? { addresses: [{ type: 'IPAddress', value: G.ip }] } : {}), listeners: G.listeners } }, why: `Address ${G.ip}: ${G.vss.map(kb).join(', ')}` }); }
  if (gdocs.length) note('review', '', o.addr ? 'The Gateways ask for the BIG-IP addresses' : 'The Gateways get new addresses', o.addr ? 'Two devices cannot answer for one address: take it off the BIG-IP first, and check that your implementation can use it.' : 'Move DNS when you have tested them.'); if (gdocs.length && o.cls === 'change-me') note('review', '', 'Name your GatewayClass', '"kubectl get gatewayclass" lists what your cluster has.');
  const R = { skip: 0, review: 1, ok: 2 }; notes.sort((a, b) => R[a.kind] - R[b.kind]); const ORD = ['HTTPRoute', 'TCPRoute', 'UDPRoute', 'Service', 'EndpointSlice', 'BackendTLSPolicy'], all = [...gdocs, ...docs.sort((a, b) => ORD.indexOf(a.d.kind) - ORD.indexOf(b.d.kind))], kinds = new Map(); for (const x of all) kinds.set(x.d.kind, (kinds.get(x.d.kind) || 0) + 1);
  return { docs: all.map(x => x.d), kinds, notes, vss: vss.length, done, checks, yaml: all.length ? `# Written by the F5 toolkit from a BIG-IP config, for Gateway API 1.7 (standard channel).\n# Read it, then try it: kubectl apply --dry-run=server -f gateway.yaml\n${all.map(x => `---\n${x.why ? x.why.split('\n').map(l => `# ${l.replace(/[\r\n\u2028\u2029\u0085]+/g, ' ')}\n`).join('') : ''}${yaml(x.d)}`).join('')}` : '' };
}
const why = w => w.replace(/ (A policy|Policies)[^.]*\./g, '').replace(/has no match in a policy/g, 'cannot be converted').replace(/ converter writes no policy/, ' converter reads nothing').replace(/, which this converter does not write as a policy/, '');
const matchYaml = m => { const o = {}; if (m.path && !(m.path.value === '/' && m.path.type === 'PathPrefix' && (m.method || m.headers.size))) o.path = m.path; if (m.headers.size) { if (m.headers.size > 16) no('It asks for more than 16 headers.'); o.headers = [...m.headers.values()].map(h => ({ ...(h.type === 'Exact' ? {} : { type: h.type }), name: h.name, value: h.value })); } if (m.method) o.method = m.method; return Object.keys(o).length ? o : { path: { type: 'PathPrefix', value: '/' } }; };

/* ---------- 7. The same request through both ---------- */
const hit1 = (t, q) => { const s = t.fn === 'host' || t.fn === 'hostname' ? q.host : t.fn === 'path' ? q.path : t.fn === 'uri' ? q.path : t.fn === 'method' ? q.method : t.fn === 'header' ? q.headers[t.name.toLowerCase()] : ''; return (t.op === 'exists' ? s !== undefined : s !== undefined && test1(t, s)) !== !!t.neg; };
const bigip = (list, q) => list.find(r => r.when.every(t => hit1(t, q)));
function gateway(parts, q) {
  const P = parts.map(p => ({ p, h: p.hosts.length ? p.hosts.filter(h => inPat(h, q.host)).sort((a, b) => (a[0] === '*') - (b[0] === '*') || b.length - a.length)[0] : '' })).filter(x => x.h !== undefined).sort((a, b) => (b.h !== '' && b.h[0] !== '*') - (a.h !== '' && a.h[0] !== '*') || b.h.length - a.h.length)[0]; if (!P) return null; let best = null;
  const fits = m => (!m.path || (m.path.type === 'Exact' ? q.path === m.path.value : m.path.type === 'PathPrefix' ? under(m.path.value, q.path) : new RegExp(`^(?:${m.path.value})$`).test(q.path))) && (!m.method || m.method === q.method) && [...m.headers].every(([k, h]) => { const v = q.headers[k]; return v !== undefined && (h.type === 'Exact' ? v === h.value : new RegExp(`^(?:${h.value})$`).test(v)); });
  for (const r of P.p.rules) for (const m of r.m) if (fits(m) && (!best || wins(m, best.m) > 0)) best = { r, m }; return best && best.r;
}
function selfCheck(list, parts) {
  const T = list.flatMap(r => r.when), get = f => [...new Set(T.filter(t => f(t)).flatMap(t => t.vals || []))].slice(0, 24), hosts = ['other.invalid', ...get(t => /^host/.test(t.fn)).flatMap(h => h[0] === '.' ? ['a' + h, 'a.b' + h] : [h.toLowerCase().replace(/:\d+$/, ''), 'x.' + h.toLowerCase().replace(/:\d+$/, '')])], paths = [...new Set(['/', '/zz', ...get(t => t.fn === 'path' || t.fn === 'uri').flatMap(p => p[0] === '/' ? [norm(p), norm(p) === '/' ? '/a' : `${norm(p)}/a`, `${norm(p) === '/' ? '' : norm(p)}/a/b`] : ['/k' + p, '/k' + p + 'z'])])], methods = [...new Set(['GET', ...get(t => t.fn === 'method').map(m => m.toUpperCase())])], hn = [...new Set(T.filter(t => t.fn === 'header').map(t => t.name.toLowerCase()))].slice(0, 5), hv = hn.map(n => [undefined, 'zz', ...get(t => t.fn === 'header' && t.name.toLowerCase() === n && t.op !== 'exists')].slice(0, 4));
  // A prefix may end inside a path part on the BIG-IP (/p1 takes /p10). That counts when another rule names such a path; the notes tell the rest.
  const L = list.map(r => ({ ...r, when: r.when.map(t => t.op === 'starts-with' && (t.fn === 'path' || t.fn === 'uri') ? { ...t, vals: t.vals.map(norm) } : t) })), same = (a, b) => JSON.stringify(a.acts) === JSON.stringify(b.acts); let H = [{}]; hn.forEach((n, i) => { H = H.flatMap(h => hv[i].map(v => v === undefined ? h : { ...h, [n]: v })).slice(0, 48); });
  const bad = []; let n = 0; for (const host of hosts.slice(0, 40)) for (const path of paths) for (const method of methods) for (const headers of H) { if (n >= 20000) return { n, bad }; n++; const q = { host, path, method, headers }, a = bigip(L, q), b = gateway(parts, q); if (!a || !b || !same(a, b)) bad.push({ q, a, b }); } return { n, bad };
}

/* ---------- 8. YAML ---------- */
const plain = s => /^[A-Za-z/][\w./-]*$/.test(s) && !/^(true|false|null|yes|no|on|off|y|n)$/i.test(s), scalar = v => typeof v === 'number' || typeof v === 'boolean' ? String(v) : plain(v) ? v : JSON.stringify(v).replace(/[\u007f-\u009f\u2028\u2029\ufeff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
function yaml(v, pad = '') { return Object.entries(v).map(([k, x]) => { const K = plain(k) ? k : JSON.stringify(k); if (Array.isArray(x)) return x.length ? `${pad}${K}:\n${x.map(e => e && typeof e === 'object' ? `${pad}- ${yaml(e, pad + '  ').slice(pad.length + 2)}` : `${pad}- ${scalar(e)}\n`).join('')}` : `${pad}${K}: []\n`; return x && typeof x === 'object' ? Object.keys(x).length ? `${pad}${K}:\n${yaml(x, pad + '  ')}` : `${pad}${K}: {}\n` : `${pad}${K}: ${scalar(x)}\n`; }).join(''); }
const NK = { skip: 'Not converted', review: 'Check', ok: 'Converted' }, mdg = s => String(s).replace(/[\\|`*_<>[\]]/g, '\\$&').replace(/\s+/g, ' ');
const markdown = N => `# BIG-IP to Gateway API\n\n${N.done} of ${cnt(N.vss, 'virtual server')} converted.\n${['skip', 'review', 'ok'].map(k => { const l = N.notes.filter(x => x.kind === k); return l.length ? `\n## ${NK[k]}\n\n${l.map(x => `- ${mdg(x.title)}${x.detail ? `\n  ${mdg(x.detail)}` : ''}`).join('\n')}\n` : ''; }).join('')}`;
