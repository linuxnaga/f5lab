/* ---------- 4. LTM to NGINX ----------
 * Writes an NGINX configuration that does what the virtual servers do: pools as upstreams, HTTP
 * virtual servers as server blocks, the rest as stream servers. iRules and policies go through the
 * same decision list as the policy converter and become maps, which NGINX evaluates per request in
 * the same order. What has no match is listed, never silently left out.
 */
const gbare = n => String(n || '').replace(/^\/[^/]+\//, ''), gplural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const ident = s => gbare(s).replace(/[^A-Za-z0-9_]/g, '_').replace(/^(\d)/, '_$1').toLowerCase() || 'x';
const nq = s => `"${String(s).replace(/[\\"]/g, '\\$&').replace(/\r/g, '\\r').replace(/\n/g, '\\n')}"`;
// Text as a regular expression that matches exactly it. It still has to go through nq into the file.
const rx = s => String(s).replace(/[\\^[\].*+?(){}|$]/g, c => '\\^[]'.includes(c) ? '\\' + c : `[${c}]`);
const HVAR = n => '$http_' + n.toLowerCase().replace(/-/g, '_');

// An LTM policy as the same kind of list the iRule reader gives.
function policyRules(P) {
  const stop = why => { throw new Stop(0, why); }; if (!/first-match/.test(P.strategy)) stop(`Its strategy is ${P.strategy}; only first-match is converted.`);
  const list = P.rules.map(r => {
    const when = r.conds.map(c => {
      const w = c.text.split(/\s+/), base = { neg: c.neg, ci: !c.cs, vals: c.values, op: w.includes('exists') ? 'exists' : c.op };
      if (w.includes('response')) stop(`Rule ${r.name} looks at the response.`); if (w.some(x => /^datagroups?$/.test(x))) stop(`Rule ${r.name} uses a data group.`);
      if (base.op !== 'exists' && !/^(equals|starts-with|ends-with|contains)$/.test(c.op) && !(c.operand === 'tcp' && c.op === 'matches')) stop(`Rule ${r.name} compares with "${c.op}".`);
      if (c.operand === 'http-host') return { ...base, fn: c.sel === 'all' ? 'host' : c.sel === 'port' ? stop(`Rule ${r.name} looks at the port in the Host header.`) : 'hostname' };
      if (c.operand === 'http-uri') return { ...base, fn: { path: 'path', all: 'uri', '': 'uri', 'query-string': 'query' }[c.sel] || stop(`Rule ${r.name} looks at the ${c.sel} of the URI.`) };
      if (c.operand === 'http-method') return { ...base, fn: 'method' }; if (c.operand === 'http-header') { const n = w[w.indexOf('name') + 1]; return /^[\w-]+$/.test(n || '') && w.includes('name') ? { ...base, fn: 'header', name: n } : stop(`Rule ${r.name} has a header condition that is not understood.`); }
      if (c.operand === 'tcp' && c.sel === 'address') return { ...base, fn: 'addr', ci: false, op: 'equals' }; return stop(`Rule ${r.name} looks at ${c.operand}${c.sel ? ' ' + c.sel : ''}.`);
    });
    const value = (w, k) => { const i = w.indexOf(k); if (i < 0) return null; const v = w.slice(i + 1).join(' '), raw = v.replace(/ (code|priority|facility) \S+$/, ''); return raw.startsWith('tcl:') ? template({ t: 'quote', v: raw.slice(4) }, new Map(), 0) : [{ lit: raw }]; };
    const acts = r.acts.flatMap(a => {
      const w = a.text.split(/\s+/), at = k => w[w.indexOf(k) + 1];
      if (w[0] === 'forward' && a.pool) return [{ k: 'pool', pool: a.pool }]; if (a.reset) return [{ k: 'reset' }]; if (w[0] === 'http-reply' && w.includes('redirect')) return [{ k: 'redirect', to: value(w, 'location'), code: w.includes('code') ? +at('code') : 302 }];
      if (w[0] === 'log') return []; if (w[0] === 'http-header' && w.includes('name')) { const op = w.find(x => /^(insert|replace|remove)$/.test(x)), n = at('name'); if (op && /^[\w-]+$/.test(n)) return [{ k: 'header', on: w.includes('response') ? 'response' : 'request', op, name: n, ...(op === 'remove' ? {} : { value: value(w, 'value') }) }]; }
      if (w[0] === 'http-host' && w.includes('replace')) return [{ k: 'header', on: 'request', op: 'replace', name: 'Host', value: value(w, 'value') }]; if (w[0] === 'http-uri' && w.includes('replace') && (w.includes('path') || w.includes('value'))) { const p = w.includes('path'); return [{ k: 'uri', part: p ? 'path' : 'uri', value: value(w, p ? 'path' : 'value') }]; }
      return stop(`Rule ${r.name} does "${w.slice(0, 3).join(' ')}".`);
    });
    return { when, acts: join([], acts, 0), end: false };
  });
  return [...list, ...(list.some(r => !r.when.length) ? [] : NOP)];
}

function toNginx(text, opts = {}) {
  const M = LTM.buildModel(String(text || ''), opts), S = SSL.sslReport(M, opts.now || Date.now()), o = { plus: false, any: false, certs: '/etc/nginx/ssl', ...opts }, notes = [], groups = groupsOf(M);
  const note = (kind, name, title, detail = '') => notes.push({ kind, name, title, detail }), vss = [...M.vss.values()].filter(v => !v.ghost).sort((a, b) => a.name.localeCompare(b.name));
  const http = [], stream = [], ups = { http: new Map(), stream: new Map() }, top = [], used = new Set(), geo = [];
  const uniq = s => { let n = ident(s), i = 2; while (used.has(n)) n = `${ident(s)}_${i++}`; used.add(n); return n; }, I = (n, s) => s.split('\n').map(l => l ? '    '.repeat(n) + l : l).join('\n');
  const hostPort = (ip, port) => `${ip.includes(':') ? `[${ip}]` : ip}:${port}`;

  function upstream(where, name, v) {
    const key = `${name}|${v.port === 0 ? '' : ''}`, map = ups[where]; if (map.has(key)) { const u = map.get(key), h = hashFor(v); if (u.hash !== h && (h || u.hash)) note('review', name, `Pool ${gbare(name)} is used with different persistence`, `${gbare(u.by)} decides it here; ${gbare(v.name)} wants another kind.`); return u.id; }
    const P = M.pools.get('pool:' + name), id = uniq(name), u = { id, lines: [], by: v.name, hash: hashFor(v), name, P }; map.set(key, u);
    if (!P || P.ghost) { note('skip', name, `Pool ${gbare(name)} is not in this config`, 'The upstream is written without servers, so NGINX answers 502.'); u.lines = ['server 127.0.0.1:1 down;']; return id; }
    if (o.plus || where === 'http' || where === 'stream') u.lines.push(`zone ${id} 64k;`);
    const pgs = [...new Set(P.members.map(m => m.pg))].sort((a, b) => b - a), tiers = P.minActive > 0 && pgs.length > 1, hash = u.hash && !tiers;
    if (u.hash && tiers) note('review', name, `Pool ${gbare(name)}: priority groups kept, persistence left out`, 'In NGINX, backup servers cannot be combined with hash.');
    if (hash) u.lines.push(u.hash); else if (/least-conn|least-sessions/.test(P.lb)) u.lines.push('least_conn;'); else if (!/^(round-robin|ratio-(member|node))$/.test(P.lb) && P.lb) { u.lines.push(o.plus ? 'least_time header;' : 'least_conn;'); note('review', name, `Pool ${gbare(name)}: ${P.lb} becomes ${o.plus ? 'least_time' : 'least_conn'}`, 'NGINX has no method that works exactly the same way.'); }
    if (tiers && pgs.length > 2) note('review', name, `Pool ${gbare(name)} has ${pgs.length} priority groups`, 'NGINX has servers and backup servers, so every group below the first becomes backup.');
    if (tiers && P.minActive > 1) note('review', name, `Pool ${gbare(name)} adds the next group when fewer than ${P.minActive} members are up`, 'NGINX uses backup servers only when all others are down.');
    let n = 0;
    for (const m of P.members) {
      const node = M.nodes.get(m.nodeId) || {}, addr = m.ip || node.fqdn, port = m.port || v.port; if (!addr || !port || !Number.isFinite(port)) { note('skip', name, `Pool ${gbare(name)}: member ${gbare(m.key)} has no usable address or port`); continue; }
      const f = []; if (/^ratio/.test(P.lb)) { const r = P.lb === 'ratio-node' ? node.ratio || 1 : m.ratio; if (r !== 1) f.push(`weight=${r}`); } if (m.connLimit) f.push(`max_conns=${m.connLimit}`); if (tiers && m.pg !== pgs[0]) f.push('backup'); if (m.disabled || m.forced || node.disabled || node.forced) f.push('down');
      if (P.monitor.length && !f.includes('down')) f.push('max_fails=3', 'fail_timeout=15s'); if (!m.ip) { f.push('resolve'); u.fqdn = true; }
      u.lines.push(`server ${m.ip ? hostPort(m.ip, port) : `${addr}:${port}`}${f.length ? ' ' + f.join(' ') : ''};`); n++;
    }
    if (!n) { u.lines.push('server 127.0.0.1:1 down;'); note('review', name, `Pool ${gbare(name)} has no members`, 'NGINX needs one, so a placeholder that is down is written.'); }
    if (u.fqdn) note('review', name, `Pool ${gbare(name)} has members by name`, 'They need a "resolver" line with your DNS servers, and NGINX 1.27.3 or later (or NGINX Plus).');
    if (where === 'http' && v.types.has('one-connect')) u.lines.push('keepalive 32;');
    if (P.monitor.length) note(o.plus ? 'ok' : 'review', name, `Pool ${gbare(name)}: health checks`, o.plus ? 'Written as health_check. Compare the request and the expected answer with the monitor.' : `NGINX open source has no active health checks: it notices a dead server when a request to it fails (max_fails). ${P.monitor.map(gbare).join(', ')} is not converted. NGINX Plus has active checks.`);
    return id;
  }
  function hashFor(v) {
    const p = v.persist[0] && M.persists.get('persist:' + v.persist[0]), t = p ? p.ptype : ''; if (!t) return '';
    if (t === 'cookie' && o.plus) return 'sticky cookie srv_id path=/;'; if (t === 'dest-addr') return 'hash $server_addr consistent;'; if (t === 'ssl') return 'hash $ssl_session_id consistent;';
    return 'hash $remote_addr consistent;';
  }
  const persistNote = v => { const p = v.persist[0] && M.persists.get('persist:' + v.persist[0]); if (!p) return; if (p.ptype === 'cookie') note(o.plus ? 'ok' : 'review', v.name, `${gbare(v.name)}: cookie persistence${o.plus ? '' : ' becomes a hash of the client address'}`, o.plus ? 'Users get a new cookie, so everybody is balanced again once.' : 'Clients behind one proxy address all go to one server.'); else if (!/^(source-addr|dest-addr|ssl)$/.test(p.ptype)) note('review', v.name, `${gbare(v.name)}: ${p.ptype} persistence becomes a hash of the client address`, 'Check that this is close enough.'); };

  /* What a value of the request is called in NGINX. */
  const SRC = { host: '$http_host', hostname: '$host', uri: '$request_uri', path: '$f5_path', query: '$args', method: '$request_method', addr: '$remote_addr' };
  const nval = (T, v) => { let low = false; const s = T.map(p => { if (p.lit !== undefined) { if (p.lit.includes('$')) throw new Stop(0, 'A fixed text with a dollar sign cannot be written in NGINX.'); return p.lit; } if (p.lower) low = true; const x = p.fn === 'header' ? HVAR(p.name) : SRC[p.fn]; if (x === '$f5_path') needPath = true; return '${' + x.slice(1) + '}'; }).join(''); if (low) note('review', v.name, `${gbare(v.name)}: a value is not put in lower case`, 'NGINX cannot do that in a map, so the value keeps the case the client sent.'); return nq(s); };
  let needPath = false;
  function decide(v, id, list) {
    const maps = [], memo = new Map(), acts = { redirects: [], resets: [], reqH: new Map(), resH: new Map(), pool: null, uri: null }, rules = list.filter(r => r.when.length || r.acts.length);
    const varOf = (t, i, j) => {
      const mk = JSON.stringify([t.fn, t.name, t.op, t.vals, t.ci, t.neg]); if (memo.has(mk)) return memo.get(mk); memo.set(mk, `$${id}_c${i + 1}_${j + 1}`);
      const n = `$${id}_c${i + 1}_${j + 1}`, yes = t.neg ? 0 : 1, no = t.neg ? 1 : 0;
      if (t.fn === 'addr') { geo.push(`geo ${n} {\n    default ${no};\n${t.vals.map(x => `    ${x.replace(/%\d+/, '')} ${yes};`).join('\n')}\n}`); return n; }
      const s = t.fn === 'header' ? HVAR(t.name) : SRC[t.fn]; if (s === '$f5_path') needPath = true;
      if (t.op === 'exists') { maps.push(`map ${s} ${n} {\n    "" ${no};\n    default ${yes};\n}`); return n; }
      const k = [...new Set(t.vals.map(x => (t.ci ? '~*' : '~') + (t.op === 'equals' || t.op === 'starts-with' ? '^' : '') + rx(x) + (t.op === 'equals' || t.op === 'ends-with' ? '$' : '')))]; maps.push(`map ${s} ${n} {\n    default ${no};\n${k.map(x => `    ${nq(x)} ${yes};`).join('\n')}\n}`); return n;
    };
    const last = rules.length && !rules[rules.length - 1].when.length, R = `$${id}_rule`, tested = last ? rules.slice(0, -1) : rules;
    if (tested.length) {
      const vars = tested.map((r, i) => { const c = r.when.map((t, j) => varOf(t, i, j)); if (c.length === 1) return c[0]; const n = `$${id}_m${i + 1}`; maps.push(`map "${c.join('')}" ${n} {\n    default 0;\n    "${'1'.repeat(c.length)}" 1;\n}`); return n; });
      maps.push(`# The first rule that matches, as in BIG-IP.\nmap "${vars.join('')}" ${R} {\n    default ${last ? rules.length : 0};\n${tested.map((_, i) => `    "~^${'0'.repeat(i)}1" ${i + 1};`).join('\n')}\n}`);
    }
    // Only rules that reach a server count; when they all agree no map is needed.
    const final = r => r.acts.some(a => /^(redirect|reset|respond)$/.test(a.k));
    const per = (f, def, name) => { const l = rules.map((r, i) => [i + 1, final(r) ? null : f(r), final(r)]), on = l.filter(x => !x[2]), vals = new Set([...on.map(x => x[1] === null ? def : x[1]), ...(last ? [] : [def])]); if (vals.size < 2) return [...vals][0] ?? def; const n = `$${id}_${name}`; maps.push(`map ${R} ${n} {\n    default ${def};\n${l.filter(x => x[1] !== null && x[1] !== def).map(x => `    ${x[0]} ${x[1]};`).join('\n')}\n}`); return n; };
    const act = (r, k, f = () => true) => r.acts.filter(a => a.k === k && f(a)).slice(-1)[0] || null;
    rules.forEach((r, i) => { const cond = tested.length ? `if (${R} = ${i + 1}) ` : '', d = act(r, 'redirect'); const p = act(r, 'respond'); if (p) acts.redirects.push(`${cond}${cond ? '{ ' : ''}return ${p.code}${p.body ? ' ' + nq(p.body) : ''};${cond ? ' }' : ''}`); else if (act(r, 'reset')) acts.resets.push(`${cond}${cond ? '{ return 444; }' : 'return 444;'}`); else if (d) acts.redirects.push(`${cond}${cond ? '{ ' : ''}return ${d.code} ${nval(d.to, v)};${cond ? ' }' : ''}`); });
    const names = on => [...new Set(rules.flatMap(r => r.acts.filter(a => a.k === 'header' && a.on === on).map(a => a.name.toLowerCase())))];
    for (const h of names('request')) { const N = rules.flatMap(r => r.acts).find(a => a.k === 'header' && a.on === 'request' && a.name.toLowerCase() === h).name; acts.reqH.set(N, per(r => { const a = act(r, 'header', x => x.on === 'request' && x.name.toLowerCase() === h); return a ? a.op === 'remove' ? '""' : nval(a.value, v) : null; }, HVAR(N), 'h_' + ident(h))); if (rules.some(r => r.acts.some(a => a.k === 'header' && a.on === 'request' && a.op === 'insert' && a.name.toLowerCase() === h))) note('review', v.name, `${gbare(v.name)}: request header ${N} is set, not added`, 'BIG-IP adds a second header when the client already sent one; NGINX replaces it.'); }
    acts.serverHdr = names('response').includes('server'); if (acts.serverHdr) note('review', v.name, `${gbare(v.name)}: the Server header`, 'NGINX always replaces it with its own. server_tokens off leaves out the version.');
    for (const h of names('response').filter(x => x !== 'server')) { const all = rules.flatMap(r => r.acts).filter(a => a.k === 'header' && a.on === 'response' && a.name.toLowerCase() === h), N = all[0].name, hide = all.some(a => a.op !== 'insert'), up = hide ? '$upstream_http_' + h.replace(/-/g, '_') : '""'; acts.resH.set(N, { hide, v: per(r => { const a = act(r, 'header', x => x.on === 'response' && x.name.toLowerCase() === h); return a ? a.op === 'remove' ? '""' : nval(a.value, v) : null; }, up, 'r_' + ident(h)) }); }
    if (rules.some(r => act(r, 'uri'))) acts.uri = per(r => { const a = act(r, 'uri'); if (!a) return null; const x = nval(a.value, v); return a.part === 'path' ? x.slice(0, -1) + '${is_args}${args}"' : x; }, '$request_uri', 'uri');
    const pool = p => upstream('http', p, v); acts.usesPool = rules.some(r => act(r, 'pool')); acts.pool = per(r => { const a = act(r, 'pool'); return a ? pool(a.pool) : null; }, v.pool ? pool(v.pool) : '""', 'pool');
    if (rules.some(r => act(r, 'log'))) note('review', v.name, `${gbare(v.name)}: log messages are not written`, 'Use a log_format and access_log with the variables you need.');
    return { maps, ...acts };
  }

  for (const v of vss) {
    const L = gbare(v.name), T = v.types, isHttp = T.has('http') || T.has('fasthttp');
    if (v.type !== 'standard' && !v.type.startsWith('performance')) { note('skip', v.name, `${L} is a ${v.type} virtual server`, 'NGINX forwards connections, not packets. Use a router or firewall for this.'); continue; }
    if (!v.ipv) { note('skip', v.name, `${L} has no address that can be read`); continue; }
    if (v.port === 0 || !Number.isFinite(v.port)) { note('skip', v.name, `${L} listens on every port`, 'NGINX needs the ports. Write one server per port.'); continue; }
    if (v.maskLen < v.ipv.bits && v.ipv.v !== 0n) { note('skip', v.name, `${L} listens on a whole network (${v.ip}/${v.maskLen})`, 'NGINX listens on single addresses.'); continue; }
    if (v.disabled) { note('skip', v.name, `${L} is disabled`, 'It is left out.'); continue; }
    const adr = o.any || v.ipv.v === 0n ? v.ipv.bits === 128 ? '[::]:' + v.port : String(v.port) : hostPort(v.ip, v.port), id = uniq(v.name);
    const cs = (T.get('client-ssl') || []).map(n => S.profiles.find(p => p.name === n) || { name: n, builtin: true }), ss = (T.get('server-ssl') || [])[0];
    persistNote(v);
    if (v.vlanMode !== 'all' && v.vlans.length) note('review', v.name, `${L} listens only on some VLANs`, 'Limit this with the address it listens on, or a firewall.'); if (v.src && v.src.len) note('review', v.name, `${L} accepts only ${v.source}`, 'Written as allow and deny.');
    if (v.connLimit) note('review', v.name, `${L} has a connection limit of ${v.connLimit}`, 'Use limit_conn if you need it.'); const snatNote = () => v.snat.type === 'none' && note('review', v.name, `${L} has no SNAT: servers see the client address`, 'NGINX connects from its own address. ' + (isHttp ? 'X-Forwarded-For is added; the servers have to read it.' : 'Use the PROXY protocol, or proxy_bind with $remote_addr and the routes for it.'));
    const other = [...T.keys()].filter(t => !/^(http|fasthttp|tcp|udp|fastl4|client-ssl|server-ssl|one-connect|http-compression|http2|statistics|websocket)$/.test(t)); if (other.length) note('review', v.name, `${L}: ${other.join(', ')} ${other.length === 1 ? 'profile is' : 'profiles are'} not converted`, 'Check whether the application needs what they do.');
    const guard = v.src && v.src.len ? [`allow ${v.source.replace(/%\d+/, '')};`, 'deny all;'] : [];
    const tlsLines = p => { const b = ident(p.certs && p.certs[0] || p.cert || p.name), pv = ['v10', 'v11', 'v12', 'v13'].filter(k => (k === 'v12' ? true : k === 'v13' ? !p.tls || p.tls.v13 !== false : p.tls && p.tls[k])), l = [`ssl_certificate ${o.certs}/${b}.crt;`, `ssl_certificate_key ${o.certs}/${b}.key;`, `ssl_protocols ${pv.map(k => ({ v10: 'TLSv1', v11: 'TLSv1.1', v12: 'TLSv1.2', v13: 'TLSv1.3' }[k])).join(' ')};`]; const pm = M.pval(p.name, 'peer-cert-mode'); if (/^(require|request)$/.test(pm)) l.push(`ssl_client_certificate ${o.certs}/client_ca.crt;`, `ssl_verify_client ${pm === 'require' ? 'on' : 'optional'};`); return l; };
    if (cs.length) { note('review', v.name, `${L}: copy the certificates and keys`, `${cs.map(p => `${ident(p.certs && p.certs[0] || p.name)}.crt with its chain, and .key`).join('; ')} go into ${o.certs}. Keys are never in a config file.`); if (cs.some(p => p.ciphers && !/^DEFAULT$/.test(p.ciphers))) note('review', v.name, `${L}: the cipher string is not copied`, 'BIG-IP and OpenSSL write them differently. NGINX uses its own default, which has no weak ciphers; set ssl_ciphers if you need a certain list.'); }
    if (!isHttp) {
      if (v.rules.length || v.policies.length) note('skip', v.name, `${L}: iRules and policies are not converted`, `${[...v.rules, ...v.policies].map(gbare).join(', ')} work below HTTP.`); if (!v.pool) { note('skip', v.name, `${L} has no pool`, 'There is nothing to send traffic to.'); continue; } snatNote();
      const u = upstream('stream', v.pool, v), udp = v.proto === 'udp'; if (cs.length > 1) note('review', v.name, `${L} has several client SSL profiles`, 'Only the first is written.');
      stream.push(`# ${L}\nserver {\n${I(1, [`listen ${adr}${udp ? ' udp' : ''}${cs.length ? ' ssl' : ''};`, ...guard, ...(cs[0] ? tlsLines(cs[0]) : []), `proxy_pass ${u};`, ...(ss ? ['proxy_ssl on;'] : []), ...(o.plus && hc(v.pool) ? [hc(v.pool, true)] : []), `proxy_timeout ${udp ? '60s' : '300s'};`].join('\n'))}\n}`); note('ok', v.name, `${L} becomes a stream server`); continue;
    }
    // HTTP: policies run first, then iRules in their order.
    let list = NOP; const left = [];
    for (const [kind, name] of [...v.policies.map(p => ['policy', p]), ...v.rules.map(r => ['iRule', r])]) {
      try {
        if (kind === 'iRule' && name === '/Common/_sys_https_redirect') { list = seq(list, [{ when: [], acts: [{ k: 'redirect', to: [{ lit: 'https://' }, { fn: 'hostname' }, { fn: 'uri' }], code: 302 }], end: true }], 0); continue; }
        const x = kind === 'policy' ? M.policies.get('policy:' + name) : M.rules.get('rule:' + name); if (!x || x.ghost) throw new Stop(0, 'It is not in this config.');
        if (kind === 'policy') { if (x.draft) continue; list = seq(list, policyRules(x), 0); } else { const r = readRule(x.raw, { groups, respond: true }); if (!r.rules) throw new Stop(r.stops[0].line, r.stops.map(s => `Line ${s.line}: ${s.why}`).join(' ')); if (r.copied.length) note('review', v.name, `${L}: data group ${r.copied.map(gbare).join(', ')} is copied`, 'A later change on the BIG-IP does not reach NGINX.'); list = seq(list, r.rules, 0); }
      } catch (e) { if (!(e instanceof Stop)) throw e; left.push(name); note('skip', v.name, `${L}: ${kind} ${gbare(name)} is not converted`, forNginx(e.why)); }
    }
    let D; const mark = [notes.length, geo.length]; try { const flat = list.slice(0, (list.findIndex(r => !r.when.length) + 1) || undefined); D = decide(v, id, tidy(flat)); } catch (e) { if (!(e instanceof Stop)) throw e; notes.length = mark[0]; geo.length = mark[1]; left.push('the rules'); note('skip', v.name, `${L}: its rules are not converted`, e.why); D = decide(v, id, NOP); }
    const xff = T.get('http') && T.get('http').some(n => M.pval(n, 'insert-xforwarded-for') === 'enabled') || v.snat.type === 'none', fb = T.get('http') && T.get('http').map(n => M.pval(n, 'fallback-host')).find(x => x && x !== 'none'); if (fb) note('review', v.name, `${L} redirects to ${fb} when no server is up`, 'Write an error_page for 502 and 504.');
    const always = !D.redirects.some(x => !x.startsWith('if')) && !D.resets.some(x => !x.startsWith('if')), target = D.pool === '""' ? '' : D.pool, sch = ss ? 'https' : 'http';
    const host = [...D.reqH.keys()].find(k => k.toLowerCase() === 'host'), loc = !always ? [] : !target ? ['return 444;'] : [
      ...(target.startsWith('$') && !v.pool ? [`if (${target} = "") { return 444; }`] : []), `proxy_pass ${sch}://${target}${D.uri || ''};`, 'proxy_http_version 1.1;', `proxy_set_header Host ${host ? D.reqH.get(host) : '$http_host'};`, ...(T.has('websocket') ? ['proxy_set_header Upgrade $http_upgrade;', 'proxy_set_header Connection $f5_upgrade;'] : ['proxy_set_header Connection "";']),
      ...(xff ? ['proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;'] : []), ...[...D.reqH].filter(([k]) => k !== host).map(([k, x]) => `proxy_set_header ${k} ${x};`), ...[...D.resH].flatMap(([k, x]) => [...(x.hide ? [`proxy_hide_header ${k};`] : []), ...(x.v !== '""' ? [`add_header ${k} ${x.v} always;`] : [])]), 'proxy_redirect off;', 'proxy_read_timeout 300s;', 'proxy_send_timeout 300s;'];
    if (always && target) snatNote();
    if (ss) note('review', v.name, `${L}: the servers' certificates are not checked`, 'That is how BIG-IP behaves unless its server SSL profile says otherwise. To check them, set proxy_ssl_verify on and proxy_ssl_trusted_certificate.'); if (T.has('websocket')) top.websocket = true;
    const body = [...left.map(x => `# Not converted: ${gbare(x)}`), ...guard, 'client_max_body_size 0;', ...(D.serverHdr ? ['server_tokens off;'] : []), ...(D.redirects.some(x => /return \d+ "[^"]*</.test(x)) ? ['default_type text/html;'] : []), ...(T.has('http-compression') ? ['gzip on;', 'gzip_proxied any;', 'gzip_types text/plain text/css application/javascript application/json application/xml;'] : []), ...D.resets, ...D.redirects, ...(loc.length ? [`location / {\n${I(1, loc.join('\n'))}\n}`] : [])];
    const servers = cs.length > 1 ? cs : [cs[0] || null];
    http.push([`# ${L}${v.description ? ': ' + v.description.replace(/[\r\n]+/g, ' ') : ''}`, ...D.maps, ...servers.map(p => `server {\n${I(1, [`listen ${adr}${p ? ' ssl' : ''}${servers.length > 1 && p.sniDefault ? ' default_server' : ''};`, ...(T.has('http2') && p ? ['http2 on;'] : []), `server_name ${p && servers.length > 1 && /^[\w.*-]+$/.test(p.serverName || '') ? p.serverName : '_'};`, ...(p ? tlsLines(p) : []), ...body].join('\n'))}\n}`)].join('\n\n'));
    note('ok', v.name, `${L} becomes ${servers.length > 1 ? `${servers.length} servers` : 'a server'}`, D.maps.length ? 'Its rules are maps: each request gets the number of the first rule that matches.' : '');
  }
  function hc(pool, st = false) {
    const P = M.pools.get('pool:' + pool), m = P && P.monitor.map(x => M.monitors.get('mon:' + x)).find(Boolean); if (!m && !(P && P.monitor.length)) return '';
    const iv = m && Number.isFinite(m.interval) ? m.interval : 5, f = m && Number.isFinite(m.timeout) ? Math.max(1, Math.round(m.timeout / iv)) : 3, uri = m && /^(?:GET|HEAD) (\/[^\s?#;{}"'$\\]*)/.exec(m.send || ''); return st ? `health_check interval=${iv}s fails=${f};` : `health_check interval=${iv}s fails=${f} uri=${uri ? uri[1] : '/'};`;
  }
  const U = m => [...m.values()].map(u => `# Pool ${gbare(u.name)}\nupstream ${u.id} {\n${I(1, u.lines.join('\n'))}\n}`);
  if (o.plus) { const l = [...ups.http.values()].filter(u => hc(u.name)); if (l.length) http.push(`# Active health checks (NGINX Plus). Nobody can reach these locations.\nserver {\n    listen unix:/var/run/nginx-checks.sock;\n${l.map(u => `    location /${u.id} {\n        proxy_pass http://${u.id};\n        ${hc(u.name)}\n    }`).join('\n')}\n}`); }
  if (needPath) top.push('# The path without its query, as the client sent it.\nmap $request_uri $f5_path {\n    "~^(?<f5_p>[^?]*)" $f5_p;\n}'); if (top.websocket) top.push('map $http_upgrade $f5_upgrade {\n    default upgrade;\n    "" "";\n}');
  const H = http.length ? `http {\n${I(1, ['variables_hash_max_size 4096;\nmap_hash_bucket_size 256;\n# BIG-IP passes these headers on; NGINX drops them unless told otherwise.\nunderscores_in_headers on;', ...top, ...geo, ...U(ups.http), ...http].join('\n\n'))}\n}\n` : '', ST = stream.length ? `stream {\n${I(1, [...U(ups.stream), ...stream].join('\n\n'))}\n}\n` : '';
  const conf = H || ST ? `# Written by the F5 toolkit from a BIG-IP config${o.plus ? ', for NGINX Plus' : ''}. Read it, then check it with: nginx -t\n# It needs NGINX 1.25.1 or later${stream.length ? ', with the stream module' : ''}.\n\nevents {\n    worker_connections 4096;\n}\n\n${[H, ST].filter(Boolean).join('\n')}` : '';
  const R = { skip: 0, review: 1, ok: 2 }; notes.sort((a, b) => R[a.kind] - R[b.kind]);
  return { conf, notes, vss: vss.length, done: http.filter(x => !/^# Active/.test(x)).length + stream.length, M };
}
const forNginx = w => w.replace(/ (A policy|Policies)[^.]*\./g, '').replace(/has no match in a policy/g, 'cannot be converted').replace(/ converter writes no policy/, ' converter reads nothing');
const NK = { skip: 'Not converted', review: 'Check', ok: 'Converted' };
function nginxMarkdown(N) { return `# BIG-IP to NGINX\n\n${N.done} of ${gplural(N.vss, 'virtual server')} converted.\n${['skip', 'review', 'ok'].map(k => { const l = N.notes.filter(x => x.kind === k); return l.length ? `\n## ${NK[k]}\n\n${l.map(x => `- ${x.title}${x.detail ? `\n  ${x.detail}` : ''}`).join('\n')}\n` : ''; }).join('')}`; }
