/* ================= 2. parseSnippet() ================= */
// Reads pasted CLI output into { type, nodes, edges, listen, notes }. A node carries every key it may be known by
// ("ep:10.1.20.11:8080", "host:shop.example.com", "pod:api-1"), so that later pastes find it again; a signal is
// one line of evidence with the status it speaks for.
const RANK = { unknown: 0, healthy: 1, degraded: 2, down: 3 }, worse = (a, b) => RANK[b] > RANK[a] ? b : a;
const TYPES = { curl: 'curl -v', tmsh: 'tmsh', kubectl: 'kubectl', trace: 'traceroute', sockets: 'netstat / ss', generic: 'Log lines' };
const MAX_LINES = 20000, MAX_EVIDENCE = 40;
const SERVICE_PORTS = { http: 80, https: 443, 'http-alt': 8080, webcache: 8080, 'https-alt': 8443, ssh: 22, domain: 53, postgresql: 5432, postgres: 5432, mysql: 3306, redis: 6379, 'ms-sql-s': 1433, ldap: 389, ldaps: 636, smtp: 25, any: 0 };
const isV4 = s => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split('.').every(x => +x < 256), isV6 = s => /^[0-9a-f:]*:[0-9a-f:]*:[0-9a-f:.]*$/i.test(s), isIp = s => isV4(s) || isV6(s);
const portOf = p => /^\d{1,5}$/.test(p) ? +p : SERVICE_PORTS[String(p).toLowerCase()] ?? null;
const show = (ip, port) => port ? `${ip.includes(':') ? `[${ip}]` : ip}:${port}` : ip, epKey = (ip, port) => `ep:${show(ip, port)}`;
// "10.1.1.1:443", "[::1]:443", "10.1.1.1.443" (macOS), "2001:db8::1.443" (BIG-IP), "10.1.1.1%2:80" (route domain), "*:80"
function endpoint(text) {
  const s = String(text).replace(/^\/[\w.-]+\//, '').replace(/%[\w-]+/, ''); let m;
  if ((m = /^\[([0-9a-f:.]+)\](?::([\w*-]+))?$/i.exec(s)) || (m = /^((?:\d{1,3}\.){3}\d{1,3})(?:[:.]([\w*-]+))?$/.exec(s)) || (m = /^([0-9a-f]*:[0-9a-f:]*:[0-9a-f]*)\.([\w*-]+)$/i.exec(s)) || (m = /^(\*|::|0\.0\.0\.0)[:.]([\w*-]+)$/.exec(s)) || (m = /^(::ffff:(?:\d{1,3}\.){3}\d{1,3}):([\w*-]+)$/i.exec(s))) {
    const ip = m[1].toLowerCase().replace(/^::ffff:(?=\d+\.)/, ''); if (ip !== '*' && !isIp(ip)) return null; return { ip, port: m[2] && m[2] !== '*' ? portOf(m[2]) || 0 : 0 };
  }
  return isV6(s) && !/\.\d+$/.test(s) ? { ip: s.toLowerCase(), port: 0 } : null;
}
const wild = ip => ip === '*' || ip === '0.0.0.0' || ip === '::', loop = ip => /^127\./.test(ip) || ip === '::1';
// A cluster name such as api.shop.svc.cluster.local, or a bare name, is also the Kubernetes service "api".
function hostKeys(name) { const h = name.toLowerCase().replace(/\.$/, ''), m = /^([\w-]+)\.([\w-]+)\.svc(\.|$)/.exec(h); return [`host:${h}`, ...(m ? [`svc:${m[1]}`] : h.includes('.') ? [] : [`svc:${h}`])]; }

function collector(type) {
  const nodes = [], edges = [], notes = [], listen = [];
  const node = (keys, p = {}) => {
    keys = keys.filter(Boolean); let n = nodes.find(x => keys.some(k => x.keys.includes(k)));
    if (!n) nodes.push(n = { keys: [], label: '', sub: '', kind: 'host', ev: [] });
    for (const k of keys) if (!n.keys.includes(k)) n.keys.push(k);
    if (p.label && !n.label) n.label = p.label; if (p.sub && !n.sub) n.sub = p.sub; if (p.kind && n.kind === 'host') n.kind = p.kind; return n;
  };
  const say = (x, s, line) => { if (x.ev.length < MAX_EVIDENCE || RANK[s] > 1) x.ev.push({ s, line: String(line).trim().replace(/^\|\s*/, '').slice(0, 400) }); return x; };
  const edge = (a, b, p = {}) => { if (a === b) return null; let e = edges.find(x => x.a === a.keys[0] && x.b === b.keys[0]); if (!e) edges.push(e = { a: a.keys[0], b: b.keys[0], label: '', ev: [], inferred: false }); if (p.label) e.label = p.label; if (p.inferred) e.inferred = true; if (p.line) say(e, p.s || 'unknown', p.line); return e; };
  const at = (ip, port, p = {}) => node([port ? epKey(ip, port) : `ip:${ip}`], { label: show(ip, port), ...p });
  return { nodes, node, say, edge, at, notes, listen, client: () => node(['client:self'], { label: 'Client', sub: 'where the command ran', kind: 'client' }), done: () => ({ type, nodes, edges, listen, notes }) };
}

/* ---- curl -v, curl -I and saved HTTP exchanges ---- */
function parseCurl(lines) {
  const c = collector('curl'); let t = null, from = '';
  const caller = () => from ? c.node([`pod:${from}`], { label: from, kind: 'pod' }) : c.client();
  const fresh = url => { const m = /^(https?):\/\/(\[[^\]]+\]|[^/:?#\s'"]+)(?::(\d+))?/i.exec(url || ''); t = { scheme: m ? m[1].toLowerCase() : '', host: m ? m[2].replace(/[[\]]/g, '') : '', port: m ? +(m[3] || (m[1].toLowerCase() === 'https' ? 443 : 80)) : 0, ip: '', tried: [], tls: '', status: 0, seen: [], bad: null, dns: '' }; };
  const flush = () => {
    if (!t || !t.host && !t.ip && !t.tried.length) { if (t && t.bad) c.notes.push('curl reported an error, but not for which host.'); t = null; return; }
    const ip = t.ip || t.tried[t.tried.length - 1]?.ip || (isIp(t.host) ? t.host : ''), port = t.port || t.tried[t.tried.length - 1]?.port || 0, named = t.host && !isIp(t.host);
    const me = caller(), label = `${(t.scheme || (t.tls || port === 443 ? 'https' : 'http')).toUpperCase()}${port ? `/${port}` : ''}`;
    // An address that did not answer before another one did is worth its own node.
    for (const a of t.tried) if (a.failed && a.ip !== ip) { const x = c.at(a.ip, a.port, { kind: 'server' }); c.say(x, a.s, a.failed); c.edge(me, x, { label, s: a.s, line: a.failed }); }
    const n = c.node([ip && port ? epKey(ip, port) : ip ? `ip:${ip}` : '', ...(named ? hostKeys(t.host) : [])], { label: named ? t.host : show(ip, port), sub: named ? ip ? show(ip, port) : port ? `port ${port}` : '' : '', kind: 'web' });
    const s = t.bad ? t.bad.s : t.status ? t.status >= 500 ? 'down' : t.status >= 300 ? 'degraded' : 'healthy' : t.ip ? 'unknown' : 'unknown';
    for (const l of t.seen) if (!t.bad || l !== t.bad.line) c.say(n, 'unknown', l);
    const line = t.bad ? t.bad.line : t.statusLine; if (line) c.say(n, s, line);
    c.edge(me, n, { label: t.status ? `${label} · ${t.status}` : label, s, line: line || t.seen[0] || '' });
    if (t.dns) { const d = c.node(['dns:resolver'], { label: 'DNS resolver', sub: 'name lookups', kind: 'dns' }); c.say(d, t.dns, t.bad.line); c.edge(me, d, { label: 'DNS/53', s: t.dns, line: t.bad.line }); }
    t = null;
  };
  const fail = (s, line, dns) => { if (!t) fresh(''); if (!t.bad || RANK[s] >= RANK[t.bad.s]) t.bad = { s, line }; if (dns) t.dns = worse(t.dns || 'unknown', dns); };
  for (const raw of lines) {
    const line = raw.trim(), l = line.replace(/^[*<>]\s+/, ''); let m;
    if (/\bcurl\s/.test(line) && !/^[*<>]/.test(line) && !/^curl:/.test(line)) { flush(); from = /\bexec\s+(?:.*?\s)?(?:pod\/)?([a-z0-9][\w.-]*)\s+(?:-c\s+\S+\s+)?--\s/.exec(line)?.[1] || ''; const u = /https?:\/\/[^\s'"]+/i.exec(line) || /\s((?:[\w-]+\.)+[a-z]{2,}(?::\d+)?(?:\/\S*)?)(?:\s|$)/i.exec(line); fresh(u ? /^http/i.test(u[0]) ? u[0] : `http://${u[1]}` : ''); continue; }
    if (!t) fresh('');
    if ((m = /Issue another request to this URL: '([^']+)'/.exec(l))) { flush(); fresh(m[1]); continue; }
    if ((m = /^Host (\S+):(\d+) was resolved/.exec(l))) { t.host ||= m[1]; t.port ||= +m[2]; t.seen.push(line); }
    else if ((m = /^Trying (\S+?)(?::(\d+))?\.\.\.$/.exec(l))) { const e = endpoint(m[1]) || endpoint(`[${m[1].replace(/[[\]]/g, '')}]`); if (e) t.tried.push({ ip: e.ip, port: +(m[2] || t.port || 0) }); }
    else if ((m = /^Connected to (\S+) \(([^)\s]+)\) port (\d+)/.exec(l)) || (m = /^Established connection to (\S+) \(([^)\s]+) port (\d+)/.exec(l))) { t.host ||= m[1]; const e = endpoint(m[2]) || endpoint(`[${m[2]}]`); t.ip = e ? e.ip : ''; t.port = +m[3]; t.seen.push(line); t.tried.forEach(a => { if (a.failed || a.ip === t.ip) return; a.failed = ''; }); if (t.bad && !t.dns) t.bad = null; }
    else if ((m = /^connect to (\S+) port (\d+).* failed: (.*)$/i.exec(l))) { const s = /timed? ?out/i.test(m[3]) ? 'degraded' : 'down', a = t.tried.find(x => x.ip === m[1].toLowerCase()) || (isIp(m[1]) && (t.tried.push({ ip: m[1].toLowerCase(), port: +m[2] }), t.tried[t.tried.length - 1])); if (a) { a.failed = line; a.s = s; } fail(s, line); }
    else if ((m = /^SSL connection using (\S+)/.exec(l))) { t.tls = m[1]; t.seen.push(line); }
    else if (/\bTLS\b.*\balert\b/i.test(l)) { if (!/close notify/i.test(l)) fail('down', line); }
    else if ((m = /^HTTP\/[\d.]+ (\d{3})\b/.exec(l))) { if (+m[1] >= 200) { t.status = +m[1]; t.statusLine = line; } }
    else if ((m = /^Host: (\S+)/i.exec(l)) && /^>/.test(line)) { const h = /^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(m[1]); if (h) { t.host ||= h[1]; t.port ||= +(h[2] || 0); } }
    else if ((m = /^curl: \((\d+)\) (.*)$/.exec(l))) {
      const code = +m[1], what = m[2]; let h;
      if ((h = /(?:resolve host|resolve proxy):? ?'?([\w.-]+)/i.exec(what)) || (h = /connect to (\S+) port (\d+)/i.exec(what))) { t.host ||= h[1].replace(/[[\]]/g, ''); if (h[2]) t.port ||= +h[2]; }
      if (code === 6 || code === 5) fail('down', line, 'degraded'); else if (code === 28) /resolv/i.test(what) && !t.ip && !t.tried.length ? fail('degraded', line, 'down') : fail('degraded', line);
      else if (code === 7) fail(/timed? ?out|timeout/i.test(what) && !/refused/i.test(t.bad?.line || '') ? 'degraded' : 'down', t.bad && t.bad.s === 'down' ? t.bad.line : line); else fail([35, 51, 52, 56, 60, 16, 92].includes(code) ? 'down' : 'degraded', line);
    }
    else if (/could not resolve|name or service not known|NXDOMAIN/i.test(l)) { if ((m = /resolve host:? ?'?([\w.-]+)/i.exec(l))) t.host ||= m[1]; fail('down', line, 'degraded'); }
    else if (/^resolving timed out/i.test(l)) fail('degraded', line, 'down');
    else if (/connection refused|connection reset|empty reply|no route to host|network is unreachable/i.test(l)) fail('down', line);
    else if (/timed out/i.test(l)) fail('degraded', line);
  }
  flush(); return c.done();
}

/* ---- tmsh show / list ltm virtual, pool, node ---- */
function parseTmsh(lines) {
  const c = collector('tmsh'), found = []; let cur = null, pool = null; const short = n => n.replace(/^\/Common\//, '');
  const stack = [];
  for (const raw of lines) {
    const line = raw.trim().replace(/^\|\s*/, '').trim(); let m;
    if ((m = /Ltm::(Virtual Server|Virtual Address|Pool Member|Pool|Node)\s*:\s*(\S+)/i.exec(line))) { const kind = m[1].toLowerCase(); cur = { kind, name: short(m[2]), f: {}, lines: [raw], pool: null }; if (kind === 'pool') pool = cur; if (kind === 'pool member') cur.pool = pool; found.push(cur); continue; }
    if ((m = /^ltm (virtual|pool|node) (\S+) \{(\s*\})?$/.exec(line))) { cur = { kind: m[1] === 'virtual' ? 'virtual server' : m[1], name: short(m[2]), f: {}, lines: [raw], pool: null }; found.push(cur); stack.length = 0; if (!m[3]) stack.push({ top: cur }); if (cur.kind === 'pool') pool = cur; continue; }
    if (stack.length) {   // the config form, with braces
      const inMembers = stack[stack.length - 1].members;
      if (line === '}') { stack.pop(); if (stack.length) cur = stack[stack.length - 1].member || stack[0].top; continue; }
      if (/^members\b.*\{$/.test(line)) { stack.push({ members: true }); continue; }
      if (inMembers && (m = /^(\S+) \{(\s*\})?$/.exec(line))) { const member = { kind: 'pool member', name: short(m[1]), f: {}, lines: [raw], pool }; found.push(member); if (!m[2]) { stack.push({ member }); cur = member; } continue; }
      if (/\{$/.test(line)) { stack.push({}); continue; }
      if ((m = /^(destination|pool|address|state|session|monitor)\s+(\S.*)$/.exec(line))) { cur.f[m[1]] = m[2]; cur.lines.push(raw); }
      continue;
    }
    if (!cur) continue;
    if ((m = /^(Availability|State|Reason|Destination|IP Address|Pool|Default Pool|Current Active Members|Total Members|Monitor)\s*:\s*(.*)$/i.exec(line))) { const k = m[1].toLowerCase(); if (!(k in cur.f)) { cur.f[k] = m[2].trim(); cur.lines.push(raw); } }
    else if ((m = /^Current Connections\s+(\S+)/i.exec(line)) && !cur.f.conns) { cur.f.conns = m[1]; cur.lines.push(raw); }
  }
  const health = f => { const a = (f.availability || f.state || '').toLowerCase(), off = /disabled|forced/i.test(`${f.state || ''} ${f.session || ''} ${f.availability || ''}`); return /offline|unavailable|^down|user-down/.test(a) ? 'down' : off || /unknown/.test(a) ? 'degraded' : /^(available|up)$/.test(a) ? 'healthy' : 'unknown'; };
  const nodes = new Map();
  for (const x of found) {
    const s = health(x.f); let n;
    if (x.kind === 'virtual server' || x.kind === 'virtual address') { const d = endpoint(x.f.destination || '') || (x.f.destination && endpoint(x.f.destination.replace(/^\/[\w.-]+\//, ''))); n = c.node([`vs:${x.name}`, d && !wild(d.ip) ? d.port ? epKey(d.ip, d.port) : `ip:${d.ip}` : ''], { label: x.name, sub: d ? show(d.ip, d.port) : '', kind: 'vip' }); }
    else if (x.kind === 'pool') n = c.node([`pool:${x.name}`], { label: x.name, sub: x.f['total members'] ? `${x.f['current active members'] ?? '?'} of ${x.f['total members']} members up` : 'pool', kind: 'pool' });
    else { const e = endpoint(x.name), ip = e ? e.ip : endpoint(x.f['ip address'] || x.f.address || '')?.ip, port = e ? e.port : portOf(/[:.]([\w-]+)$/.exec(x.name)?.[1] || '') || 0; n = c.node([ip ? port ? epKey(ip, port) : `ip:${ip}` : `member:${x.name}`, ip && !e ? `member:${x.name}` : ''], { label: ip && !e ? x.name.replace(/:[\w-]+$/, '') : ip ? show(ip, port) : x.name, sub: ip && !e ? show(ip, port) : '', kind: 'server' }); }
    nodes.set(x, n);
    const key = x.lines.find(l => /Availability|\bstate\b/i.test(l));
    for (const l of x.lines) if (l !== key) c.say(n, 'unknown', l); if (key) c.say(n, s, key.trim() + (x.f.reason && s !== 'healthy' ? `  (${x.f.reason})` : ''));
    if (x.f.conns) n.conns = x.f.conns;
  }
  for (const x of found) {
    const target = x.f.pool || x.f['default pool'], conns = x.f.conns ? ` · ${x.f.conns} conns` : '';
    if (target && x.kind === 'virtual server' && target !== 'none') c.edge(nodes.get(x), c.node([`pool:${short(target)}`], { label: short(target), sub: 'pool', kind: 'pool' }), { label: `pool${conns}`, line: x.lines.find(l => l.includes(target)) });
    if (x.kind === 'pool member' && x.pool) { const n = nodes.get(x), s = n.ev.reduce((a, e) => worse(a, e.s), 'unknown'), port = /:(\d+)$/.exec(n.keys[0])?.[1]; c.edge(nodes.get(x.pool), n, { label: `${port ? `TCP/${port}` : 'member'}${conns}`, s, line: x.lines[0] }); }
  }
  if (!found.length) c.notes.push('No virtual server, pool or member was found in this tmsh output.');
  return c.done();
}

/* ---- kubectl get svc, pods, endpoints ---- */
const POD_DOWN = /CrashLoopBackOff|ImagePull|ErrImage|InvalidImage|OOMKilled|Evicted|NodeLost|Error|Failed/i;
function parseKubectl(lines) {
  const c = collector('kubectl'); let head = null;
  for (const raw of lines) {
    const line = raw.trim(); if (!line) { head = null; continue; }
    if (/^(NAMESPACE\s+)?NAME\s+\S/.test(line)) { head = line.replace(/NOMINATED NODE/, 'NOMINATED').replace(/READINESS GATES/, 'GATES').split(/\s+/); continue; }
    // "27 (2m14s ago)" is one column.
    const cells = line.replace(/(\s\d+) \(([^)]*) ago\)/, (_, n, t) => `${n}(${t.replace(/\s/g, '')})`).split(/\s+/);
    const bare = !head && (/^\d+\/\d+$/.test(cells[1]) ? ['NAME', 'READY', 'STATUS', 'RESTARTS', 'AGE'] : /^\d+\/\d+$/.test(cells[2]) ? ['NAMESPACE', 'NAME', 'READY', 'STATUS', 'RESTARTS', 'AGE'] : /^(ClusterIP|NodePort|LoadBalancer|ExternalName)$/.test(cells[1]) ? ['NAME', 'TYPE', 'CLUSTER-IP', 'EXTERNAL-IP', 'PORT(S)', 'AGE'] : null);
    if (!head && !bare) continue;
    const row = Object.fromEntries((head || bare).map((h, i) => [h, cells[i] ?? ''])), name = row.NAME.replace(/^(pod|service|svc|endpoints)\//, ''), ns = row.NAMESPACE;
    if (!name) continue;
    if ('READY' in row && 'STATUS' in row && /^\d+\/\d+$/.test(row.READY)) {
      const [r, all] = row.READY.split('/').map(Number), s = POD_DOWN.test(row.STATUS) ? 'down' : /^(Completed|Succeeded)$/.test(row.STATUS) || row.STATUS === 'Running' && r === all && all > 0 ? 'healthy' : 'degraded', restarts = parseInt(row.RESTARTS, 10) || 0;
      const n = c.node([`pod:${name}`, isIp(row.IP || '') ? `ip:${row.IP}` : ''], { label: name, sub: `${row.READY} ${row.STATUS}${restarts ? ` · ${restarts} restart${restarts === 1 ? '' : 's'}` : ''}`, kind: 'pod' }); c.say(n, s, line);
      if (row.NODE && row.NODE !== '<none>') c.edge(n, c.node([`node:${row.NODE}`], { label: row.NODE, sub: 'Kubernetes node', kind: 'server' }), { label: 'runs on', line });
    } else if ('CLUSTER-IP' in row) {
      const ports = [...(row['PORT(S)'] || '').matchAll(/(\d+)(?::\d+)?\/(TCP|UDP|SCTP)/g)], ip = isIp(row['CLUSTER-IP']) ? row['CLUSTER-IP'] : '', exts = (row['EXTERNAL-IP'] || '').split(',').filter(isIp), pend = /pending/.test(row['EXTERNAL-IP'] || '');
      const n = c.node([`svc:${name}`, ...ports.flatMap(p => [ip, ...exts].filter(Boolean).map(a => epKey(a, +p[1]))), ip && !ports.length ? `ip:${ip}` : ''], { label: name, sub: ip ? show(ip, ports.length ? +ports[0][1] : 0) : `${ns ? `${ns} · ` : ''}${row.TYPE || 'service'}`, kind: 'service' }); c.say(n, pend ? 'degraded' : 'unknown', line);
    } else if ('ENDPOINTS' in row) {
      const n = c.node([`svc:${name}`], { label: name, sub: 'service', kind: 'service' }), list = row.ENDPOINTS.split(',').map(endpoint).filter(Boolean); c.say(n, /<none>/.test(row.ENDPOINTS) || !row.ENDPOINTS ? 'down' : 'healthy', line);
      for (const e of list) c.edge(n, c.at(e.ip, e.port, { kind: 'pod' }), { label: `TCP/${e.port}`, line });
    } else if (row.STATUS && /Ready/.test(row.STATUS)) c.say(c.node([`node:${name}`], { label: name, sub: 'Kubernetes node', kind: 'server' }), /NotReady/.test(row.STATUS) ? 'down' : /Disabled/.test(row.STATUS) ? 'degraded' : 'healthy', line);
  }
  const all = c.done(); if (!all.nodes.length) all.notes.push(lines.some(l => /No resources found/i.test(l)) ? 'kubectl found no resources.' : 'No service, pod or endpoint rows were found.'); return all;
}

/* ---- traceroute, tracepath, tracert, mtr ---- */
function parseTrace(lines) {
  const c = collector('trace'), traced = []; let dest = null, hops = [];
  const flush = () => {
    if (!hops.length) { dest = null; return; } if (dest) traced.push(dest.ip || dest.host);
    let prev = c.client(), prevMs = 0, prevKey = 'client', gap = null, reached = false; const target = dest && c.node([dest.ip ? `ip:${dest.ip}` : '', ...(dest.host && !isIp(dest.host) ? hostKeys(dest.host) : [])], { label: dest.host || dest.ip, sub: dest.host && dest.host !== dest.ip ? dest.ip : 'destination', kind: 'web' }), last = hops.length - 1;
    const closeGap = tail => {
      const range = gap.from === gap.to ? `hop ${gap.from}` : `hops ${gap.from}–${gap.to}`, s = tail ? 'down' : 'unknown', n = c.node([`gap:${dest ? dest.ip || dest.host : 'trace'}:${prevKey}`], { label: `No reply, ${range}`, sub: tail ? 'the trace ends here' : 'later hops do answer', kind: 'gap' });
      for (const l of gap.lines.slice(0, 5)) c.say(n, s, l); c.edge(prev, n, { label: '* * *', s: tail ? 'down' : 'degraded', line: gap.lines[0] }); prev = n; gap = null;
    };
    hops.forEach((h, i) => {
      if (!h.ip) { if (gap) { gap.to = h.n; gap.lines.push(h.line); } else gap = { from: h.n, to: h.n, lines: [h.line] }; return; }
      if (gap) closeGap(false);
      const isDest = dest && h.ip === dest.ip, n = isDest ? target : c.node([`ip:${h.ip}`, ...(h.host && h.host !== h.ip ? [`host:${h.host.toLowerCase()}`] : [])], { label: h.host || h.ip, sub: h.host && h.host !== h.ip ? h.ip : `hop ${h.n}`, kind: 'hop' });
      const delta = h.ms - prevMs, slow = delta > 100, s = h.bad ? 'down' : slow || h.loss >= 5 && i === last ? 'degraded' : 'healthy'; c.say(n, s, h.line);
      c.edge(prev, n, { label: `${h.ms < 10 ? h.ms.toFixed(1) : Math.round(h.ms)} ms${slow ? ` (+${Math.round(delta)})` : ''}`, s, line: h.line }); prev = n; prevKey = h.ip; if (h.ms) prevMs = h.ms; if (isDest) reached = true;
    });
    if (gap) closeGap(true);
    if (target && !reached) { const line = `The trace to ${dest.host || dest.ip} never reached it (${hops.length} hops shown).`, cut = prev.kind === 'gap'; c.say(target, cut ? 'degraded' : 'unknown', line); c.edge(prev, target, { label: 'not reached', s: cut ? 'down' : 'unknown', line, inferred: true }); }
    hops = []; dest = null;
  };
  for (const raw of lines) {
    const line = raw.trim(); let m;
    if ((m = /^traceroute6? to (\S+) \(([^)]+)\)/i.exec(line)) || (m = /^Tracing route to (\S+)(?: \[([^\]]+)\])?/i.exec(line))) { flush(); dest = { host: m[1], ip: (m[2] || (isIp(m[1]) ? m[1] : '')).toLowerCase() }; continue; }
    if ((m = /^\s*(?:mtr|traceroute|tracert|tracepath)\b.*?\s((?:[\w-]+\.)+[\w-]+)\s*$/.exec(line.replace(/^.*?[$#>]\s*/, ' ')))) { flush(); dest = { host: m[1], ip: isIp(m[1]) ? m[1] : '' }; continue; }
    if ((m = /^(\d{1,2})\.\s*(?:\|--)?\s*(\S+)\s+([\d.]+)%\s+\d+\s+([\d.]+)\s+([\d.]+)/.exec(line))) { const quiet = /^\?+$/.test(m[2]) || +m[3] >= 100; hops.push({ n: +m[1], ip: quiet ? '' : isIp(m[2]) ? m[2] : `name-${m[2]}`, host: isIp(m[2]) ? '' : m[2], ms: +m[5], loss: +m[3], line }); continue; }
    if (!(m = /^(\d{1,2}):?\??:?\s+(.*)$/.exec(line))) continue;
    const rest = m[2], times = [...rest.matchAll(/<?\s?(\d+(?:\.\d+)?)\s*ms/g)].map(x => +x[1]), named = /([\w.-]+)\s+[([]([0-9a-f.:]+)[)\]]/i.exec(rest), ip = named && isIp(named[2]) ? named[2] : rest.split(/\s+/).find(isIp) || '';
    if (!ip && !/\*|timed out|no reply/i.test(rest)) continue;
    hops.push({ n: +m[1], ip: ip.toLowerCase(), host: named && !isIp(named[1]) ? named[1] : '', ms: times.length ? times.reduce((a, b) => a + b, 0) / times.length : 0, loss: 0, bad: /![HNXPA]\b/.test(rest) || /unreachable/i.test(rest), line });
  }
  // A name that mtr resolved has no address: it is known by the name only.
  hops.forEach(h => { if (/^name-/.test(h.ip) && dest && h.host === dest.host) dest.ip ||= h.ip; });
  flush(); const out = c.done(); if (!out.nodes.length) out.notes.push('No hops were found.'); for (const n of out.nodes) if (/^ip:name-/.test(n.keys[0]) && n.sub.startsWith('name-')) n.sub = ''; out.traced = traced; return out;
}

/* ---- netstat and ss ---- */
const TCP_STATES = { ESTAB: 'ESTABLISHED', SYN_RECV: 'SYN_RECEIVED', SYN_RCVD: 'SYN_RECEIVED', LISTENING: 'LISTEN' }, STATE = /^(ESTAB(LISHED)?|LISTEN(ING)?|SYN[-_](SENT|RECV|RECEIVED|RCVD)|(CLOSE|TIME|LAST)[-_](WAIT|ACK)|FIN[-_]WAIT[-_]?[12]|CLOSED|CLOSING|UNCONN)$/;
function parseSockets(lines) {
  const c = collector('sockets'), rows = [];
  for (const raw of lines) {
    const line = raw.trim(), cells = line.split(/\s+/), st = cells.find(x => STATE.test(x.toUpperCase())), eps = cells.map(endpoint).filter(Boolean); if (eps.length < 1 || !/^(tcp|udp)/i.test(cells[0]) && !st) continue;
    const s = st ? st.toUpperCase().replace(/-/g, '_') : /^udp/i.test(cells[0]) ? 'UNCONN' : ''; if (!s) continue;
    rows.push({ l: eps[0], r: eps[1] && !wild(eps[1].ip) && eps[1].port ? eps[1] : null, s: TCP_STATES[s] || s, line, proc: /users:\(\("([^"]+)"/.exec(line)?.[1] || /\s\d+\/([\w.-]+)/.exec(line)?.[1] || '' });
  }
  const listens = rows.filter(r => r.s === 'LISTEN'), open = new Set(listens.map(r => r.l.port)), hosts = new Set(rows.filter(r => !wild(r.l.ip) && !loop(r.l.ip)).map(r => r.l.ip)), groups = new Map(), waiting = new Map();
  for (const r of rows) {
    if (!r.r || loop(r.r.ip) || loop(r.l.ip)) continue; const inbound = open.has(r.l.port) || r.l.port < 32768 && r.r.port >= 32768 && !SERVICE_SET.has(r.r.port), k = inbound ? `in|${r.r.ip}|${show(r.l.ip, r.l.port)}` : `out|${r.l.ip}|${show(r.r.ip, r.r.port)}`;
    if (!groups.has(k)) groups.set(k, { inbound, l: r.l, r: r.r, n: {}, rows: [] }); const g = groups.get(k); g.n[r.s] = (g.n[r.s] || 0) + 1; g.rows.push(r); const w = show(r.l.ip, inbound ? r.l.port : 0); if (r.s === 'CLOSE_WAIT') waiting.set(w, (waiting.get(w) || 0) + 1);
  }
  const peers = {}; for (const g of groups.values()) if (g.inbound) (peers[show(g.l.ip, g.l.port)] ||= []).push(g);
  for (const g of groups.values()) {
    const lk = show(g.l.ip, g.inbound ? g.l.port : 0), mine = g.inbound ? c.at(g.l.ip, g.l.port, { sub: g.rows[0].proc, kind: 'server' }) : c.node([`ip:${g.l.ip}`], { label: g.l.ip, sub: g.rows[0].proc || 'this host', kind: 'server' }), many = g.inbound && peers[lk].length > 8;
    const other = many ? c.node([`peers:${lk}`], { label: `${peers[lk].length} clients`, sub: `of ${lk}`, kind: 'client' }) : g.inbound ? c.node([`ip:${g.r.ip}`], { label: g.r.ip, sub: 'connects from here', kind: 'client' }) : c.at(g.r.ip, g.r.port, { kind: DB_PORTS.has(g.r.port) ? 'db' : 'server', sub: PORT_NAME[g.r.port] || '' });
    const cw = waiting.get(lk) >= 3 && g.n.CLOSE_WAIT, syn = g.n.SYN_SENT, tw = g.n.TIME_WAIT >= 20, half = g.n.SYN_RECEIVED >= 5, s = cw || syn || tw || half ? 'degraded' : g.n.ESTABLISHED ? 'healthy' : 'unknown', sum = Object.entries(g.n).map(([k, v]) => `${v} ${k}`).join(', ');
    for (const r of g.rows.slice(0, 6)) c.say(mine, 'unknown', r.line); const line = `${g.rows.length} connection${g.rows.length === 1 ? '' : 's'} ${g.inbound ? 'from' : 'to'} ${g.inbound ? g.r.ip : show(g.r.ip, g.r.port)}: ${sum}`;
    // CLOSE_WAIT: the other side has closed and this program has not. SYN_SENT: the other side does not answer.
    c.say(mine, cw || half ? 'degraded' : g.n.ESTABLISHED ? 'healthy' : 'unknown', line); c.say(other, syn && !g.inbound ? 'degraded' : g.n.ESTABLISHED ? 'healthy' : 'unknown', line);
    const [a, b] = g.inbound ? [other, mine] : [mine, other]; c.edge(a, b, { label: `TCP/${g.inbound ? g.l.port : g.r.port} · ${cw ? `${g.n.CLOSE_WAIT} CLOSE_WAIT` : syn ? 'SYN_SENT' : tw ? `${g.n.TIME_WAIT} TIME_WAIT` : `${g.rows.length} conn`}`, s, line });
  }
  const only = hosts.size === 1 ? [...hosts][0] : '';
  for (const r of listens.slice(0, 40)) { if (loop(r.l.ip)) continue; const ip = wild(r.l.ip) ? only : r.l.ip, n = ip ? c.at(ip, r.l.port, { sub: r.proc, kind: DB_PORTS.has(r.l.port) ? 'db' : 'server' }) : c.node([`listen:${r.l.port}`], { label: `${r.proc || 'Listener'} :${r.l.port}`, sub: 'listening, address not shown', kind: 'server' }); c.say(n, 'healthy', r.line); }
  if (listens.length) c.listen.push(...[...hosts].map(ip => ({ ip, ports: [...new Set(listens.filter(r => wild(r.l.ip) || r.l.ip === ip).map(r => r.l.port))] })));
  const out = c.done(); if (!rows.length) out.notes.push('No socket rows were found.'); return out;
}
const PORT_NAME = { 5432: 'PostgreSQL', 3306: 'MySQL', 1433: 'SQL Server', 1521: 'Oracle', 27017: 'MongoDB', 6379: 'Redis', 9200: 'Elasticsearch', 9042: 'Cassandra', 11211: 'Memcached', 5672: 'RabbitMQ', 9092: 'Kafka', 53: 'DNS', 389: 'LDAP', 636: 'LDAPS' };
const DB_PORTS = new Set([5432, 3306, 1433, 1521, 27017, 6379, 9200, 9042, 11211]), SERVICE_SET = new Set([...Object.keys(PORT_NAME).map(Number), 80, 443, 8080, 8443]);

/* ---- anything else: log lines and JSON ---- */
const HOSTNAME = /(?<![\w.@-])(?<!(?<!\/)\/)(?!(?:com|org|net|io|java|javax)\.)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,12}(?!(?:log|conf|cfg|java|py|js|ts|go|rb|php|json|ya?ml|html?|txt|xml|sh|so|jar|class|sql|key|pem|crt|gz)\b)[a-z]{2,}(?![\w-]|\.\w)/g;
const BAD = /\b(refused|reset|50[0234]|OOMKilled|CrashLoopBackOff|unreachable|no route to host|fatal|critical|panic|failed|failure|unhealthy|offline|not healthy|ERR|ERROR|down)\b/i, SLOW = /\b(time[d-]?[ -]?out|warn(ing)?|slow|degraded|429|retry(ing)?|latency|SYN_SENT|CLOSE_WAIT)\b/i, GOOD = /\b(healthy|OK|200|available|succeeded|success|up|passed)\b/;
function lineStatus(l) { const slow = SLOW.test(l), hard = /\b(refused|reset|50[0234]|OOMKilled|CrashLoopBackOff|unreachable|no route to host|unhealthy|offline|fatal|panic)\b/i.test(l); return hard ? 'down' : slow ? 'degraded' : BAD.test(l) ? 'down' : GOOD.test(l) ? 'healthy' : 'unknown'; }
function endpointsIn(line) {
  const out = [], add = (i, e) => { if (!out.some(x => x.i === i)) out.push({ i, ...e }); };
  for (const m of line.matchAll(/(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?(?![\w]|\.\d)/g)) if (isV4(m[1]) && !wild(m[1]) && !loop(m[1])) add(m.index, { ip: m[1], port: +(m[2] || 0) });
  for (const m of line.matchAll(HOSTNAME)) { const p = /^:(\d{1,5})\b/.exec(line.slice(m.index + m[0].length)); add(m.index, { host: m[0], port: +(p ? p[1] : 0) }); }
  return out.sort((a, b) => a.i - b.i);
}
function jsonLines(text) {
  if (!/^\s*[[{]/.test(text)) return null; let v; try { v = JSON.parse(text); } catch { return null; }
  const out = [], walk = (o, d) => { if (d > 12 || out.length > 2000 || !o || typeof o !== 'object') return; if (Array.isArray(o)) { o.forEach(x => walk(x, d + 1)); return; } const flat = Object.entries(o).filter(([, x]) => x !== null && typeof x !== 'object'); if (flat.length) out.push(flat.map(([k, x]) => `${k}=${x}`).join(' ')); Object.values(o).forEach(x => walk(x, d + 1)); };
  walk(v, 0); return out;
}
function parseGeneric(lines) {
  const c = collector('generic'); c.mentions = [];
  const make = e => e.ip ? c.at(e.ip, e.port, { kind: DB_PORTS.has(e.port) ? 'db' : e.port === 53 ? 'dns' : 'host', sub: PORT_NAME[e.port] || '' }) : c.node(hostKeys(e.host), { label: e.host, sub: e.port ? `port ${e.port}` : '', kind: 'host' });
  for (const raw of jsonLines(lines.join('\n')) || lines) {
    const line = raw.trim(); if (!line) continue; const s = lineStatus(line); let found = endpointsIn(line);
    const up = /upstream: "\w+:\/\/([^/"]+)/.exec(line), cl = /client: ([0-9a-f.:]+)/.exec(line), srv = /server: ([\w.-]+)/.exec(line);
    if (up && endpoint(up[1])) { const e = endpoint(up[1]), chain = [cl && isIp(cl[1]) && c.node([`ip:${cl[1]}`], { label: cl[1], sub: 'client', kind: 'client' }), srv && /\w/.test(srv[1]) && c.node(hostKeys(srv[1]), { label: srv[1], kind: 'web' }), c.at(e.ip, e.port, { kind: 'server' })].filter(Boolean); chain.forEach((n, i) => { c.say(n, i === chain.length - 1 ? s : 'unknown', line); if (i) c.edge(chain[i - 1], n, { label: i === chain.length - 1 ? 'upstream' : '', s: i === chain.length - 1 ? s : 'unknown', line }); }); continue; }
    // "lookup api.example.com on 10.0.0.10:53": the server failed, not the name.
    const dns = /lookup \S+ on ((?:\d{1,3}\.){3}\d{1,3}):53/.exec(line); if (dns) { const pair = /((?:\d{1,3}\.){3}\d{1,3}):\d+->/.exec(line), d = c.at(dns[1], 53, { label: 'DNS resolver', sub: show(dns[1], 53), kind: 'dns' }); if (!c.named) { c.named = true; d.keys.push('dns:resolver'); } c.say(d, s === 'healthy' ? s : 'down', line); c.mentions.push({ s: 'degraded', line, to: d.keys[0], ip: pair ? pair[1] : '' }); continue; }
    if (!found.length) { if (s !== 'unknown') c.mentions.push({ s, line }); continue; }
    found = found.slice(0, 6); const nodes = [...new Set(found.map(make))], target = nodes[nodes.length - 1], arrow = nodes.length === 2 && /->|→|=>|\bto\b|\bfrom\b|connect|upstream/i.test(line);
    if (nodes.length <= 2 || arrow) nodes.forEach(n => c.say(n, n === target ? s : 'unknown', line)); else nodes.forEach(n => c.say(n, s, line));
    if (arrow) c.edge(nodes[0], target, { label: found[found.length - 1].port ? `TCP/${found[found.length - 1].port}` : '', s, line });
  }
  return { ...c.done(), mentions: c.mentions };
}

/* ---- which one is it ---- */
const COMMAND = /^\s*(?:\S{0,80}(?:\s[^$#%>]{0,60})?[$#%>]\s*)?(?:sudo\s+)?(?:kubectl\s+exec\b.*?--\s+)?(curl|tmsh|kubectl|oc|traceroute6?|tracepath|tracert|mtr|netstat|ss|show\s+ltm|list\s+ltm)\s+(?!to\s)\S/;
const COMMAND_TYPE = { curl: 'curl', tmsh: 'tmsh', kubectl: 'kubectl', oc: 'kubectl', mtr: 'trace', netstat: 'sockets', ss: 'sockets' };
function detectType(text) {
  const has = (re, n = 1) => (text.match(re) || []).length >= n;
  if (has(/Ltm::(Virtual|Pool|Node)|^\s*ltm (virtual|pool|node) \S+ \{/gm)) return 'tmsh';
  if (has(/^\s*(NAMESPACE\s+)?NAME\s+.*(READY|CLUSTER-IP|ENDPOINTS|STATUS)/gm) || has(/^\S+\s+\d+\/\d+\s+[A-Z]\w+\s+\d+/gm)) return 'kubectl';
  if (has(/^\s*(traceroute6? to|Tracing route to|HOST:.*Loss%)/gim) || has(/^\s*\d{1,2}(\.\s*\|--|:)?\s+(\S.*\bms\b|\* \* \*)/gm, 2)) return 'trace';
  if (has(/^\s*(tcp|udp)\S*\s+\d+\s+\d+\s+\S+[:.]\S+\s/gim) || has(/^\s*(tcp|udp)?\s*(ESTAB|LISTEN|SYN-SENT|SYN-RECV|CLOSE-WAIT|TIME-WAIT|FIN-WAIT-\d|UNCONN|LAST-ACK)\s+\d+\s+\d+/gm)) return 'sockets';
  if (has(/^curl: \(\d+\)/gm) || has(/^[*] +(Trying|Connected|Host|Could not|Connection|TLS|SSL|Resolving|Established)/gm) || has(/^(< )?HTTP\/[\d.]+ \d{3}/gm)) return 'curl';
  return 'generic';
}
function segments(text) {
  const out = []; let cur = { cmd: '', lines: [] };
  for (const line of text.split('\n')) { const m = COMMAND.exec(line); if (m) { if (cur.lines.some(l => l.trim())) out.push(cur); const w = m[1].split(/\s/)[0].toLowerCase(); cur = { cmd: COMMAND_TYPE[w] || (/^trace/.test(w) ? 'trace' : 'tmsh'), lines: [line] }; } else cur.lines.push(line); }
  if (cur.lines.some(l => l.trim())) out.push(cur); return out;
}
const PARSERS = { curl: parseCurl, tmsh: parseTmsh, kubectl: parseKubectl, trace: parseTrace, sockets: parseSockets, generic: parseGeneric };
function parseSnippet(input, force = 'auto') {
  let text = String(input ?? '').replace(/\r\n?/g, '\n').replace(/\u001b\[[0-9;]*[A-Za-z]/g, ''), notes = []; let lines = text.split('\n').map(l => l.length > 6000 ? l.slice(0, 6000) : l); text = lines.join('\n');   // colours from a terminal, and lines no command prints
  if (lines.length > MAX_LINES) { notes.push(`Only the first ${MAX_LINES.toLocaleString('en')} lines were read.`); lines = lines.slice(0, MAX_LINES); text = lines.join('\n'); }
  const run = (type, ls) => { try { return PARSERS[type](ls); } catch (e) { return { type, nodes: [], edges: [], listen: [], notes: [`This could not be read as ${TYPES[type]}: ${e.message}`] }; } };
  let parts;
  if (PARSERS[force]) parts = [run(force, lines)];
  else parts = segments(text).map(s => { const body = s.lines.join('\n'), seen = detectType(body), type = s.cmd && seen === 'generic' ? s.cmd : seen; let r = run(type, s.lines); if (!r.nodes.length && type !== 'generic') { const g = run('generic', s.lines); if (g.nodes.length) r = g; } return r; });
  const main = parts.reduce((a, b) => !a || b.nodes.length > a.nodes.length ? b : a, null) || { type: 'generic' };
  const out = { type: main.type, parts: parts.map(p => ({ type: p.type, nodes: p.nodes, edges: p.edges, listen: p.listen || [], mentions: p.mentions || [], traced: p.traced || [] })), notes: [...notes, ...new Set(parts.flatMap(p => p.notes))] };
  if (!parts.some(p => p.nodes.length || p.mentions?.length) && !out.notes.length) out.notes.push('No address, host name or known name was found. The text is kept in the log.');
  return out;
}
