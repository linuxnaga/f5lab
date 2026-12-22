/* ================= 3. mergeIntoGraph() ================= */
// The board: { v, title, n, nodes, edges, notes, obs, sig }. Every status comes from sig, the evidence: one line of one
// observation speaking for one node or edge. Nothing is coloured without a line that says why.
const MAX_NODES = 600, NODE_W = 236, NODE_H = 66;
const KINDS = { client: ['Client', 'monitor', 0], web: ['Web endpoint', 'globe', 1], vip: ['Virtual server', 'shield', 1], pool: ['Pool', 'network', 2], service: ['Service', 'network', 2], pod: ['Pod', 'box', 3], server: ['Server', 'server', 3], host: ['Host', 'server', 1], hop: ['Network hop', 'route', 0], gap: ['No reply', 'unplug', 0], db: ['Database', 'database', 4], dns: ['DNS', 'book-open', 4] };
const KIND_RANK = { host: 0, hop: 1, gap: 1, client: 1, server: 2, web: 3, dns: 4, db: 4, pool: 5, service: 5, pod: 5, vip: 6 }, STATUS_NAME = { unknown: 'Unknown', healthy: 'Healthy', degraded: 'Degraded', down: 'Down' };
const newBoard = (title = 'Untitled incident') => ({ v: 1, title, n: 0, nodes: [], edges: [], notes: [], obs: [], sig: [] });
const oneOf = (list, v, or) => list.find(k => k === v) ?? or;   // the list's own word, never the one that came in
const nextId = (b, p) => `${p}${++b.n}`, uniq = a => [...new Set(a)], prefix = k => k.slice(0, k.indexOf(':')), rest = k => k.slice(k.indexOf(':') + 1);
const epIp = k => rest(k).replace(/:\d+$/, '').replace(/[[\]]/g, '');
// Two sets of names can belong to one thing unless they name different things of the same sort.
function fits(a, b) { return ['ep', 'ip', 'vs', 'pool', 'pod', 'svc', 'node', 'client', 'dns', 'gap', 'member'].every(p => { const x = a.filter(k => prefix(k) === p), y = b.filter(k => prefix(k) === p); return !x.length || !y.length || x.some(k => y.includes(k)); }); }
function findNode(b, keys) {
  const order = ['ep', 'vs', 'pool', 'pod', 'svc', 'node', 'gap', 'member', 'client', 'dns', 'host', 'ip'], sorted = [...keys].sort((x, y) => order.indexOf(prefix(x)) - order.indexOf(prefix(y))), hits = [];
  for (const k of sorted) { const n = b.nodes.find(x => x.keys.includes(k)); if (n && !hits.includes(n) && fits(n.keys, keys)) hits.push(n); }
  if (!hits.length) {   // an address alone is the one thing already known at that address, if there is just one
    const ep = keys.find(k => prefix(k) === 'ep'), ip = keys.find(k => prefix(k) === 'ip');
    if (ep) hits.push(...b.nodes.filter(n => n.keys.includes(`ip:${epIp(ep)}`) && !n.keys.some(k => prefix(k) === 'ep') && fits(n.keys, keys)));
    else if (ip) { const at = b.nodes.filter(n => n.keys.some(k => prefix(k) === 'ep' && epIp(k) === rest(ip))); if (at.length === 1 && fits(at[0].keys, keys)) hits.push(at[0]); }
  }
  return hits;
}
function absorb(b, into, gone) {   // two nodes turn out to be one
  into.keys = uniq([...into.keys, ...gone.keys]); into.alias = uniq([...into.alias, gone.label, ...gone.alias]).filter(x => x && x !== into.label); into.obs = uniq([...into.obs, ...gone.obs]); if (gone.pinned && !into.pinned) Object.assign(into, { x: gone.x, y: gone.y, pinned: true }); into.set ||= gone.set;
  for (const s of b.sig) if (s.on === gone.id) s.on = into.id;
  for (const e of b.edges) { if (e.a === gone.id) e.a = into.id; if (e.b === gone.id) e.b = into.id; }
  for (const o of b.obs) for (const k of ['added', 'updated']) o[k] = uniq(o[k].map(x => x === gone.id ? into.id : x));
  b.nodes = b.nodes.filter(n => n !== gone); const seen = new Map(); b.edges = b.edges.filter(e => { if (e.a === e.b) { b.sig = b.sig.filter(s => s.on !== e.id); return false; } const k = `${e.a}>${e.b}`, first = seen.get(k); if (!first) { seen.set(k, e); return true; } for (const s of b.sig) if (s.on === e.id) s.on = first.id; first.obs = uniq([...first.obs, ...e.obs]); return false; });
}
function putNode(b, p, o) {
  const hits = findNode(b, p.keys); let n = hits[0];
  if (!n) {
    if (b.nodes.length >= MAX_NODES) return null;
    n = { id: nextId(b, 'n'), keys: [], label: p.label || rest(p.keys[0]), sub: p.sub, kind: p.kind, alias: [], x: 0, y: 0, pinned: false, custom: false, set: '', obs: [] }; b.nodes.push(n); o.added.push(n.id);
  } else {
    for (const x of hits.slice(1)) if (fits(n.keys, x.keys)) { absorb(b, n, x); o.added = o.added.filter(id => id !== x.id); }
    if (!o.added.includes(n.id) && !o.updated.includes(n.id)) o.updated.push(n.id);
    const better = !n.custom && KIND_RANK[p.kind] >= KIND_RANK[n.kind];
    if (p.label && p.label !== n.label) { if (better && !n.label.includes(p.label)) { n.alias = uniq([...n.alias, n.label]).filter(x => x !== p.label); n.label = p.label; } else if (!n.label.includes(p.label) && !n.sub.includes(p.label)) n.alias = uniq([...n.alias, p.label]); }
    if (better) { n.kind = p.kind; if (p.sub) n.sub = p.sub; } else if (!n.sub) n.sub = p.sub;
  }
  for (const k of p.keys) if (!n.keys.includes(k) && !b.nodes.some(x => x.keys.includes(k))) n.keys.push(k);
  if (!n.obs.includes(o.id)) n.obs.push(o.id); return n;
}
function putEdge(b, a, z, o, p = {}) {
  if (!a || !z || a === z) return null; let e = b.edges.find(x => x.a === a.id && x.b === z.id);
  if (!e) { e = { id: nextId(b, 'e'), a: a.id, b: z.id, label: p.label || '', custom: false, inferred: !!p.inferred, obs: [] }; b.edges.push(e); o.edges.push(e.id); } else if (!e.custom) { if (p.label) e.label = p.label; if (!p.inferred) e.inferred = false; }
  if (!e.obs.includes(o.id)) e.obs.push(o.id); return e;
}
const says = (b, o, type, on, s, line) => { b.sig.push({ o: o.id, type, on, s, line: String(line).trim().slice(0, 400) }); };
const reEsc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
function mergeIntoGraph(b, parsed, meta) {
  const o = { id: nextId(b, 'o'), t: meta.t, type: parsed.type, force: meta.force || 'auto', title: meta.title || '', text: meta.text, added: [], updated: [], edges: [], notes: [...parsed.notes] }; b.obs.push(o); let full = false;
  for (const p of parsed.parts) {
    const at = new Map();
    for (const x of p.nodes) { const n = putNode(b, x, o); if (!n) { full = true; continue; } at.set(x.keys[0], n.id); for (const e of x.ev) says(b, o, p.type, n.id, e.s, e.line); if (x.conns) n.conns = x.conns; }
    const node = k => { const id = at.get(k); return b.nodes.find(n => n.id === id) || b.nodes.find(n => n.keys.includes(k)); };
    for (const x of p.edges) { const e = putEdge(b, node(x.a), node(x.b), o, x); if (e) for (const v of x.ev) says(b, o, p.type, e.id, v.s, v.line); }
    // Log lines that name something already on the board, such as a pod, speak for it.
    for (const m of p.mentions) {
      const named = b.nodes.filter(n => n.id !== at.get(m.to) && ([n.label, ...n.alias].some(l => l.length > 3 && !/^(client|dns resolver)$/i.test(l) && new RegExp(`(?<![\\w.-])${reEsc(l)}(?![\\w-]|\\.\\w)`).test(m.line)) || m.ip && n.keys.includes(`ip:${m.ip}`)));
      for (const n of named) { says(b, o, p.type, n.id, m.s, m.line); if (!n.obs.includes(o.id)) n.obs.push(o.id); if (!o.added.includes(n.id) && !o.updated.includes(n.id)) o.updated.push(n.id); if (m.to) { const e = putEdge(b, n, node(m.to), o, { label: 'DNS/53' }); if (e) says(b, o, p.type, e.id, 'down', m.line); } }
      if (!named.length && !m.to) o.notes.push('This line names nothing that is on the board, so it changed no status.');
    }
    // A socket list with listeners also shows what is not listening.
    for (const l of p.listen) for (const n of b.nodes) { const mine = n.keys.filter(k => prefix(k) === 'ep' && epIp(k) === l.ip); if (mine.length && !['vip', 'service'].includes(n.kind) && mine.every(k => !l.ports.includes(+/(\d+)$/.exec(k)[1]))) { says(b, o, p.type, n.id, 'down', `Nothing on ${l.ip} listens on port ${mine.map(k => /(\d+)$/.exec(k)[1]).join(' or ')} in this socket list.`); if (!n.obs.includes(o.id)) n.obs.push(o.id); if (!o.added.includes(n.id) && !o.updated.includes(n.id)) o.updated.push(n.id); } }
    // A newer trace to the same place replaces the silence an older one saw.
    for (const d of p.traced) for (const n of b.nodes) if (n.kind === 'gap' && !n.obs.includes(o.id) && n.keys.some(k => k.startsWith(`gap:${d}:`))) { const line = 'A newer trace to the same address did not stop here.'; says(b, o, p.type, n.id, 'healthy', line); n.obs.push(o.id); o.updated.push(n.id); for (const e of b.edges) if (e.a === n.id || e.b === n.id) says(b, o, p.type, e.id, 'healthy', line); }
  }
  linkPods(b, o); linkPools(b, o); o.notes = uniq(o.notes); if (full) o.notes.push(`The board holds ${MAX_NODES} nodes at most; the rest was left out.`); return o;
}
// kubectl does not print which pods a service selects. By far the most common naming tells: payment-api-7c9f-x2x belongs to payment-api.
function linkPods(b, o) {
  const name = (n, p) => n.keys.filter(k => prefix(k) === p).map(rest)[0], svcs = b.nodes.filter(n => name(n, 'svc'));
  for (const pod of b.nodes.filter(n => name(n, 'pod'))) {
    const best = svcs.filter(s => name(pod, 'pod').startsWith(`${name(s, 'svc')}-`)).sort((x, y) => name(y, 'svc').length - name(x, 'svc').length)[0]; if (!best || best === pod) continue;
    b.edges = b.edges.filter(e => !(e.b === pod.id && e.inferred && e.label === 'by name' && e.a !== best.id)); if (!b.edges.some(e => e.a === best.id && e.b === pod.id)) putEdge(b, best, pod, o, { label: 'by name', inferred: true });
  }
}
// "show ltm virtual" does not name the pool. vs_checkout_443 and pool_checkout share a name; "list ltm virtual" settles it.
function linkPools(b, o) {
  const name = (n, p) => n.keys.filter(k => prefix(k) === p).map(rest)[0], core = s => s.toLowerCase().split('/').pop().split(/[_\-.]+/).filter(x => !/^(vs|vip|virtual|server|pool|pl|p|http|https|tcp|udp|ssl|\d+)$/.test(x)).join('_'), isPool = id => b.nodes.find(n => n.id === id)?.kind === 'pool';
  for (const v of b.nodes.filter(n => name(n, 'vs'))) {
    const mine = b.edges.filter(e => e.a === v.id && isPool(e.b)); if (mine.some(e => !e.inferred)) { b.edges = b.edges.filter(e => !(mine.includes(e) && e.inferred)); continue; } if (mine.length) continue;
    const c = core(name(v, 'vs')), like = b.nodes.filter(n => name(n, 'pool') && core(name(n, 'pool')) === c); if (c && like.length === 1) putEdge(b, v, like[0], o, { label: 'by name', inferred: true });
  }
}
function removeObservation(b, id) {
  b.obs = b.obs.filter(o => o.id !== id); b.sig = b.sig.filter(s => s.o !== id);
  for (const x of [...b.nodes, ...b.edges]) x.obs = x.obs.filter(o => o !== id);
  b.nodes = b.nodes.filter(n => n.custom || n.obs.length); const has = new Set(b.nodes.map(n => n.id)); b.edges = b.edges.filter(e => has.has(e.a) && has.has(e.b) && (e.custom || e.obs.length));
  const all = new Set([...has, ...b.edges.map(e => e.id)]); b.sig = b.sig.filter(s => all.has(s.on)); for (const o of b.obs) { o.added = o.added.filter(x => has.has(x)); o.updated = o.updated.filter(x => has.has(x)); o.edges = o.edges.filter(x => all.has(x)); }
}

/* ---- status: the newest word of each kind of command counts, and the worst of those is shown ---- */
// So a virtual server that BIG-IP calls available stays red while curl through it gets a 502, until a newer curl works.
function computeStatus(b) {
  const order = new Map(b.obs.map((o, i) => [o.id, i])), by = new Map(), out = new Map();
  for (const s of b.sig) { if (s.s === 'unknown') continue; if (!by.has(s.on)) by.set(s.on, {}); const t = by.get(s.on), i = order.get(s.o) ?? -1, c = t[s.type]; if (!c || i > c.i) t[s.type] = { i, s: s.s, line: s.line }; else if (i === c.i && RANK[s.s] > RANK[c.s]) Object.assign(c, { s: s.s, line: s.line }); }
  const own = id => Object.values(by.get(id) || {}).sort((x, y) => RANK[y.s] - RANK[x.s] || y.i - x.i)[0] || { s: 'unknown', line: '' };
  for (const n of b.nodes) { const w = own(n.id); out.set(n.id, n.set ? { s: n.set, line: 'Set by hand.', hand: true } : { s: w.s, line: w.line }); }
  for (const n of b.nodes) {   // a pool or a service is as good as what stands behind it
    if (n.set || !['pool', 'service'].includes(n.kind)) continue; const kids = b.edges.filter(e => e.a === n.id).map(e => b.nodes.find(x => x.id === e.b)).filter(x => x && ['pod', 'server'].includes(x.kind)).map(x => out.get(x.id).s); if (!kids.length) continue;
    const down = kids.filter(s => s === 'down').length, bad = down + kids.filter(s => s === 'degraded').length, s = down === kids.length ? 'down' : bad ? 'degraded' : kids.every(k => k === 'healthy') ? 'healthy' : 'unknown', me = out.get(n.id);
    if (RANK[s] > RANK[me.s]) out.set(n.id, { s, line: bad ? `${bad} of ${kids.length} behind it ${bad === 1 ? 'is' : 'are'} degraded or down.` : kids.length === 1 ? 'What stands behind it is healthy.' : `All ${kids.length} behind it are healthy.`, derived: true });
  }
  for (const e of b.edges) { const w = own(e.id); out.set(e.id, w.s === 'unknown' && !e.custom ? { s: out.get(e.b)?.s || 'unknown', line: '', derived: true } : { s: w.s, line: w.line }); }
  return out;
}
const counts = (b, st) => { const c = { total: b.nodes.length, healthy: 0, degraded: 0, down: 0, unknown: 0 }; for (const n of b.nodes) c[st.get(n.id).s]++; return c; };
function reach(b, id, dir) { const seen = new Set(), todo = [id]; while (todo.length) { const x = todo.pop(); for (const e of b.edges) { const [f, t] = dir === 'up' ? [e.b, e.a] : [e.a, e.b]; if (f === x && !seen.has(t) && t !== id) { seen.add(t); todo.push(t); } } } return seen; }

/* ---- root cause candidates: what is broken with nothing broken behind it ---- */
function rootCauses(b, st = computeStatus(b)) {
  const bad = id => RANK[st.get(id)?.s] >= 2, layer = layersOf(b), kind = new Map(b.nodes.map(n => [n.id, n.kind])), out = [];
  for (const n of b.nodes) {
    if (!bad(n.id) || n.kind === 'client') continue; const s = st.get(n.id);
    // What lies beyond the point where a trace falls silent is hidden by it, not the cause of it.
    const deeper = n.kind === 'gap' ? [] : b.edges.filter(e => e.a === n.id && bad(e.b)); if (deeper.length) continue;
    const up = [...reach(b, n.id, 'up')], hit = up.filter(bad), into = b.edges.filter(e => e.b === n.id && RANK[st.get(e.id).s] >= 2), behindGap = b.edges.some(e => e.b === n.id && kind.get(e.a) === 'gap' && bad(e.a));
    const why = [s.line.replace(/\s+/g, ' ').replace(/([^.!?…])$/, '$1.') || `Marked ${STATUS_NAME[s.s].toLowerCase()}.`]; if (hit.length) why.push(`${hit.length} affected ${hit.length === 1 ? 'node depends' : 'nodes depend'} on it.`); else if (into.length) why.push(`${into.length === 1 ? 'A failing connection leads' : `${into.length} failing connections lead`} to it.`); if (behindGap) why.push('It lies behind a point that does not answer, so it may only be a symptom.'); else why.push('Nothing behind it is known to be broken.');
    out.push({ id: n.id, label: n.label, s: s.s, score: (s.s === 'down' ? 100 : 40) + 4 * layer.get(n.id) + 10 * hit.length + 5 * into.length + (hit.length || into.length ? 20 : 0) - (behindGap ? 60 : 0), up: up.length, why });
  }
  return out.sort((x, y) => y.score - x.score || x.label.localeCompare(y.label));
}

/* ================= 4. autoLayoutGraph() ================= */
// Left to right: a node stands right of everything that leads to it, and never left of the tier its type belongs to.
function layersOf(b) {
  const kids = new Map(b.nodes.map(n => [n.id, []])), state = new Map(), topo = []; for (const e of b.edges) if (kids.has(e.a) && kids.has(e.b)) kids.get(e.a).push(e.b);
  const into = new Map(b.nodes.map(n => [n.id, 0])); for (const l of kids.values()) for (const x of l) into.set(x, into.get(x) + 1); const back = new Set();
  // Depth first without recursion; an edge into a node that is still open closes a loop and is left out of the layering.
  for (const r of [...b.nodes].sort((x, y) => into.get(x.id) - into.get(y.id) || KINDS[x.kind][2] - KINDS[y.kind][2])) { if (state.has(r.id)) continue; const stack = [[r.id, 0]]; state.set(r.id, 1); while (stack.length) { const top = stack[stack.length - 1], k = kids.get(top[0])[top[1]++]; if (k === undefined) { state.set(top[0], 2); topo.unshift(top[0]); stack.pop(); } else if (state.get(k) === 1) back.add(`${top[0]}>${k}`); else if (!state.has(k)) { state.set(k, 1); stack.push([k, 0]); } } }
  const L = new Map(b.nodes.map(n => [n.id, KINDS[n.kind][2]])); for (const id of topo) for (const k of kids.get(id)) if (!back.has(`${id}>${k}`)) L.set(k, Math.max(L.get(k), L.get(id) + 1));
  const used = [...new Set(L.values())].sort((x, y) => x - y); for (const [k, v] of L) L.set(k, used.indexOf(v)); return L;
}
function autoLayoutGraph(b, all = false) {
  if (all) for (const n of b.nodes) n.pinned = false; const L = layersOf(b), cols = []; for (const n of b.nodes) (cols[L.get(n.id)] ||= []).push(n.id);
  const near = new Map(b.nodes.map(n => [n.id, { l: [], r: [] }])); for (const e of b.edges) { if (!near.has(e.a) || !near.has(e.b)) continue; near.get(e.a).r.push(e.b); near.get(e.b).l.push(e.a); }
  const pos = new Map(), place = c => c.forEach((id, i) => pos.set(id, i - (c.length - 1) / 2)); cols.forEach(place);
  for (let k = 0; k < 6; k++) { const side = k % 2 ? 'r' : 'l'; for (const c of k % 2 ? [...cols].reverse() : cols) { const w = new Map(c.map(id => { const v = near.get(id)[side].map(x => pos.get(x)); return [id, v.length ? v.reduce((a, x) => a + x, 0) / v.length : pos.get(id)]; })); c.sort((x, y) => w.get(x) - w.get(y)); place(c); } }
  // The space between two columns is what the longest label between them needs.
  const gap = cols.map(() => 84), left = [0]; for (const e of b.edges) { const i = L.get(e.a); if (L.get(e.b) === i + 1) gap[i] = Math.max(gap[i], Math.min(28, e.label.length) * 6.7 + 34); } gap.forEach((g, i) => { left[i + 1] = Math.round(left[i] + NODE_W + g); });
  const byId = new Map(b.nodes.map(n => [n.id, n])); cols.forEach((c, x) => c.forEach(id => { const n = byId.get(id); if (!n.pinned) { n.x = left[x]; n.y = Math.round(pos.get(id) * (NODE_H + 44)); } })); return b;
}

/* ================= 5. anonymizeBoard() ================= */
const SECRETS = [[/\b((?:proxy-)?authorization|set-cookie|cookie|x-api-key|x-auth-token|x-f5-auth-token)(["']?\s*[:=]\s*["']?)(?!\[REDACTED\])[^\s"'][^"'\r\n]*/gi, '$1$2[REDACTED]'], [/\b(api[-_]?key|access[-_]?token|refresh[-_]?token|id[-_]?token|client[-_]?secret|password|passwd|secret|token)(["']?\s*[:=]\s*["']?)(?!\[REDACTED\])[^\s"',;&]+/gi, '$1$2[REDACTED]'], [/\bbearer\s+(?!\[REDACTED\])[\w.~+/=-]{8,}/gi, 'Bearer [REDACTED]'], [/\beyJ[\w-]{8,}\.[\w-]{8,}(?:\.[\w-]*)?/g, '[REDACTED]'], [/(:\/\/)[^\s/:@]+:[^\s/@]+@/g, '$1[REDACTED]@'], [/(\s-u\s+|\s--user\s+)(["']?)[^\s"':]+:[^\s"']+/g, '$1$2[REDACTED]']];
const dropSecrets = t => SECRETS.reduce((s, [re, to]) => s.replace(re, to), String(t));
function makeMask(names = []) {
  const nets = new Map(), ips = new Map(), v6 = new Map(), hosts = new Map();
  const ip = m => { const q = m.split('.').map(Number); if (q.some(x => x > 255) || q[0] === 0 || q[0] === 127 || q[0] >= 240) return m; if (!ips.has(m)) { const net = q.slice(0, 3).join('.'); if (!nets.has(net)) nets.set(net, { k: nets.size + 1, n: 0 }); const N = nets.get(net); ips.set(m, `10.${N.k >> 8}.${N.k & 255}.${++N.n}`); } return ips.get(m); };
  const host = m => { const h = m.toLowerCase(); if (!hosts.has(h)) hosts.set(h, `host-${String(hosts.size + 1).padStart(2, '0')}.example`); return hosts.get(h); };
  const HOST = /(?<![\w.-])(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.){1,12}(?!(?:log|conf|cfg|java|py|js|ts|go|rb|php|json|ya?ml|html?|txt|xml|sh|so|jar|class|sql|key|pem|crt|gz|example)\b)[a-z][a-z0-9-]*[a-z0-9](?![\w-]|\.\w)/gi, words = uniq(names).filter(n => n.length > 2).sort((x, y) => y.length - x.length), WORDS = words.length ? new RegExp(`(?<![\\w.-])(?:${words.map(reEsc).join('|')})(?![\\w-]|\\.\\w)`, 'gi') : null;
  const clean = s => {
    let t = dropSecrets(s).replace(/(?<![\w.+-])([\w.+-]{1,64})@([\w.-]{0,253}\w)/g, (_, u, h) => `user@${isV4(h) ? h : host(h)}`); t = t.replace(/\bip-((?:\d{1,3}-){3}\d{1,3})\b/g, (m, d) => isV4(d.replace(/-/g, '.')) ? `ip-${ip(d.replace(/-/g, '.')).replace(/\./g, '-')}` : m);
    t = t.replace(HOST, m => /^host-\d+\.example$/.test(m) ? m : host(m)); if (WORDS) t = t.replace(WORDS, host);
    t = t.replace(/(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)/g, m => isV4(m) ? ip(m) : m);
    return t.replace(/(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])/gi, m => { if (!/::|(?:[0-9a-f]+:){7}/i.test(m) || /^::1?$/.test(m) || !/[0-9a-f]/i.test(m) || /^\w+::$/.test(m) && !/^[0-9a-f]{3,4}::$/i.test(m)) return m; const k = m.toLowerCase(); if (!v6.has(k)) v6.set(k, `fd00::${(v6.size + 1).toString(16)}`); return v6.get(k); });
  };
  return { clean, count: () => ({ ips: ips.size + v6.size, hosts: hosts.size }) };
}
function anonymizeBoard(b) {
  const names = b.nodes.flatMap(n => n.keys.filter(k => /^(host|node):/.test(k)).map(rest)).concat(b.obs.flatMap(o => [...o.text.matchAll(/(?<![\w.+-])[\w.+-]{1,64}@([\w.-]{0,253}\w)/g)].map(m => m[1]))).filter(n => !isIp(n)), M = makeMask(names), c = M.clean, out = structuredClone(b);
  // One reading order for all of it, so that an address becomes the same stand-in everywhere. A line of text is only cleaned once.
  const memo = new Map(), one = s => { if (!s) return s; if (!memo.has(s)) memo.set(s, s.split('\n').map(c).join('\n')); return memo.get(s); };
  for (const n of out.nodes) { n.label = one(n.label); n.sub = one(n.sub); n.alias = n.alias.map(one); n.keys = n.keys.map((k, i) => `redacted:${n.id}-${i}`); }
  for (const e of out.edges) e.label = one(e.label); for (const s of out.sig) s.line = one(s.line); for (const x of out.notes) x.text = one(x.text); for (const o of out.obs) { o.text = one(o.text); o.title = one(o.title); o.notes = o.notes.map(one); }
  out.title = one(out.title); out.redacted = true; return { board: out, ...M.count() };
}

/* ---- a board from a file or from storage is rebuilt field by field ---- */
class BoardError extends Error {}
function cleanBoard(v) {
  const list = (x, max) => Array.isArray(x) ? x.slice(0, max).filter(y => y && typeof y === 'object') : [], str = (x, max = 400) => typeof x === 'string' || typeof x === 'number' ? String(x).slice(0, max) : '', num = x => Number.isFinite(+x) ? Math.max(-1e6, Math.min(1e6, +x)) : 0, st = s => oneOf(Object.keys(RANK), s, 'unknown'), type = t => oneOf(Object.keys(TYPES), t, 'generic');
  if (v && v.app === 'blastboard') v = v.board; if (!v || typeof v !== 'object' || !Array.isArray(v.nodes) || !Array.isArray(v.obs)) throw new BoardError('This file is not a BlastBoard board.');
  const b = newBoard(str(v.title, 140) || 'Untitled incident'), ids = new Map(), take = (old, p) => { const id = nextId(b, p); if (typeof old === 'string') ids.set(old, id); return id; }, refs = (x, p) => Array.isArray(x) ? uniq(x.map(y => ids.get(y)).filter(y => y && y[0] === p)) : [];
  for (const o of list(v.obs, 2000)) b.obs.push({ id: take(o.id, 'o'), t: Number.isFinite(+o.t) ? +o.t : 0, type: type(o.type), force: oneOf(Object.keys(TYPES), o.force, 'auto'), title: str(o.title, 200), text: str(o.text, 4e6), added: o.added, updated: o.updated, edges: o.edges, notes: (Array.isArray(o.notes) ? o.notes : []).slice(0, 20).map(x => str(x)) });
  for (const n of list(v.nodes, MAX_NODES)) b.nodes.push({ id: take(n.id, 'n'), keys: (Array.isArray(n.keys) ? n.keys : []).slice(0, 60).map(k => str(k, 300)).filter(k => /^[a-z]+:./.test(k)), label: str(n.label, 200) || 'Unnamed', sub: str(n.sub, 200), kind: oneOf(Object.keys(KINDS), n.kind, 'host'), alias: (Array.isArray(n.alias) ? n.alias : []).slice(0, 30).map(x => str(x, 200)).filter(Boolean), x: num(n.x), y: num(n.y), pinned: n.pinned === true, custom: n.custom === true, set: oneOf(['healthy', 'degraded', 'down'], n.set, ''), obs: refs(n.obs, 'o'), ...(n.conns ? { conns: str(n.conns, 20) } : {}) });
  for (const e of list(v.edges, 5000)) { const a = ids.get(e.a), z = ids.get(e.b); if (!a || !z || a === z || a[0] !== 'n' || z[0] !== 'n') continue; b.edges.push({ id: take(e.id, 'e'), a, b: z, label: str(e.label, 200), custom: e.custom === true, inferred: e.inferred === true, obs: refs(e.obs, 'o') }); }
  for (const o of b.obs) { o.added = refs(o.added, 'n'); o.updated = refs(o.updated, 'n'); o.edges = refs(o.edges, 'e'); }
  for (const s of list(v.sig, 60000)) { const on = ids.get(s.on), o = ids.get(s.o); if (on && 'ne'.includes(on[0]) && o && o[0] === 'o') b.sig.push({ o, type: type(s.type), on, s: st(s.s), line: str(s.line) }); }
  for (const x of list(v.notes, 200)) b.notes.push({ id: take(x.id, 's'), kind: x.kind === 'hypothesis' ? 'hypothesis' : 'note', text: str(x.text, 4000), x: num(x.x), y: num(x.y) });
  if (v.redacted === true) b.redacted = true; return b;
}

/* ---- the incident report as Markdown, with a Mermaid flowchart ---- */
const mdCell = s => String(s).replace(/[\\|`*_[\]]/g, '\\$&').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\s*\n\s*/g, ' '), mmText = s => String(s).replace(/#/g, '#35;').replace(/"/g, '#quot;').replace(/</g, '#lt;').replace(/>/g, '#gt;').replace(/[|\r\n]+/g, ' ');
function boardMermaid(b, st = computeStatus(b)) {
  const shape = n => { const t = `"${mmText(n.label)}${n.sub ? `<br/>${mmText(n.sub)}` : ''}"`; return n.kind === 'db' ? `[(${t})]` : n.kind === 'client' ? `([${t}])` : n.kind === 'gap' ? `{{${t}}}` : `[${t}]`; };
  return ['flowchart LR', ...b.nodes.map(n => `  ${n.id}${shape(n)}:::${st.get(n.id).s}`), ...b.edges.map(e => `  ${e.a} ${RANK[st.get(e.id).s] >= 2 ? '-.->' : '-->'}${e.label ? `|"${mmText(e.label)}"|` : ''} ${e.b}`), '  classDef healthy fill:#d1fae5,stroke:#059669,color:#064e3b', '  classDef degraded fill:#fef3c7,stroke:#d97706,color:#78350f', '  classDef down fill:#ffe4e6,stroke:#e11d48,color:#881337', '  classDef unknown fill:#f1f5f9,stroke:#64748b,color:#1e293b'].join('\n');
}
const stamp = t => t ? new Date(t).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : '';
function boardMarkdown(b) {
  const st = computeStatus(b), c = counts(b, st), rc = rootCauses(b, st), rows = [...b.nodes].sort((x, y) => RANK[st.get(y.id).s] - RANK[st.get(x.id).s] || x.label.localeCompare(y.label)), name = id => b.nodes.find(n => n.id === id)?.label || '';
  // A fence longer than any run of backticks inside the snippet.
  const fence = t => '`'.repeat(Math.max(3, ...[...t.matchAll(/`+/g)].map(m => m[0].length + 1))), first = b.obs[0], last = b.obs[b.obs.length - 1];
  return `# ${mdCell(b.title)}\n\n${first ? `${b.obs.length} observation${b.obs.length === 1 ? '' : 's'}, ${stamp(first.t)} to ${stamp(last.t)}. ` : ''}${c.total} nodes: ${c.down} down, ${c.degraded} degraded, ${c.healthy} healthy, ${c.unknown} unknown.${b.redacted ? ' Addresses, host names and secrets are replaced.' : ''}\n\n## Dependency graph\n\n\`\`\`mermaid\n${boardMermaid(b, st)}\n\`\`\`\n\n## Root cause candidates\n\nRanked by fixed rules from the evidence below: broken, and nothing behind it known to be broken.\n\n${rc.length ? rc.slice(0, 8).map((x, i) => `${i + 1}. **${mdCell(x.label)}** (${STATUS_NAME[x.s]}). ${x.why.map(mdCell).join(' ')}`).join('\n') : 'None: nothing on the board is degraded or down.'}\n\n## Status\n\n| Status | Name | Type | Address or detail | Why |\n| --- | --- | --- | --- | --- |\n${rows.map(n => { const s = st.get(n.id); return `| ${STATUS_NAME[s.s]}${s.hand ? ' (set by hand)' : ''} | ${mdCell(n.label)} | ${KINDS[n.kind][0]} | ${mdCell(n.sub)} | ${mdCell(s.hand ? '' : s.line)} |`; }).join('\n')}\n${b.notes.length ? `\n## Notes\n\n${b.notes.filter(x => x.text.trim()).map(x => `- ${x.kind === 'hypothesis' ? '**Hypothesis:** ' : ''}${mdCell(x.text)}`).join('\n')}\n` : ''}\n## Timeline\n\n${b.obs.map((o, i) => { const f = fence(o.text), long = o.text.split('\n'); return `### ${i + 1}. ${mdCell(o.title || TYPES[o.type])}\n\n${stamp(o.t)}, read as ${TYPES[o.type]}. ${o.added.length} added, ${o.updated.length} updated${o.added.length + o.updated.length ? `: ${uniq([...o.added, ...o.updated]).slice(0, 12).map(id => mdCell(name(id))).filter(Boolean).join(', ')}` : ''}.\n\n${f}text\n${long.slice(0, 60).join('\n')}${long.length > 60 ? `\n… ${long.length - 60} more lines` : ''}\n${f}\n`; }).join('\n')}`;
}
