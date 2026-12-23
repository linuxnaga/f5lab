/* ---------- FailureLab ----------
 * Takes servers, pool members, boxes or whole sites out of the configs loaded and works out what is left: which
 * virtual servers and DNS names stop, which only fail for some requests, and where the load goes. It follows the
 * config: priority groups, ratios, connection limits, HA partners, GTM answers. A dead server that no monitor
 * watches keeps getting its share, and those connections fail; that is counted too.
 */
const fb = n => String(n || '').replace(/^\/([^/]+\/)*/, ''), cnt = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`, pc = x => `${x > 0 && x < 0.01 ? '<1' : Math.round(x * 100)}%`, list = (a, k = 3) => a.length > k ? `${a.slice(0, k).join(', ')} and ${a.length - k} more` : a.length > 1 ? `${a.slice(0, -1).join(', ')} and ${a[a.length - 1]}` : a[0] || '';
const isCfg = t => /^(ltm|net|sys|gtm|cm|auth) .*\{/m.test(t), STD = v => v.type === 'standard' || v.type.startsWith('performance');

function world(files) {
  const W = { clusters: [], G: null, sites: new Map(), nodes: new Map(), members: new Map(), units: new Map(), notes: [], names: [] }, by = new Map(), gtm = [];
  for (const b of groupBoxes(files)) {
    const text = b.files.filter(f => isCfg(f.text)).map(f => f.text).join('\n'), state = b.files.filter(f => !isCfg(f.text) && isState(f.text)).map(f => f.text).join('\n'); if (!text) { if (b.files.some(f => f.text.trim())) W.notes.push(`${b.name}: no BIG-IP config found${state ? '. Give its show output the same start of the file name as its config' : ''}.`); continue; }
    if (/^gtm (wideip|server|pool)\b/m.test(text)) gtm.push(text); const M = LTM.buildModel(text), U = HA.readUnit(text, b.name), host = U.hostname || b.name.replace(/\.(ucs|qkview|conf|scf|txt)$/i, ''); if (![...M.vss.values()].some(v => !v.ghost)) continue;
    const g = [...U.groups.values()].find(g => g.type === 'sync-failover' && g.devices.length > 1), devs = g ? g.devices.map(d => { const x = U.devices.get(d); return x && x.hostname || fb(d); }) : [host]; if (!devs.includes(host)) devs.unshift(host);
    const key = [...devs].sort().join('|'), S = state ? readState(state) : null; let C = by.get(key); if (!C) { C = { id: `c${by.size}`, units: devs.map(h => ({ host: h, box: null })), dc: '', mgmt: [] }; by.set(key, C); W.clusters.push(C); }
    const u = C.units.find(x => x.host === host); if (u.box) { W.notes.push(`${host} is loaded twice. The first one is used.`); continue; } u.box = { name: b.name, M, U, S, text }; C.mgmt.push(...[...U.devices.values()].flatMap(d => [d.mgmt, d.sync]), U.mgmt);
  }
  for (const C of W.clusters) { C.main = C.units.find(u => u.box).box; C.name = C.units.map(u => u.host).join(' / '); C.nets = C.units.flatMap(u => u.box ? [...u.box.M.selfs.values()] : []).filter(s => s.net); C.S = C.units.map(u => u.box && u.box.S).filter(Boolean); for (const u of C.units) { u.id = `unit:${u.host}`; u.C = C; W.units.set(u.id, u); } }
  // GTM: which site a box is in, and which names lead to which virtual servers.
  if (gtm.length) {
    const text = gtm.sort((a, b) => b.length - a.length)[0], D = W.D = DNS.buildDns(text, W.clusters.map(C => ({ name: C.id, text: C.main.text }))); W.G = D.G; if (gtm.length > 1 && new Set(gtm).size > 1) W.notes.push('Several boxes have a GTM config. The longest one is used.');
    for (const s of W.G.servers.values()) for (const C of W.clusters) if (!s.ghost && s.dc && !C.dc && s.addresses.some(a => C.nets.some(n => n.ip === a.ip) || C.mgmt.includes(a.ip) || a.device && C.units.some(u => u.host === a.device || u.host === fb(a.device)))) C.dc = s.dc;
  }
  for (const C of W.clusters) { C.site = C.dc ? `site:${C.dc}` : `site:${C.id}`; const s = W.sites.get(C.site) || { id: C.site, name: C.dc ? fb(C.dc) : `Site of ${C.name}`, own: !C.dc, clusters: [], nodes: new Set() }; W.sites.set(C.site, s); s.clusters.push(C); }
  if (W.G) for (const d of W.G.dcs.values()) if (!d.ghost && !W.sites.has(`site:${d.name}`)) W.sites.set(`site:${d.name}`, { id: `site:${d.name}`, name: fb(d.name), clusters: [], nodes: new Set(), empty: true });
  // One server can be a node on several boxes. It is told apart by its address and the site it is in.
  const inNet = (C, ip) => C.nets.some(n => n.net.len && LTM.ipIn(ip, n.net)); let loose = new Set();
  const siteOf = (C, ip) => { if (!ip) return C.site; if (inNet(C, ip)) return C.site; const o = W.clusters.find(x => x !== C && inNet(x, ip)); return o ? o.site : ''; };
  for (const C of W.clusters) for (const n of C.main.M.nodes.values()) {
    if (n.ghost) continue; const ip = LTM.parseIp(n.address), site = siteOf(C, ip), key = `node:${site}|${ip ? n.address.replace(/%\d+$/, '') : n.fqdn || n.name}`; const e = W.nodes.get(key) || { id: key, site, addr: ip ? n.address : n.fqdn || '', name: fb(n.name), at: [] }; W.nodes.set(key, e); e.at.push({ C, n });
  }
  for (const e of W.nodes.values()) { if (!e.site) { const s = new Set(e.at.map(a => a.C.site)); if (s.size === 1) { e.site = [...s][0]; if (W.sites.size > 1) loose.add(e); } else loose.add(e); } if (e.site) W.sites.get(e.site).nodes.add(e); }
  const far = [...loose].filter(e => !e.site); if (far.length) W.notes.push(`${cnt(far.length, 'server')} used from more than one site ${far.length === 1 ? 'is' : 'are'} not in any of the self IP networks, so a site failure leaves ${far.length === 1 ? 'it' : 'them'} running: ${list(far.map(e => e.addr || e.name))}.`);
  if (loose.size - far.length) W.notes.push(`${cnt(loose.size - far.length, 'server')} behind a router ${loose.size - far.length === 1 ? 'is' : 'are'} taken to be in the same site as the box that uses ${loose.size - far.length === 1 ? 'it' : 'them'}.`);
  // What each virtual server can send to, and who uses each node.
  for (const C of W.clusters) {
    const M = C.main.M; C.keyOf = new Map(); for (const e of W.nodes.values()) for (const a of e.at) if (a.C === C) C.keyOf.set(a.n.id, e);
    C.vss = [...M.vss.values()].filter(v => !v.ghost).map(v => ({ id: `${C.id}|${v.name}`, C, v, to: targets(M, v), names: [] })); C.byPool = new Map(); for (const x of C.vss) for (const t of x.to) (C.byPool.get(t.pool) || C.byPool.set(t.pool, []).get(t.pool)).push(x);
    for (const P of M.pools.values()) if (!P.ghost && C.byPool.has(P.name)) for (const m of P.members) { const id = `mem:${C.id}|${P.name}|${m.key}`; W.members.set(id, { id, C, P, m }); const e = C.keyOf.get(m.nodeId); if (e) (e.mem = e.mem || []).push({ C, P, m }); }
  }
  if (W.D) { for (const l of W.D.links.values()) if (l.found) { const C = W.clusters.find(c => c.id === l.unit.name); l.x = C && C.vss.find(x => x.v.name === l.v.name); }
    for (const w of W.G.wideips.values()) if (!w.ghost && !w.disabled) { const l = w.pools.flatMap(r => { const p = W.G.pools.get(W.G.poolId(r.rtype, r.name)); return p && !p.ghost ? (p.members || []).map(m => m.vsId) : []; }), xs = new Set(l.map(id => W.D.links.get(id)).filter(k => k && k.x).map(k => k.x)); const N = { id: w.id, w, name: fb(w.name), type: w.rtype, xs: [...xs] }; W.names.push(N); for (const x of xs) x.names.push(N); } }
  W.vss = W.clusters.flatMap(C => C.vss); W.byId = new Map(W.vss.map(x => [x.id, x])); W.base = run(W, new Set()); return W;
}
function targets(M, v) {
  const o = new Map(), add = (p, how) => { if (p && !o.has(p)) o.set(p, { pool: p, how }); }; if (!STD(v)) { add(v.pool, ''); return [...o.values()]; } add(v.pool, '');
  for (const n of v.policies) { const P = M.policies.get('policy:' + n); if (P) for (const r of P.rules) for (const a of r.acts) add(a.pool, `policy ${fb(n)}`); }
  for (const n of v.rules) { const r = M.rules.get('rule:' + n); if (r && r.an) for (const p of r.an.pools) add(p, `iRule ${fb(n)}`); } return [...o.values()];
}
const ICMP = (M, n) => { const m = M.monitors.get('mon:' + n); return /icmp/.test(m && m.type || fb(n)); };
// Does BIG-IP notice? A dead server is seen by any monitor, a dead service only by one that talks to the port.
function noticed(M, P, m, service) { const own = m.monitor.list.length ? m.monitor.list : P.monitor, n = M.nodes.get(m.nodeId) || {}; if (own.some(x => !ICMP(M, x))) return true; return !service && (own.length > 0 || (n.monitor || []).length > 0 || M.defaultNodeMon.length > 0); }

function run(W, out, only) {
  const R = { out, vs: new Map(), pools: new Map(), names: new Map(), units: new Map() }, sites = new Set([...out].filter(x => x.startsWith('site:')));
  const unitUp = u => !out.has(u.id) && !sites.has(u.C.site), nodeDead = e => !!e && (out.has(e.id) || sites.has(e.site));
  const env = new Map(); for (const C of W.clusters) {
    const alive = C.units.filter(unitUp), box = (alive.find(u => u.box) || {}).box || C.main, M = box.M, down = new Set(C.S.flatMap(S => [...downIds(S, M)])), blind = new Set(); if (alive.length < C.units.length) R.units.set(C.id, { alive, gone: C.units.filter(u => !alive.includes(u)) });
    for (const P of M.pools.values()) if (!P.ghost && (!only || only.has(`${C.id}|${P.name}`))) for (const m of P.members) { const byNode = nodeDead(C.keyOf.get(m.nodeId)), byMem = out.has(`mem:${C.id}|${P.name}|${m.key}`); if (byNode || byMem) (noticed(M, P, m, !byNode) ? down : blind).add(m.id); }
    env.set(C, { C, alive, M, H: LTM.health(M, down), blind, foreign: box !== C.main });
  }
  const pool = (E, name) => {
    const k = `${E.C.id}|${name}`; if (R.pools.has(k)) return R.pools.get(k); const P = E.M.pools.get('pool:' + name), S = { P, C: E.C, share: new Map(), lost: 0, dead: true, n: 0, conns: null, tiers: null }; R.pools.set(k, S); if (!P || P.ghost) { S.missing = true; return S; }
    const up = P.members.filter(m => E.H.member(m)[0]); S.n = up.length; if (!up.length) return S; let use = up; const pg = [...new Set(P.members.map(m => m.pg))].sort((a, b) => b - a);
    if (P.minActive > 0 && pg.length > 1) { use = []; for (const g of pg) { if (use.length >= P.minActive) break; use.push(...up.filter(m => m.pg === g)); } S.tiers = [...new Set(use.map(m => m.pg))]; }
    const w = m => P.lb === 'ratio-member' ? m.ratio : P.lb === 'ratio-node' ? (E.M.nodes.get(m.nodeId) || {}).ratio || 1 : 1, sum = use.reduce((a, m) => a + w(m), 0) || 1; for (const m of use) { S.share.set(m.key, w(m) / sum); if (E.blind.has(m.id)) S.lost += w(m) / sum; }
    S.dead = S.lost > 0.9999; S.blind = use.filter(m => E.blind.has(m.id)); return S;
  };
  for (const C of W.clusters) { const E = env.get(C); for (const x of C.vss) {
    if (only && !x.to.some(t => only.has(`${C.id}|${t.pool}`))) continue; const v = E.foreign ? E.M.vss.get('vs:' + x.v.name) : x.v, r = { x, st: 'ok', why: '', parts: [] }; R.vs.set(x.id, r);
    if (!E.alive.length) { r.st = 'down'; r.why = C.units.length > 1 ? 'every box of the group is out' : `${C.name} is out and has no partner`; continue; } if (!v) { r.st = 'down'; r.why = `${E.alive[0].host} does not have this virtual server`; continue; }
    if (v.disabled || v.vaddr && v.vaddr.disabled) { r.st = 'down'; r.why = v.disabled ? 'it is disabled' : 'its address is disabled'; r.off = true; continue; }
    const T = x.to.map(t => ({ ...t, S: pool(E, t.pool) })).filter(t => !t.S.missing || !t.how), bad = T.filter(t => t.S.dead), say = t => t.S.missing ? `pool ${fb(t.pool)} is not in the config` : t.S.blind && t.S.blind.length ? `every server of pool ${fb(t.pool)} that still gets connections is dead` : `pool ${fb(t.pool)} has no server left`;
    if (T.length && bad.length === T.length) { r.st = 'down'; r.why = list(bad.map(say)); continue; }
    if (bad.length) { r.st = 'part'; r.parts.push(...bad.map(t => t.how ? `Requests that ${t.how} sends to pool ${fb(t.pool)} fail.` : `Requests for the default pool ${fb(t.pool)} fail${v.rules.length ? ', unless an iRule sends them elsewhere' : ''}.`)); }
    for (const t of T) if (!t.S.dead && t.S.lost) { r.st = 'part'; r.parts.push(`About ${pc(t.S.lost)} of the connections to pool ${fb(t.pool)} fail: no monitor tells BIG-IP that ${list(t.S.blind.map(m => fb(m.key)))} ${t.S.blind.length === 1 ? 'is' : 'are'} dead, so it still sends them there.`); }
    if (E.alive.length < C.units.length && v.vaddr && /local-only|^\/?none$/i.test(v.vaddr.tg || '')) { r.st = 'part'; r.parts.push(`Its address ${v.ip} is not in a floating traffic group, so it does not move to the partner.`); }
  } }
  // DNS names: a GTM virtual server is down when the LTM side is, or when its site is.
  if (W.D && !only) {
    const G = W.G, dead = new Set(); for (const l of W.D.links.values()) { const r = l.x && R.vs.get(l.x.id), s = G.servers.get('server:' + l.g.server); if (r ? r.st === 'down' : s && sites.has(`site:${s.dc}`)) dead.add(l.g.id); } R.dead = dead;
    for (const N of W.names) R.names.set(N.id, answer(W, N, dead));
  }
  return R;
}
function answer(W, N, dead) {
  const G = W.G, w = N.w, refs = w.pools.map(r => G.pools.get(G.poolId(r.rtype, r.name))).filter(p => p && !p.ghost), topo = w.lb === 'topology' || refs.some(p => /topology/.test(`${p.lb} ${p.alt}`));
  const one = q => { const r = GTM.resolve(G, { name: N.name, type: N.type, ldns: { ip: '' }, down: dead, ...q }); return { r, o: r.result.kind === 'answer' ? r.result.opts.flatMap(o => o.answers) : [] }; };
  let a; if (topo) { const o = refs.flatMap(p => { const sub = { ...w, lb: 'round-robin', pools: w.pools.filter(r => G.poolId(r.rtype, r.name) === p.id), lastResort: null }, keep = w.id, P = { ...p, lb: /topology/.test(p.lb) ? 'round-robin' : p.lb, alt: /topology/.test(p.alt || '') ? 'round-robin' : p.alt }; G.wideips.set(keep, sub); G.pools.set(p.id, P); try { return one({}).o; } finally { G.wideips.set(keep, w); G.pools.set(p.id, p); } }); a = { o, r: { result: { kind: o.length ? 'answer' : 'none' } } }; } else a = one({});
  const live = a.o.filter(x => !(x.ids || []).some(i => dead.has(i))), uniq = l => [...new Map(l.map(x => [x.text, x])).values()], bad = uniq(a.o.filter(x => !live.includes(x)));
  return { topo, live: uniq(live), bad, kind: a.r.result.kind, xs: [...new Set(uniq(live).flatMap(x => (x.ids || []).map(i => W.D.links.get(i))).filter(l => l && l.x).map(l => l.x))] };
}

/* ---------- Before and after ---------- */
const connsOf = (C, S) => { let t = 0, seen = false; for (const m of S.P.members) for (const L of C.S) { const x = L.members.get(`${fb(S.P.name)}|${fb(m.key)}`); if (x && x.conns !== null) { t += x.conns; seen = true; } } return seen ? t : null; };
function compare(W, out, only) {
  const B = W.base, A = run(W, out, only), Z = { A, vs: [], names: [], apps: [], load: [], moves: [], notes: [] }, extra = new Map();
  for (const r of A.vs.values()) { const b = B.vs.get(r.x.id); if (b.st === 'down') { Z.vs.push({ x: r.x, st: 'was', why: b.why }); continue; } Z.vs.push({ x: r.x, st: r.st === 'down' ? 'down' : r.st === 'part' && r.parts.some(p => !b.parts.includes(p)) ? 'part' : 'ok', why: r.why, parts: r.parts.filter(p => !b.parts.includes(p)) }); }
  const vsAt = new Map(Z.vs.map(r => [r.x.id, r])), vsConns = x => { let t = 0, s = false; for (const S of x.C.S) { const v = S.vss.get(fb(x.v.name)); if (v && v.conns !== null) { t += v.conns; s = true; } } return s ? t : null; };
  // Traffic that DNS sends to another site arrives there on top.
  for (const N of W.names) { const b = B.names.get(N.id), a = A.names.get(N.id); if (!a) continue; const gone = b.xs.filter(x => vsAt.get(x.id) && vsAt.get(x.id).st === 'down'); if (!gone.length || !a.xs.length) continue; for (const g of gone) { const c = vsConns(g), share = (c || 0) / Math.max(1, g.names.length) / a.xs.length; for (const x of a.xs) { const e = extra.get(x.id) || { conns: 0, known: true, from: new Set() }; extra.set(x.id, e); e.conns += share; if (c === null) e.known = false; e.from.add(g.C.name); } } }
  // Load on each member before and after
  const nodeLoad = new Map(); for (const [k, S] of A.pools) {
    const S0 = B.pools.get(k); if (!S0 || !S0.P || S0.dead || S.missing) continue; const C = S.C, users = C.byPool.get(S.P.name) || [], add = users.map(x => extra.get(x.id)).filter(Boolean), before = connsOf(C, S), more = add.reduce((n, e) => n + e.conns, 0), known = before !== null && add.every(e => e.known), after = known ? before + more : null;
    const rows = S0.P.members.map(m => { const s0 = S0.share.get(m.key) || 0, s1 = S.share.get(m.key) || 0, dead = !!(S.blind && S.blind.some(b => b.key === m.key)); return { m, s0, s1, dead, c0: before === null ? null : before * s0, c1: after === null ? null : after * s1, times: s0 ? (after !== null && before ? s1 * after / (s0 * before) : s1 / s0) : s1 ? Infinity : 0 }; });
    const changed = rows.some(r => Math.abs(r.s0 - r.s1) > 0.001) || add.length > 0; const room = rows.filter(r => r.s1).map(r => r.m.connLimit || Infinity).reduce((a, b) => a + b, 0), over = after !== null ? Math.max(0, after - room) : 0;
    for (const r of rows) if (r.c1 !== null && r.s1) { const n = S.P.members.find(m => m.key === r.m.key), id = `${C.id}|${n.nodeId}`; const e = nodeLoad.get(id) || { C, id: n.nodeId, c0: 0, c1: 0 }; nodeLoad.set(id, e); e.c0 += r.c0; e.c1 += r.c1; }
    if (!changed) continue; const L = { C, P: S.P, rows, before, after, over, room, users, dead: S.dead, from: [...new Set(add.flatMap(e => [...e.from]))], tiers: S.tiers && S0.tiers && S.tiers.join() !== S0.tiers.join() ? S.tiers : null, full: rows.filter(r => r.m.connLimit && r.c1 !== null && r.c1 > r.m.connLimit) }; Z.load.push(L);
    if (over >= 1 && !S.dead) for (const x of users) { const r = vsAt.get(x.id); if (r && r.st !== 'down' && r.st !== 'was') { r.st = 'part'; (r.parts = r.parts || []).push(`Pool ${fb(S.P.name)} gets about ${Math.round(after).toLocaleString('en-US')} connections, but the servers left take ${room.toLocaleString('en-US')} by their connection limits. The rest is refused.`); } }
  }
  for (const e of nodeLoad.values()) { const n = e.C.main.M.nodes.get(e.id); if (n && n.connLimit && e.c1 > n.connLimit && e.c0 <= n.connLimit) Z.notes.push(`${fb(n.name)} would get about ${Math.round(e.c1).toLocaleString('en-US')} connections over all its pools, above its limit of ${n.connLimit.toLocaleString('en-US')}.`); }
  Z.load.sort((a, b) => Math.max(...b.rows.map(r => r.times === Infinity ? 0 : r.times)) - Math.max(...a.rows.map(r => r.times === Infinity ? 0 : r.times)));
  for (const r of Z.vs) if (r.st === 'ok' && Z.load.some(l => l.C === r.x.C && l.users.includes(r.x))) r.st = 'load';
  // HA
  for (const [id, u] of A.units) { const C = W.clusters.find(c => c.id === id); if (!u.alive.length) continue; const n = Z.vs.filter(r => r.x.C === C && !/^(down|was)$/.test(r.st)).length, tgs = [...C.main.U.tgs.keys()].filter(t => !/local-only/.test(t)).length; Z.moves.push({ C, gone: u.gone, alive: u.alive, n, tgs, blind: !u.alive.some(a => a.box) }); }
  // Applications: DNS names, and virtual servers no name leads to
  const RANK = { down: 0, part: 1, moved: 2, load: 3, ok: 4, was: 5 };
  if (W.D && !only) for (const N of W.names) {
    const b = B.names.get(N.id), a = A.names.get(N.id), txt = l => l.map(x => x.text), r = { kind: 'name', title: N.name, type: N.type, before: txt(b.live), after: txt(a.live), parts: [], topo: a.topo }; const worst = a.xs.map(x => vsAt.get(x.id)).filter(Boolean);
    if (!b.live.length) { r.st = b.kind === 'dns' || !N.xs.length ? 'ok' : 'was'; if (r.st === 'ok') continue; r.why = 'no answer before either'; }
    else if (!a.live.length) { r.st = 'down'; r.why = a.bad.length ? `GTM still answers with ${list(txt(a.bad))}, but nothing serves there` : a.kind === 'dns' ? 'every virtual server behind it is down, and GTM hands the query to BIND' : 'every virtual server behind it is down'; }
    else { const lost = r.before.filter(t => !r.after.includes(t)), p = worst.filter(w => w.st === 'part'); r.st = p.length ? 'part' : lost.length || r.after.some(t => !r.before.includes(t)) ? 'moved' : worst.some(w => w.st === 'load') ? 'load' : 'ok'; r.parts = [...new Set(p.flatMap(w => w.parts))]; if (a.bad.length) { r.st = 'part'; r.parts.push(`GTM can still answer with ${list(txt(a.bad))}, where nothing serves.`); } }
    r.behind = N.xs; Z.names.push(r); Z.apps.push(r);
  }
  for (const r of Z.vs) if (only || !r.x.names.length) Z.apps.push({ kind: 'vs', title: fb(r.x.v.name), sub: `${r.x.v.ip}:${r.x.v.portRaw || r.x.v.port}`, C: r.x.C, st: r.st, why: r.why, parts: r.parts || [] });
  Z.apps.sort((a, b) => RANK[a.st] - RANK[b.st] || a.title.localeCompare(b.title)); Z.vs.sort((a, b) => RANK[a.st] - RANK[b.st] || a.x.v.name.localeCompare(b.x.v.name)); Z.count = st => Z.apps.filter(a => a.st === st).length;
  if (W.G && [...out].length) { const g = W.clusters.filter(C => /^gtm wideip/m.test(C.main.text) && A.units.get(C.id) && !A.units.get(C.id).alive.length); if (g.length) Z.notes.push(`${g.map(C => C.name).join(', ')} also ${g.length === 1 ? 'answers' : 'answer'} DNS. The names above assume another BIG-IP DNS of the sync group still does.`); }
  return Z;
}

/* ---------- Every single failure, one at a time ---------- */
function weakPoints(W, max = 4000) {
  const out = [], one = (id, type, name, sub, only) => { const Z = compare(W, new Set([id]), only), d = Z.vs.filter(r => r.st === 'down'), p = Z.vs.filter(r => r.st === 'part'); let stop, part; if (only && W.D && d.some(r => r.x.names.length)) { const F = compare(W, new Set([id])); stop = F.apps.filter(a => a.st === 'down'); part = F.apps.filter(a => a.st === 'part'); } else { const f = l => l.map(r => ({ title: r.x.names.length ? r.x.names[0].name : fb(r.x.v.name) })); stop = only ? f(d) : Z.apps.filter(a => a.st === 'down'); part = only ? f(p) : Z.apps.filter(a => a.st === 'part'); } const u = l => [...new Set(l.map(a => a.title))]; if (stop.length || part.length) out.push({ id, type, name, sub, stop: u(stop), part: u(part).filter(t => !u(stop).includes(t)) }); };
  for (const s of W.sites.values()) if (W.sites.size > 1 || !s.own) one(s.id, 'Site', s.name, `${cnt(s.clusters.flatMap(c => c.units).length, 'box', 'boxes')}, ${cnt(s.nodes.size, 'server')}`);
  for (const u of W.units.values()) one(u.id, 'Box', u.host, u.C.units.length > 1 ? `partner: ${u.C.units.filter(x => x !== u).map(x => x.host).join(', ')}` : 'no partner');
  let n = 0; for (const e of W.nodes.values()) if (e.mem && n++ < max) one(e.id, 'Server', e.name, `${e.addr && e.addr !== e.name ? e.addr + ', ' : ''}in ${cnt(new Set(e.mem.map(m => m.P.name)).size, 'pool')}`, new Set(e.mem.map(m => `${m.C.id}|${m.P.name}`)));
  return out.sort((a, b) => b.stop.length - a.stop.length || b.part.length - a.part.length || a.name.localeCompare(b.name));
}
const mdf = s => String(s).replace(/[\\|`*_<>[\]]/g, '\\$&').replace(/\s+/g, ' '), WORD = { down: 'Stops', part: 'Fails in part', moved: 'Moves to another site', load: 'More load', ok: 'Not affected', was: 'Was down before' };
const nameOf = (W, id) => { const s = W.sites.get(id), u = W.units.get(id), e = W.nodes.get(id), m = W.members.get(id); return s ? s.name : u ? u.host : e ? `${e.name}${e.addr && e.addr !== e.name ? ` (${e.addr})` : ''}` : m ? `${fb(m.m.key)} in ${fb(m.P.name)}` : ''; };
function markdown(W, out, weak) {
  const Z = compare(W, out), S = [...out].map(i => nameOf(W, i)); let t = `# What if\n\nOut: ${S.length ? S.map(mdf).join(', ') : 'nothing'}.\n\n| Application | Result | Why |\n|---|---|---|\n${Z.apps.filter(a => a.st !== 'ok').map(a => `| ${mdf(a.title)}${a.sub ? ` (${mdf(a.sub)})` : ''} | ${WORD[a.st]} | ${mdf([a.why, ...(a.parts || [])].filter(Boolean).join(' ') || (a.st === 'moved' ? `Now ${a.after.join(', ')}` : ''))} |`).join('\n')}\n`;
  if (Z.load.length) t += `\n## Load\n\n| Pool | Server | Before | After |\n|---|---|---|---|\n${Z.load.flatMap(l => l.rows.map(r => `| ${mdf(fb(l.P.name))} | ${mdf(fb(r.m.key))} | ${r.c0 === null ? pc(r.s0) : Math.round(r.c0)} | ${r.c1 === null ? pc(r.s1) : Math.round(r.c1)}${r.dead ? ' (dead, not noticed)' : ''} |`)).join('\n')}\n`;
  const N = [...W.notes, ...Z.notes]; if (N.length) t += `\n${N.map(n => `- ${mdf(n)}`).join('\n')}\n`; if (weak && weak.length) t += `\n## Single failures that hurt\n\n| What | Stops | Fails in part |\n|---|---|---|\n${weak.map(w => `| ${w.type} ${mdf(w.name)} | ${mdf(w.stop.join(', ') || 'none')} | ${mdf(w.part.join(', ') || 'none')} |`).join('\n')}\n`; return t;
}
