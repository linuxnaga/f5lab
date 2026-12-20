/* ---------- 2. Fleet search ----------
 * Finds an address, a network, a name or any text in the configs of many BIG-IPs, says which
 * virtual servers and wide IPs each hit leads to, and works out what happens when the thing goes
 * away: pools left without a member, virtual servers that stop, DNS names that lose an answer,
 * and every line that would still mention it. Lines that hold secrets are never shown.
 */
const sbare = n => String(n || '').replace(/^\/[^/]+\//, '');
const splural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const SECRET = /^\s*(\S*(pass(word|phrase|wd)?|secret|encrypted-\S*|private-key|auth-key|community-name|bind-pw)\S*)\s+\S/i;
const ID_OF = { 'ltm virtual': 'vs', 'ltm pool': 'pool', 'ltm node': 'node', 'ltm rule': 'rule', 'ltm policy': 'policy', 'ltm snatpool': 'snat', 'ltm virtual-address': 'vaddr', 'sys file ssl-cert': 'cert', 'net self': 'self', 'net vlan': 'vlan', 'net route': 'route' };
const idOf = o => { const n = canon(o.name); return ID_OF[o.kind] ? `${ID_OF[o.kind]}:${n}` : /^ltm profile /.test(o.kind) ? 'prof:' + n : /^ltm monitor /.test(o.kind) ? 'mon:' + n : /^ltm persistence /.test(o.kind) ? 'persist:' + n : /^ltm data-group /.test(o.kind) ? 'dg:' + n : ''; };

function readFleet(boxes, opts = {}) {
  const B = boxes.map(b => {
    const config = b.files.filter(f => !isState(f.text) && /^(ltm|net|sys|gtm|auth|security|apm|cm) /m.test(f.text)).map(f => f.text.replace(/\r\n?/g, '\n')).join('\n');
    if (!config.trim()) return null;
    const M = LTM.buildModel(config, opts), G = /^gtm /m.test(config) ? GTM.buildModel(config) : null;
    return { name: b.name, files: b.files.map(f => f.name), config, lines: config.split('\n'), M, G, host: (/^sys global-settings\s*\{[\s\S]*?^\s+hostname\s+(\S+)/m.exec(config) || [])[1] || b.name };
  }).filter(Boolean);
  // Wide IPs on any box whose answers are virtual servers on any box.
  const F = { boxes: B, wide: [] };
  for (const b of B) if (b.G) for (const w of [...b.G.wideips.values()].filter(x => !x.ghost)) {
    const targets = [];
    for (const r of [...w.pools, ...(w.lastResort ? [w.lastResort] : [])]) { const p = b.G.pools.get(b.G.poolId(r.rtype, r.name)); if (p && !p.ghost) for (const m of p.members) { const g = m.vsId && b.G.vss.get(m.vsId); if (g && !g.ghost) targets.push({ g, pool: p.name, ip: g.translation && g.translation !== 'none' ? g.translation : g.ip, port: LTM.portNum(g.port), off: !!(m.disabled || p.disabled || g.disabled) }); } }
    F.wide.push({ box: b, w, name: sbare(w.name), type: w.rtype, targets });
  }
  return F;
}
const sameVs = (t, v) => { const a = LTM.parseIp(t.ip); return !!a && !!v.ipv && a.bits === v.ipv.bits && a.v === v.ipv.v && (v.port === 0 || v.port === t.port); };

function parseQuery(s) {
  const raw = String(s || '').trim(); if (!raw) return null;
  const c = /^[0-9a-f:.]+(%\d+)?(\/\d{1,3})?$/i.test(raw) && /[.:]/.test(raw) ? LTM.parseCidr(raw.replace(/%\d+/, '')) : null;
  return c ? { raw, net: c, rd: (/%(\d+)/.exec(raw) || [])[1], one: c.len === c.bits } : { raw, text: raw.toLowerCase() };
}
const IPV4 = /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?:%\d+)?(?:\/(?:\d{1,3}(?:\.\d{1,3}){3}|\d{1,2}))?(?!\.?\d)/g, IPV6 = /(?<![\w:.])[0-9a-f]{0,4}:[0-9a-f:]*:[0-9a-f:.]*(?:%\d+)?(?:\/\d{1,3})?/gi;
// How a line mentions the address: "is" (it, or inside the searched network) or "covers" (a network around it).
function ipHit(line, q) {
  let best = '';
  for (const tok of [...(line.match(IPV4) || []), ...(line.includes(':') ? line.match(IPV6) || [] : [])]) {
    const rd = (/%(\d+)/.exec(tok) || [])[1]; if (q.rd !== undefined && (rd || '0') !== q.rd) continue;
    const t = tok.replace(/%\d+/, ''), n = LTM.parseCidr(t) || LTM.parseCidr(t.replace(/\.\w+$/, '')); if (!n || n.bits !== q.net.bits) continue;
    const isHost = n.len === n.bits, host = { v: n.v, bits: n.bits };
    // "10.1.1.5/24" on a self IP is the address 10.1.1.5 as well as its network.
    if (LTM.ipIn(host, q.net) && (n.v !== 0n || q.net.v === 0n) && n.len >= q.net.len) return 'is';
    if (!isHost && n.len > 0 && q.net.len >= n.len && LTM.ipIn({ v: q.net.v, bits: n.bits }, n)) best = LTM.ipIn(host, q.net) && q.one ? 'is' : best || 'covers';
    if (best === 'is') return 'is';
  }
  return best;
}
const mask = l => { const m = SECRET.exec(l); return m ? l.slice(0, l.indexOf(m[1]) + m[1].length) + ' ********' : l; };

function searchFleet(F, query, opts = {}) {
  const q = typeof query === 'string' ? parseQuery(query) : query, out = { q, boxes: [], total: 0, cut: false }; if (!q) return out;
  const max = opts.max || 500;
  for (const b of F.boxes) {
    const hits = [];
    for (const o of b.M.objects) {
      const nl = b.lines.length, from = o.line - 1, to = Math.min(nl, from + (b.config.slice(o.start, o.end).match(/\n/g) || []).length + 1), lines = []; let how = '';
      for (let i = from; i < to; i++) {
        const l = b.lines[i]; let h = '';
        if (q.net) h = ipHit(l, q);
        else if (mask(l).toLowerCase().includes(q.text)) h = i === from ? 'is' : 'uses';
        if (!h) continue;
        lines.push({ n: i + 1, text: mask(l).trim().slice(0, 240), how: h }); if (h === 'is' || !how || how === 'covers') how = h === 'is' ? 'is' : how || h;
      }
      if (lines.length) hits.push({ o, id: idOf(o), kind: o.kind, name: o.name, how, lines });
    }
    for (const h of hits) { h.reach = reach(b, h); h.wide = [...new Set([...h.reach.flatMap(v => F.wide.filter(w => w.targets.some(t => sameVs(t, v))).map(w => w.name)), ...(/^gtm wideip/.test(h.kind) ? [sbare(h.name)] : [])])]; }
    const R = { is: 0, uses: 1, covers: 2 }; hits.sort((x, y) => R[x.how] - R[y.how]);
    out.total += hits.length; if (hits.length) { out.boxes.push({ b, hits: hits.slice(0, max), more: Math.max(0, hits.length - max) }); if (hits.length > max) out.cut = true; }
  }
  return out;
}
// Every virtual server that uses an object, through pools, iRules, policies, profiles and monitors.
function closure(M, ids) {
  const seen = new Set(ids), go = [...ids];
  while (go.length) { const id = go.pop(); for (const u of [...(M.up.get(id) || []).map(e => e.from), ...(M.usedBy.get(id) || [])]) if (!seen.has(u)) { seen.add(u); go.push(u); } }
  return seen;
}
const reach = (b, h) => { if (!h.id) return []; const s = closure(b.M, [h.id]); if (h.id.startsWith('vaddr:')) { const a = b.M.vaddrs.get(h.id); if (a) for (const v of b.M.vss.values()) if (v.vaddr === a) s.add(v.id); } return [...s].filter(x => x.startsWith('vs:')).map(x => b.M.vss.get(x)).filter(v => v && !v.ghost); };

/* What happens when it goes away. For an address or a network: every node and pool member in it,
   and every virtual server on it. For text: the objects with exactly that name. */
function retire(F, query) {
  const q = typeof query === 'string' ? parseQuery(query) : query; if (!q) return null;
  const inNet = ip => { const a = LTM.parseIp(ip); return !!a && LTM.ipIn(a, q.net); }, named = n => sbare(n).toLowerCase() === q.text || String(n).toLowerCase() === q.text;
  const out = { q, boxes: [], wide: [], found: false }, deadVs = [];
  for (const b of F.boxes) {
    const M = b.M, H = LTM.health(M, new Set()), r = { b, gone: [], pools: [], vss: new Map(), mentions: [], cmds: [] };
    const mark = (v, level, why) => { const rank = { down: 0, part: 1, thin: 2 }, e = r.vss.get(v.id); if (!e) r.vss.set(v.id, { v, level, why: [why] }); else { if (rank[level] < rank[e.level]) e.level = level; if (!e.why.includes(why)) e.why.push(why); } };
    const nodes = new Set([...M.nodes.values()].filter(x => q.net ? inNet(String(x.address || '').replace(/%\d+$/, '')) : named(x.name)).map(x => x.id));
    const isGone = m => nodes.has(m.nodeId) || (q.net ? inNet(m.ip) : named(m.key));
    for (const x of nodes) { const o = M.nodes.get(x); if (!o.ghost && !o.implicit) r.gone.push(`node ${sbare(o.name)}`); }
    for (const p of [...M.pools.values()].filter(x => !x.ghost)) {
      const g = p.members.filter(isGone), whole = !q.net && named(p.name); if (!g.length && !whole) continue;
      const left = whole ? [] : p.members.filter(m => !g.includes(m) && H.member(m)[0]), before = p.members.filter(m => H.member(m)[0]).length;
      if (whole) r.gone.push(`pool ${sbare(p.name)}`);
      const lost = whole || g.some(m => H.member(m)[0]);
      const level = before && !lost ? 'ok' : !left.length ? before || whole ? 'down' : 'was' : left.length < Math.max(p.minActive, 2) ? 'thin' : 'ok';
      r.pools.push({ p, gone: g, left, before, level, whole });
      const say = level === 'down' ? whole ? `pool ${sbare(p.name)} is gone` : `pool ${sbare(p.name)} has no member left` : level === 'thin' ? `pool ${sbare(p.name)} is left with ${splural(left.length, 'member')}` : '';
      if (!say) continue;
      for (const v of M.vss.values()) if (!v.ghost && v.pool === p.name) mark(v, level, say);
      for (const s of closure(M, [p.id])) { const v = s.startsWith('vs:') && M.vss.get(s); if (v && !v.ghost && v.pool !== p.name) mark(v, level === 'down' ? 'part' : 'thin', `${say}, which an iRule or policy sends some traffic to`); }
    }
    for (const v of [...M.vss.values()].filter(x => !x.ghost)) if (q.net ? v.ipv && v.maskLen === v.ipv.bits && inNet(v.ip) : named(v.name)) { r.gone.push(`virtual server ${sbare(v.name)}`); mark(v, 'down', 'it is what goes away'); }
    if (!q.net) for (const o of M.objects) { const id = idOf(o); if (!named(o.name) || /^(vs|pool|node):/.test(id) || /^gtm /.test(o.kind)) continue; r.gone.push(`${o.kind} ${sbare(o.name)}`); if (id) for (const v of reach(b, { id })) mark(v, 'part', `it uses ${o.kind} ${sbare(o.name)}, so BIG-IP refuses to delete that until it is taken off`); }
    for (const x of r.vss.values()) if (x.level === 'down') deadVs.push({ b, v: x.v });
    const S = searchFleet({ boxes: [b], wide: [] }, q).boxes[0];
    if (S) r.mentions = S.hits.filter(h => h.how !== 'covers').map(h => ({ kind: h.kind, name: h.name, lines: h.lines.filter(l => l.how !== 'covers') }));
    // Drain first: existing connections finish, new ones go elsewhere.
    const safe = n => /^[\w./:%-]+$/.test(n), real = [...nodes].map(x => M.nodes.get(x)).filter(o => o.obj && safe(o.name));
    if (real.length) r.cmds = [...real.map(o => `tmsh modify ltm node ${o.name} session user-disabled`), '# Wait until this shows no connections:', ...real.map(o => `tmsh show ltm node ${o.name} | grep -i "current"`)];
    if (r.gone.length || r.pools.length || r.mentions.length) out.boxes.push(r);
    if (r.gone.length || r.pools.length) out.found = true;
  }
  for (const w of F.wide) {
    const whole = !q.net && (named(w.w.name)), hit = t => (q.net ? inNet(t.ip) || inNet(t.g.ip) : named(t.g.name)) || deadVs.some(d => sameVs(t, d.v) && ownerOk(F, t, d, w)), lost = w.targets.filter(t => !t.off && hit(t)), live = w.targets.filter(t => !t.off);
    if (whole) { out.wide.push({ w, level: 'down', lost: live.length, of: live.length }); out.found = true; } else if (lost.length) out.wide.push({ w, level: lost.length === live.length ? 'down' : live.length - lost.length === 1 ? 'thin' : 'ok', lost: lost.length, of: live.length });
  }
  return out;
}
// Two sites can use one private address; the GTM server's own name or addresses say which box is meant.
function ownerOk(F, t, d, w) {
  const same = F.boxes.filter(b => [...b.M.vss.values()].some(v => !v.ghost && sameVs(t, v))); if (same.length < 2) return true;
  const s = w.box.G.servers.get('server:' + t.g.server); if (!s) return true;
  const own = same.filter(b => (s.addresses || []).some(a => [...b.M.selfs.values()].some(x => x.ip === a.ip) || a.device === b.host)); return !own.length || own.includes(d.b);
}

const HOW = { is: 'Is it', uses: 'Mentions it', covers: 'Network around it' };
const LEVEL = { down: 'Stops', part: 'Partly affected', thin: 'No spare left', ok: 'Keeps working', was: 'Already down' };
const scell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
function searchCsv(S) {
  const rows = [['searched for', 'box', 'kind', 'name', 'match', 'line', 'text', 'virtual servers', 'wide IPs']];
  for (const x of S.boxes) for (const h of x.hits) for (const l of h.lines) rows.push([S.q.raw, x.b.host, h.kind, h.name, HOW[l.how], l.n, l.text, h.reach.map(v => sbare(v.name)).join(' '), h.wide.join(' ')]);
  return rows.map(r => r.map(scell).join(',')).join('\r\n') + '\r\n';
}
function searchMarkdown(S, R) {
  const c = s => '`' + String(s).replace(/`/g, "'") + '`';
  return `# ${c(S.q.raw)} in ${splural(S.boxes.length, 'BIG-IP')}\n`
    + (R && R.found ? `\n## If it goes away\n\n${R.boxes.flatMap(x => [...x.vss.values()].map(v => `- **${LEVEL[v.level]}**: ${c(sbare(v.v.name))} on ${x.b.host}: ${v.why.join('; ')}.`)).join('\n') || 'No virtual server stops.'}\n${R.wide.map(w => `- **${LEVEL[w.level]}**: DNS name ${c(w.w.name)} loses ${w.lost} of ${splural(w.of, 'answer')}.`).join('\n')}\n` : '')
    + S.boxes.map(x => `\n## ${x.b.host}\n\n${x.hits.map(h => `- ${h.kind} ${c(h.name)} (${HOW[h.how].toLowerCase()})${h.reach.length ? `, used by ${h.reach.map(v => c(sbare(v.name))).join(', ')}` : ''}\n${h.lines.slice(0, 20).map(l => `  - line ${l.n}: ${c(l.text)}`).join('\n')}`).join('\n')}\n`).join('');
}
