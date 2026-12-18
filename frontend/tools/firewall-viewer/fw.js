/* ---------- 2. AFM firewall model ----------
 * Policies, rule lists, address lists and port lists from bigip.conf, and where each policy is
 * enforced or staged (global, route domain, virtual server, self IP, management port).
 * Rules become sets (address ranges, port ranges, protocol, VLANs) so the checks can prove when
 * an earlier rule covers all of a later rule's traffic, and the flow test can follow a packet.
 */
const { parseIp, words } = LTM;
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const bare = n => String(n || '').replace(/^\/[^/]+\//, '');
const RANK = { error: 0, warn: 1, info: 2 };
const ADMIN_PORTS = { 22: 'SSH', 23: 'Telnet', 135: 'RPC', 139: 'NetBIOS', 445: 'SMB', 1433: 'SQL Server', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 9200: 'Elasticsearch', 27017: 'MongoDB' };
const PROTO = { 1: 'icmp', 6: 'tcp', 17: 'udp', 58: 'icmpv6' };
const protoName = p => { p = String(p || 'any').toLowerCase(); return PROTO[p] || p; };

/* Ranges: { v4: [[lo, hi]], v6: [[lo, hi]] } with BigInt bounds; ports as numbers. */
const FULL4 = [0n, (1n << 32n) - 1n], FULL6 = [0n, (1n << 128n) - 1n];
function addrRange(s) {
  s = String(s).trim().replace(/%\d+/g, '');
  let m = /^(.+?)-(.+)$/.exec(s);
  if (m && !s.includes('/')) { const a = parseIp(m[1]), b = parseIp(m[2]); return a && b && a.bits === b.bits ? { fam: a.bits, r: [a.v < b.v ? a.v : b.v, a.v < b.v ? b.v : a.v] } : null; }
  m = /^([^/]+)(?:\/(\d+))?$/.exec(s); if (!m) return null;
  const ip = parseIp(m[1]); if (!ip) return null;
  const len = m[2] === undefined ? ip.bits : +m[2], host = BigInt(ip.bits - len), lo = (ip.v >> host) << host;
  return { fam: ip.bits, r: [lo, lo | ((1n << host) - 1n)] };
}
function merge(list) {
  const l = [...list].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)), out = [];
  for (const [lo, hi] of l) { const p = out[out.length - 1]; if (p && lo <= p[1] + (typeof lo === 'bigint' ? 1n : 1)) { if (hi > p[1]) p[1] = hi; } else out.push([lo, hi]); }
  return out;
}
const inside = (outer, inner) => inner.every(([lo, hi]) => outer.some(([a, b]) => a <= lo && hi <= b));
const hits = (set, v) => set.some(([a, b]) => a <= v && v <= b);

function buildFw(text, opts = {}) {
  const { objects, warnings } = parseConfig(text || '');
  const F = { objects, warnings, addrLists: new Map(), portLists: new Map(), ruleLists: new Map(), policies: new Map(), contexts: [], mgmt: null, defaultAction: '', fwCount: 0, vss: [], selfs: [], rds: [], missing: [] };
  const rd = []; // route domains with policies
  for (const o of objects) {
    const k = o.kind === 'security firewall' || o.kind === 'sys db' ? `${o.kind} ${o.name}` : o.kind, es = o.entries, name = canon(o.name);
    if (/^security firewall /.test(k)) F.fwCount++;
    if (k === 'security firewall address-list') F.addrLists.set(name, { id: 'al:' + name, name, addresses: sub(es, 'addresses').filter(e => e.key).map(e => e.key), lists: words(sub(es, 'address-lists')).map(canon), fqdns: words(sub(es, 'fqdns')), geo: sub(es, 'geo').filter(e => e.key).map(e => e.key), line: o.line, obj: o });
    else if (k === 'security firewall port-list') F.portLists.set(name, { id: 'pl:' + name, name, ports: sub(es, 'ports').filter(e => e.key).map(e => e.key), lists: words(sub(es, 'port-lists')).map(canon), line: o.line, obj: o });
    else if (k === 'security firewall rule-list') F.ruleLists.set(name, { id: 'rl:' + name, name, rules: readRules(es), line: o.line, obj: o });
    else if (k === 'security firewall policy') F.policies.set(name, { id: 'pol:' + name, name, rules: readRules(es), line: o.line, obj: o });
    else if (k === 'security firewall global-rules') { for (const [key, stage] of [['enforced-policy', 'enforced'], ['staged-policy', 'staged']]) if (val(es, key) && val(es, key) !== 'none') F.contexts.push({ kind: 'global', label: 'Global', policy: canon(val(es, key)), stage }); }
    else if (k === 'security firewall management-ip-rules') { F.mgmt = { id: 'pol:management', name: 'management-ip-rules', rules: readRules(es), line: o.line, obj: o, inline: true }; F.policies.set('management-ip-rules', F.mgmt); F.contexts.push({ kind: 'management', label: 'Management port', policy: 'management-ip-rules', stage: 'enforced' }); }
    else if (k === 'net route-domain') { const num = +(val(es, 'id') || (/(\d+)$/.exec(o.name) || [0, 0])[1]); rd.push({ name, num }); ctx(es, 'route-domain', `Route domain ${num}`, { rd: num }); }
    else if (k === 'ltm virtual') { const d = val(es, 'destination'), m = /([^/]+?)(?:%(\d+))?[:.]([^:.]+)$/.exec(d); F.vss.push({ name, dest: d, ip: m ? m[1] : '', rd: m && m[2] ? +m[2] : 0, port: m ? m[3] : '', proto: val(es, 'ip-protocol') || 'any' }); ctx(es, 'virtual', `Virtual server ${bare(name)}`, { vs: name }); }
    else if (k === 'net self') { const a = val(es, 'address'); F.selfs.push({ name, ip: a.split('/')[0].replace(/%\d+$/, ''), rd: /%(\d+)/.test(a) ? +/%(\d+)/.exec(a)[1] : 0 }); ctx(es, 'self', `Self IP ${bare(name)}`, { self: name }); }
    else if (k === 'sys db tm.fw.defaultaction') F.defaultAction = val(es, 'value').replace(/"/g, '');
  }
  F.rds = rd;
  function ctx(es, kind, label, extra) { for (const [key, stage] of [['fw-enforced-policy', 'enforced'], ['fw-staged-policy', 'staged']]) if (val(es, key) && val(es, key) !== 'none') F.contexts.push({ kind, label, policy: canon(val(es, key)), stage, ...extra }); }
  function readRules(es) {
    return sub(es, 'rules').filter(e => e.key).map((e, i) => {
      const b = e.block || [], side = k => { const s = sub(b, k); return { addresses: sub(s, 'addresses').filter(x => x.key).map(x => x.key), addrLists: words(sub(s, 'address-lists')).map(canon), ports: sub(s, 'ports').filter(x => x.key).map(x => x.key), portLists: words(sub(s, 'port-lists')).map(canon), vlans: words(sub(s, 'vlans')).map(canon), geo: sub(s, 'geo').filter(x => x.key).map(x => x.key), fqdns: words(sub(s, 'fqdns')) }; };
      return { name: e.key, i, action: val(b, 'action'), proto: protoName(val(b, 'ip-protocol')), log: val(b, 'log') === 'yes', status: val(b, 'status') || 'enabled', schedule: val(b, 'schedule'), ruleList: val(b, 'rule-list') ? canon(val(b, 'rule-list')) : '', src: side('source'), dst: side('destination'), icmp: sub(b, 'icmp').length > 0, irule: val(b, 'irule'), description: val(b, 'description') };
    });
  }
  // Resolve lists into sets
  const missing = F.missing, seen = (s, n) => { if (s.has(n)) return true; s.add(n); return false; };
  const resolveAddr = (names, raw, extra = { geo: [], fqdn: [] }, guard = new Set(), from = '') => {
    const out = { v4: [], v6: [], geo: [...extra.geo], fqdn: [...extra.fqdn], bad: [] };
    for (const a of raw) { const r = addrRange(a); if (!r) out.bad.push(a); else (r.fam === 32 ? out.v4 : out.v6).push(r.r); }
    for (const n of names) {
      const l = F.addrLists.get(n);
      if (!l) { missing.push({ kind: 'address list', name: n, from }); continue; }
      if (seen(guard, n)) continue;
      const sub2 = resolveAddr(l.lists, l.addresses, { geo: l.geo, fqdn: l.fqdns }, guard, from);
      out.v4.push(...sub2.v4); out.v6.push(...sub2.v6); out.geo.push(...sub2.geo); out.fqdn.push(...sub2.fqdn); out.bad.push(...sub2.bad);
    }
    out.v4 = merge(out.v4); out.v6 = merge(out.v6);
    return out;
  };
  const portRange = p => { const m = /^(\d+)(?:-(\d+))?$/.exec(String(p).trim()); return m ? [+m[1], +(m[2] || m[1])] : null; };
  const resolvePorts = (names, raw, guard = new Set(), from = '') => {
    let out = raw.map(portRange).filter(Boolean);
    for (const n of names) { const l = F.portLists.get(n); if (!l) { missing.push({ kind: 'port list', name: n, from }); continue; } if (seen(guard, n)) continue; out = out.concat(resolvePorts(l.lists, l.ports, guard, from)); }
    return merge(out);
  };
  const setsOf = (side, from) => {
    const any = !side.addresses.length && !side.addrLists.length && !side.geo.length && !side.fqdns.length;
    const a = any ? null : resolveAddr(side.addrLists, side.addresses, { geo: side.geo, fqdn: side.fqdns }, new Set(), from);
    const portsAny = !side.ports.length && !side.portLists.length;
    return { anyAddr: any, addr: a, anyPort: portsAny, ports: portsAny ? null : resolvePorts(side.portLists, side.ports, new Set(), from), vlans: side.vlans };
  };
  // Flatten each policy: rule lists are expanded in place, in order.
  const flat = (rules, owner, guard = new Set()) => rules.flatMap(r => {
    if (r.ruleList) {
      const l = F.ruleLists.get(r.ruleList);
      if (!l) { missing.push({ kind: 'rule list', name: r.ruleList, from: `${owner}, rule ${r.name}` }); return []; }
      if (guard.has(r.ruleList)) return [];
      return flat(l.rules, owner, new Set([...guard, r.ruleList])).map(x => ({ ...x, via: x.via || `${r.name} → ${bare(l.name)}`, listStatus: r.status }));
    }
    return [{ ...r, S: setsOf(r.src, `${owner}, rule ${r.name}`), D: setsOf(r.dst, `${owner}, rule ${r.name}`) }];
  });
  for (const p of F.policies.values()) p.flat = flat(p.rules, p.inline ? 'Management port rules' : `Policy ${bare(p.name)}`);
  for (const l of F.ruleLists.values()) l.flat = flat(l.rules, `Rule list ${bare(l.name)}`);
  F.findings = fwChecks(F);
  return F;
}

/* ---------- 3. Checks ---------- */
const active = r => r.status === 'enabled' && (r.listStatus || 'enabled') === 'enabled' && !r.schedule;
// Does rule A take every packet rule B would match? Only when that can be proved.
function covers(A, B) {
  if (A.icmp || A.irule || B.S.addr && (B.S.addr.geo.length || B.S.addr.fqdn.length) || B.D.addr && (B.D.addr.geo.length || B.D.addr.fqdn.length)) return false;
  if (A.proto !== 'any' && A.proto !== B.proto) return false;
  for (const k of ['S', 'D']) {
    const a = A[k], b = B[k];
    if (!a.anyAddr && (b.anyAddr || !inside(a.addr.v4, b.addr.v4) || !inside(a.addr.v6, b.addr.v6))) return false;
    if (!a.anyPort && (b.anyPort || !inside(a.ports, b.ports))) return false;
    if (a.vlans.length && (!b.vlans.length || !b.vlans.every(v => a.vlans.includes(v)))) return false;
  }
  return true;
}
const allows = a => /^accept/.test(a);
function fwChecks(F) {
  const out = [], add = (sev, title, detail, ids = [], fix = '') => out.push({ sev, title, detail, ids, fix });
  for (const w of F.warnings) add('error', `Line ${w.line} could not be read`, w.msg);
  if (!F.fwCount && !F.contexts.length) return out;
  const seenMissing = new Set();
  for (const m of F.missing) { const k = m.kind + m.name; if (seenMissing.has(k)) continue; seenMissing.add(k); add('error', `${m.from} uses ${m.kind} ${bare(m.name)}, which does not exist`, 'BIG-IP refuses a rule that names a missing list.', []); }
  for (const p of F.policies.values()) {
    const L = p.inline ? 'Management port rules' : `Policy ${bare(p.name)}`, rs = p.flat;
    rs.forEach((r, i) => {
      const ids = [p.id, `rule:${p.name}#${i}`];
      const where = `${L}, rule ${r.via ? r.via + ' → ' : ''}${r.name}`;
      if (!active(r)) { if (r.status === 'disabled' || r.listStatus === 'disabled') add('info', `${where} is disabled`, '', ids); return; }
      if (!r.action) add('info', `${where} has no action`, 'Check what BIG-IP applies.', ids);
      for (const side of ['S', 'D']) if (r[side].addr && r[side].addr.bad.length) add('error', `${where} has an address BIG-IP cannot use`, r[side].addr.bad.join(', '), ids);
      const prev = rs.slice(0, i).filter(active).find(a => covers(a, r));
      if (prev) {
        if (allows(prev.action) === allows(r.action)) add('info', `${where} is redundant`, `Rule ${prev.name} above it already ${allows(prev.action) ? 'allows' : 'blocks'} all of this traffic, so this rule never matches.`, ids, 'Remove it, or move it above that rule if it is meant to be more specific.');
        else add('warn', `${where} never matches`, `Rule ${prev.name} above it ${allows(prev.action) ? 'allows' : 'blocks'} all of this traffic first, so this rule's ${r.action || 'action'} never happens.`, ids, `Move ${r.name} above ${prev.name}.`);
      }
      const srcAny = r.S.anyAddr, dstAny = r.D.anyAddr, portAny = r.D.anyPort;
      if (allows(r.action) && srcAny && dstAny && portAny && r.proto === 'any' && !r.S.vlans.length) add(i === rs.length - 1 ? 'warn' : 'error', `${where} allows all traffic`, `Any source, any destination, any port and protocol.${i < rs.length - 1 ? ' Every rule after it can only matter if it is above it.' : ' As the last rule it turns the policy into "allow by default".'}`, ids, 'Allow only the services that are needed, and end the policy with a logged drop.');
      else if (allows(r.action) && srcAny && (r.proto === 'tcp' || r.proto === 'any')) {
        const open = Object.entries(ADMIN_PORTS).filter(([port]) => portAny ? false : hits(r.D.ports, +port)).map(([port, n]) => `${n} (${port})`);
        if (open.length) add('warn', `${where} opens ${open.join(', ')} to any source`, 'Management and database ports reachable from anywhere are a common way in.', ids, 'Limit the source to an admin or internal address list.');
      }
      if (!allows(r.action) && r.action && !r.log) add('info', `${where} blocks without logging`, 'Blocked traffic leaves no trace, which makes troubleshooting and attack review hard.', ids, 'Set log yes.');
    });
    const contexts = F.contexts.filter(c => c.policy === p.name);
    if (!p.inline && !contexts.length) add('info', `${L} is not enforced or staged anywhere`, 'It has no effect.', [p.id]);
    else if (!p.inline && contexts.every(c => c.stage === 'staged')) add('info', `${L} is only staged`, `In ${contexts.map(c => c.label).join(', ')} it logs what it would do but enforces nothing.`, [p.id]);
    const lastR = rs.filter(active).pop();
    if (contexts.some(c => c.stage === 'enforced') && lastR && !(lastR.S.anyAddr && lastR.D.anyAddr && lastR.D.anyPort && lastR.proto === 'any' && !allows(lastR.action)) && F.defaultAction !== 'drop' && F.defaultAction !== 'reject') add('info', `${L} does not end with a drop`, 'Traffic that no rule matches goes on to the next context and then the default action, which accepts traffic to virtual servers in ADC mode.', [p.id], 'If this policy should be allow-list only, end it with a logged drop of all traffic.');
  }
  for (const c of F.contexts) if (!F.policies.has(c.policy)) add('error', `${c.label} uses policy ${bare(c.policy)}, which does not exist`, '', []);
  const usedAl = new Set(), usedPl = new Set(), usedRl = new Set(), mark = (l, n, set, guard = new Set()) => { if (!l || guard.has(n)) return; guard.add(n); set.add(n); };
  const walkSide = s => { for (const n of s.addrLists) markAl(n); for (const n of s.portLists) markPl(n); };
  const markAl = (n, g = new Set()) => { if (g.has(n)) return; g.add(n); usedAl.add(n); const l = F.addrLists.get(n); if (l) l.lists.forEach(x => markAl(x, g)); };
  const markPl = (n, g = new Set()) => { if (g.has(n)) return; g.add(n); usedPl.add(n); const l = F.portLists.get(n); if (l) l.lists.forEach(x => markPl(x, g)); };
  void mark;
  for (const p of [...F.policies.values(), ...F.ruleLists.values()]) for (const r of p.rules) { walkSide(r.src); walkSide(r.dst); if (r.ruleList) usedRl.add(r.ruleList); }
  for (const l of F.addrLists.values()) { if (!usedAl.has(l.name)) add('info', `Address list ${bare(l.name)} is not used`, '', [l.id]); if (l.addresses.some(a => /^0\.0\.0\.0\/0$|^::\/0$/.test(a))) add('info', `Address list ${bare(l.name)} contains every address`, '', [l.id]); }
  for (const l of F.portLists.values()) if (!usedPl.has(l.name)) add('info', `Port list ${bare(l.name)} is not used`, '', [l.id]);
  for (const l of F.ruleLists.values()) if (!usedRl.has(l.name)) add('info', `Rule list ${bare(l.name)} is not used`, '', [l.id]);
  out.sort((a, b) => RANK[a.sev] - RANK[b.sev]);
  return out;
}

/* ---------- 4. Flow test ---------- */
function ruleMatch(r, f) {
  if (r.proto !== 'any' && r.proto !== f.proto) return [false];
  let unsure = '';
  for (const [k, ip, port] of [['S', f.src, f.sport], ['D', f.dst, f.dport]]) {
    const s = r[k];
    if (!s.anyAddr) {
      const set = ip.bits === 32 ? s.addr.v4 : s.addr.v6;
      if (!hits(set, ip.v)) { if (s.addr.geo.length || s.addr.fqdn.length) unsure = `${k === 'S' ? 'source' : 'destination'} geolocation or FQDN entries`; else return [false]; }
    }
    if (!s.anyPort && (f.proto === 'tcp' || f.proto === 'udp')) { if (port === null || !hits(s.ports, port)) return [false]; }
    if (k === 'S' && s.vlans.length && f.vlan && !s.vlans.includes(f.vlan)) return [false];
    if (k === 'S' && s.vlans.length && !f.vlan) unsure = unsure || 'the VLAN';
  }
  if (r.schedule) unsure = unsure || `the schedule ${bare(r.schedule)}`;
  return unsure ? [false, unsure] : [true];
}
function flowTest(F, q) {
  const src = parseIp(q.src), dst = parseIp(q.dst), steps = [], say = (s, t) => steps.push({ s, t });
  if (!src || !dst) return { error: !src ? `"${q.src}" is not an IP address.` : `"${q.dst}" is not an IP address.` };
  if (src.bits !== dst.bits) return { error: 'The source and destination are different IP versions.' };
  const proto = protoName(q.proto), dport = q.dport === '' || q.dport === undefined ? null : +q.dport, sport = q.sport === '' || q.sport === undefined ? null : +q.sport;
  const f = { src, dst, proto, dport, sport, vlan: q.vlan ? canon(q.vlan) : '' };
  // Which object the packet is for
  let target = null, rd = 0;
  if (q.target === 'management') target = { kind: 'management', label: 'the management port' };
  else {
    const vs = F.vss.find(v => q.target ? v.name === q.target : (parseIp(v.ip) || {}).v === dst.v && (v.port === 'any' || v.port === '0' || String(v.port) === String(dport) || ({ https: 443, http: 80, domain: 53, ssh: 22 })[v.port] === dport));
    const self = !vs && F.selfs.find(s => (parseIp(s.ip) || {}).v === dst.v);
    target = vs ? { kind: 'virtual', name: vs.name, label: `virtual server ${bare(vs.name)}` } : self ? { kind: 'self', name: self.name, label: `self IP ${bare(self.name)}` } : null;
    rd = vs ? vs.rd : self ? self.rd : +(q.rd || 0);
  }
  say('info', target ? `The packet is for ${target.label}${target.kind !== 'management' ? ` in route domain ${rd}` : ''}.` : `No virtual server or self IP in this config has ${q.dst}${dport !== null ? ':' + dport : ''}; only the global and route domain policies apply.`);
  const order = target && target.kind === 'management' ? F.contexts.filter(c => c.kind === 'management') : [
    ...F.contexts.filter(c => c.kind === 'global'), ...F.contexts.filter(c => c.kind === 'route-domain' && c.rd === rd),
    ...(target ? F.contexts.filter(c => (c.kind === 'virtual' && c.vs === target.name) || (c.kind === 'self' && c.self === target.name)) : [])];
  let verdict = null, verdictBy = '', acceptedBy = '';
  const staged = [];
  for (const stage of ['enforced', 'staged']) {
    for (const c of order.filter(x => x.stage === stage)) {
      const p = F.policies.get(c.policy);
      if (!p) { if (stage === 'enforced') say('no', `${c.label}: policy ${bare(c.policy)} does not exist.`); continue; }
      let matched = null;
      for (const r of p.flat.filter(active)) {
        const [m, unsure] = ruleMatch(r, f);
        if (unsure && stage === 'enforced') say('info', `${c.label}: rule ${r.name} might match, depending on ${unsure}, which this page cannot check. Assuming it does not.`);
        if (m) { matched = r; break; }
      }
      if (stage === 'staged') { if (matched && !allows(matched.action)) staged.push(`${c.label}: staged policy ${bare(p.name)} rule ${matched.name} would ${matched.action} it (logged only).`); continue; }
      if (verdict) continue;
      if (!matched) { say('info', `${c.label}: policy ${bare(p.name)} has no rule that matches, so it goes on.`); continue; }
      const nm = `${matched.via ? matched.via + ' → ' : ''}${matched.name}`;
      if (matched.action === 'accept-decisively') { say('ok', `${c.label}: rule ${nm} accepts it decisively. Later contexts are skipped.`); verdict = 'allowed'; verdictBy = `${c.label}, rule ${nm}`; }
      else if (allows(matched.action)) { say('ok', `${c.label}: rule ${nm} accepts it; the next context still checks it.`); acceptedBy = `${c.label}, rule ${nm}`; }
      else { say('no', `${c.label}: rule ${nm} ${matched.action === 'reject' ? 'rejects it (the client gets a reset or ICMP unreachable)' : 'drops it without a reply'}, ${matched.log ? 'and logs it' : 'without logging'}.`); verdict = 'blocked'; verdictBy = `${c.label}, rule ${nm}`; }
    }
  }
  for (const s of staged) say('info', s);
  if (!order.some(c => c.stage === 'enforced')) say('info', 'No firewall policy is enforced on this path.');
  if (!verdict && acceptedBy) { say('end', `Allowed: ${acceptedBy} accepted it and no later context blocked it.`); return { steps, verdict: 'allowed', by: acceptedBy, target }; }
  if (!verdict) {
    const d = F.defaultAction;
    say('end', `No rule blocked it. ${target && target.kind === 'virtual' ? `For a virtual server, BIG-IP in ADC mode (the default) accepts it${d ? `; in firewall mode the default action here is ${d}` : ''}.` : `BIG-IP applies its default action${d ? `, ${d} here` : ': accept in ADC mode (the default), or tm.fw.defaultaction in firewall mode'}.`}`);
    return { steps, verdict: d === 'drop' || d === 'reject' ? (target && target.kind === 'virtual' ? 'allowed (ADC mode)' : 'default ' + d) : 'allowed', by: 'default action', target };
  }
  say('end', verdict === 'allowed' ? `Allowed by ${verdictBy}.` : `Blocked by ${verdictBy}.`);
  return { steps, verdict, by: verdictBy, target };
}
function fwMarkdown(F) {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' };
  const ctx = F.contexts.map(c => `| ${c.label} | ${bare(c.policy)} | ${c.stage} |`).join('\n');
  return `# Firewall (AFM) report\n\n${plural(F.policies.size, 'policy', 'policies')}, ${plural(F.ruleLists.size, 'rule list')}, ${plural(F.addrLists.size, 'address list')}, ${plural(F.portLists.size, 'port list')}.${F.defaultAction ? ` Default action: ${F.defaultAction}.` : ''}\n\n## Where policies apply\n\n| Context | Policy | Mode |\n|---|---|---|\n${ctx}\n\n## Findings\n\n${F.findings.map(f => `- **${sev[f.sev]}**: ${f.title}${f.detail ? `\n  ${f.detail}` : ''}${f.fix ? `\n  Fix: ${f.fix}` : ''}`).join('\n') || 'None.'}\n`;
}
