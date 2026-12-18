/* ---------- 2. Network model ----------
 * VLANs, trunks, interfaces, self IPs, routes, route domains, traffic groups and the management
 * address, from bigip_base.conf. With bigip.conf too, the LTM model says which virtual servers
 * listen on each VLAN. IP helpers come from the LTM viewer (LTM.parseIp and friends).
 */
const { parseIp, parseCidr, ipIn, words } = LTM;
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const bare = n => String(n || '').replace(/^\/[^/]+\//, '');
const RANK = { error: 0, warn: 1, info: 2 };
// "10.1.10.5%2/24" -> { ip, rd, len, net }
function addr(s) {
  const m = /^([^%/]+)(?:%(\d+))?(?:\/(\d+))?$/.exec(String(s || '').trim());
  if (!m) return null;
  const ip = parseIp(m[1]); if (!ip) return null;
  const len = m[3] === undefined ? ip.bits : +m[3];
  return { text: m[1], ip, rd: m[2] ? +m[2] : null, len, net: parseCidr(`${m[1]}/${len}`) };
}
const first = (ip, len) => (ip.v >> BigInt(ip.bits - len)) << BigInt(ip.bits - len);
const last = (ip, len) => first(ip, len) | ((1n << BigInt(ip.bits - len)) - 1n);
const fmtIp = (v, bits) => bits === 32 ? [24, 16, 8, 0].map(s => Number((v >> BigInt(s)) & 255n)).join('.') : Array.from({ length: 8 }, (_, i) => ((v >> BigInt(112 - 16 * i)) & 0xffffn).toString(16)).join(':').replace(/\b:?(?:0+:){2,}/, '::');
const netText = a => `${fmtIp(first(a.ip, a.len), a.ip.bits)}/${a.len}`;

function buildNet(text, opts = {}) {
  const { objects, warnings } = parseConfig(text || '');
  const N = { objects, warnings, vlans: new Map(), trunks: new Map(), ifaces: new Map(), selfs: [], routes: [], rds: new Map(), tgs: new Set(), mgmt: null, mgmtRoutes: [], netCount: 0 };
  for (const o of objects) {
    const k = o.kind, es = o.entries, name = canon(o.name);
    if (/^(net|sys management|cm traffic-group)/.test(k)) N.netCount++;
    if (k === 'net vlan' || k === 'net tunnels tunnel') {
      const ifs = sub(es, 'interfaces').filter(e => e.key).map(e => ({ name: e.key, tagged: !!(ent(e.block || [], 'tagged') || (e.vals || []).includes('tagged')) }));
      N.vlans.set(name, { id: 'vlan:' + name, name, tunnel: k !== 'net vlan', tag: val(es, 'tag'), mtu: val(es, 'mtu'), ifs, failsafe: val(es, 'failsafe') === 'enabled', line: o.line, obj: o, profile: val(es, 'profile') });
    } else if (k === 'net trunk') N.trunks.set(o.name, { id: 'trunk:' + o.name, name: o.name, members: words(sub(es, 'interfaces')), lacp: val(es, 'lacp') === 'enabled', line: o.line, obj: o });
    else if (k === 'net interface') N.ifaces.set(o.name, { name: o.name, disabled: !!ent(es, 'disabled'), media: val(es, 'media-active') || val(es, 'media'), line: o.line });
    else if (k === 'net self') {
      const a = addr(val(es, 'address')), tg = val(es, 'traffic-group') || '/Common/traffic-group-local-only', as = ent(es, 'allow-service');
      N.selfs.push({ id: 'self:' + name, name, address: val(es, 'address'), a, vlan: val(es, 'vlan') ? canon(val(es, 'vlan')) : '', tg, floating: !/local-only/.test(tg), allow: !as ? 'none' : as.block ? words(as.block).join(' ') : as.vals.join(' '), line: o.line, obj: o });
    } else if (k === 'net route') {
      const nw = val(es, 'network') || 'default', dm = /^default(-inet6)?(%\d+)?$/.exec(nw), d = dm ? `${dm[1] ? '::' : '0.0.0.0'}${dm[2] || ''}/0` : nw;
      N.routes.push({ id: 'route:' + name, name, network: nw, a: addr(d), gw: val(es, 'gw'), g: addr(val(es, 'gw')), pool: val(es, 'pool'), iface: val(es, 'interface') || val(es, 'tm-interface'), blackhole: !!ent(es, 'blackhole'), mtu: val(es, 'mtu'), line: o.line, obj: o });
    } else if (k === 'net route-domain') {
      N.rds.set(name, { id: 'rd:' + name, name, num: +(val(es, 'id') || (/(\d+)$/.exec(o.name) || [0, 0])[1]), vlans: words(sub(es, 'vlans')).map(canon), parent: val(es, 'parent') ? canon(val(es, 'parent')) : '', strict: val(es, 'strict') !== 'disabled', line: o.line, obj: o });
    } else if (k === 'cm traffic-group') N.tgs.add(name);
    else if (k === 'sys management-ip') N.mgmt = { address: o.name, a: addr(o.name), line: o.line };
    else if (k === 'sys management-route') N.mgmtRoutes.push({ name: o.name, network: val(es, 'network') || 'default', gw: val(es, 'gateway') });
  }
  // Route domain of each VLAN: the one that lists it, otherwise 0.
  const rdOfVlan = new Map();
  for (const rd of N.rds.values()) for (const v of rd.vlans) { if (rdOfVlan.has(v) && rdOfVlan.get(v) !== rd.num) N.vlanInTwoRds = [...(N.vlanInTwoRds || []), [v, rdOfVlan.get(v), rd.num]]; rdOfVlan.set(v, rd.num); }
  N.rdOf = v => rdOfVlan.has(v) ? rdOfVlan.get(v) : 0;
  for (const s of N.selfs) s.rd = s.a && s.a.rd !== null ? s.a.rd : N.rdOf(s.vlan);
  for (const r of N.routes) r.rd = r.a && r.a.rd !== null ? r.a.rd : r.g && r.g.rd !== null ? r.g.rd : 0;
  // Which subnet (self IP) a gateway sits on
  N.selfFor = (ip, rd) => N.selfs.filter(s => s.a && s.rd === rd && s.a.ip.bits === ip.bits && ipIn(ip, { ...s.a.ip, len: s.a.len }));
  for (const r of N.routes) if (r.g) { const on = N.selfFor(r.g.ip, r.rd); r.via = on.length ? on[0].vlan : ''; }
  // Virtual servers per VLAN, from the LTM model when bigip.conf is there too
  N.vsOn = new Map();
  if (/^ltm virtual /m.test(text)) {
    const M = LTM.buildModel(text, opts);
    for (const v of [...M.vss.values()].filter(v => !v.ghost)) {
      const on = v.vlanMode === 'enabled' ? v.vlans : v.vlanMode === 'disabled' ? [...N.vlans.keys()].filter(x => !v.vlans.includes(x)) : [...N.vlans.keys()];
      for (const x of on) (N.vsOn.get(x) || N.vsOn.set(x, []).get(x)).push(v.name);
    }
    N.ltm = true;
  }
  N.findings = netChecks(N);
  return N;
}

/* ---------- 3. Checks ---------- */
function netChecks(N) {
  const F = [], add = (sev, title, detail, ids = [], fix = '') => F.push({ sev, title, detail, ids, fix });
  for (const w of N.warnings) add('error', `Line ${w.line} could not be read`, w.msg);
  if (!N.netCount) return F;
  const vlanNames = new Set(N.vlans.keys()), trunkOf = new Map();
  for (const t of N.trunks.values()) for (const m of t.members) trunkOf.set(m, t.name);
  // Self IPs
  const seenAddr = new Map();
  for (const s of N.selfs) {
    const L = `Self IP ${bare(s.name)}`;
    if (!s.a) { add('error', `${L} has an address BIG-IP cannot use`, `"${s.address}"`, [s.id]); continue; }
    if (s.a.len < s.a.ip.bits - 1 && (s.a.ip.v === first(s.a.ip, s.a.len) || s.a.ip.v === last(s.a.ip, s.a.len)) && s.a.ip.bits === 32) add('error', `${L} uses the ${s.a.ip.v === first(s.a.ip, s.a.len) ? 'network' : 'broadcast'} address of ${netText(s.a)}`, 'A host cannot use that address.', [s.id]);
    if (!s.vlan || !vlanNames.has(s.vlan)) add('error', `${L} is on VLAN ${bare(s.vlan) || '(none)'}, which is not in this config`, '', [s.id]);
    else if (s.a.rd !== null && s.a.rd !== N.rdOf(s.vlan)) add('error', `${L} is in route domain ${s.a.rd}, but VLAN ${bare(s.vlan)} is in route domain ${N.rdOf(s.vlan)}`, 'BIG-IP refuses a self IP whose route domain differs from its VLAN\'s.', [s.id]);
    if (s.a.rd !== null && s.a.rd !== 0 && ![...N.rds.values()].some(r => r.num === s.a.rd)) add('error', `${L} uses route domain ${s.a.rd}, which is not in this config`, '', [s.id]);
    const k = `${s.rd}|${s.a.ip.v}`; if (seenAddr.has(k)) add('error', `Self IPs ${bare(seenAddr.get(k))} and ${bare(s.name)} have the same address`, s.address, [s.id]); else seenAddr.set(k, s.name);
    if (/^all$/.test(s.allow)) add(/ext|outside|public|internet|wan|dmz|untrust/i.test(s.vlan) ? 'warn' : 'info', `${L} allows every service`, `Port lockdown is "allow all", so SSH, the web UI and other management services answer on ${s.a.text}.`, [s.id], 'Use allow-service none on outside VLANs, or list only what is needed (for example tcp:4353 for config sync).');
    else if (/\bdefault\b/.test(s.allow) && /ext|outside|public|internet|wan|untrust/i.test(s.vlan)) add('info', `${L} allows the default services on an outside VLAN`, 'allow-service default opens HA and config sync ports such as TCP 4353 and UDP 1026.', [s.id], 'Use allow-service none on outside VLANs.');
  }
  // Overlapping subnets on different VLANs
  const subs = []; for (const s of N.selfs) if (s.a && !subs.some(x => x.vlan === s.vlan && x.rd === s.rd && x.a.len === s.a.len && first(x.a.ip, x.a.len) === first(s.a.ip, s.a.len))) subs.push(s);
  // One finding per wider subnet, naming every VLAN whose subnet it overlaps.
  const over = new Map();
  for (let i = 0; i < subs.length; i++) for (let j = i + 1; j < subs.length; j++) {
    const a = subs[i], b = subs[j];
    if (a.vlan === b.vlan || a.rd !== b.rd || a.a.ip.bits !== b.a.ip.bits) continue;
    const s = Math.min(a.a.len, b.a.len);
    if (first(a.a.ip, s) !== first(b.a.ip, s)) continue;
    const [wide, narrow] = a.a.len <= b.a.len ? [a, b] : [b, a];
    (over.get(wide) || over.set(wide, []).get(wide)).push(narrow);
  }
  for (const [w, l] of over) add('error', l.length === 1 ? `Subnets on VLANs ${bare(w.vlan)} and ${bare(l[0].vlan)} overlap` : `Subnet ${netText(w.a)} on VLAN ${bare(w.vlan)} overlaps ${l.length} other VLANs`,
    `${netText(w.a)} (${bare(w.name)}) contains ${l.map(x => `${netText(x.a)} on ${bare(x.vlan)}`).join(', ')}, all in route domain ${w.rd}. BIG-IP cannot tell which VLAN leads to those addresses.`, [w.id, ...l.map(x => x.id)], 'Give each VLAN its own subnet, or put them in different route domains.');
  // Floating self IPs
  const anyFloat = N.selfs.some(s => s.floating);
  if (anyFloat) for (const v of N.vlans.values()) {
    const on = N.selfs.filter(s => s.vlan === v.name);
    if (on.length && !on.some(s => s.floating)) add('warn', `VLAN ${bare(v.name)} has no floating self IP`, 'Other VLANs have floating self IPs, so this is an HA pair. On this VLAN nothing follows a failover: servers that use BIG-IP as their gateway, and SNAT automap, use an address that stays on the old unit.', [v.id, ...on.map(s => s.id)], 'Add a floating self IP in traffic-group-1 on this VLAN.');
  } else if (N.selfs.length && N.tgs.size > 1) add('info', 'No floating self IPs', 'That is fine for a standalone BIG-IP. An HA pair needs floating self IPs for addresses that move on failover.', []);
  for (const s of N.selfs.filter(s => s.floating)) if (s.tg && N.tgs.size && !N.tgs.has(s.tg)) add('warn', `Self IP ${bare(s.name)} is in traffic group ${bare(s.tg)}, which is not in this config`, '', [s.id]);
  // VLANs, trunks, interfaces
  const untaggedIn = new Map(), tagUse = new Map();
  for (const v of N.vlans.values()) {
    const L = `VLAN ${bare(v.name)}`;
    if (!v.tunnel && !v.ifs.length) add('warn', `${L} has no interfaces or trunks`, 'No traffic can reach it.', [v.id]);
    for (const i of v.ifs) {
      if (!i.tagged) { if (untaggedIn.has(i.name)) add('error', `Interface ${i.name} is untagged in VLANs ${bare(untaggedIn.get(i.name))} and ${bare(v.name)}`, 'An interface or trunk can be untagged in only one VLAN.', [v.id], 'Tag it in one of them.'); else untaggedIn.set(i.name, v.name); }
      else if (v.tag) { const k = `${i.name}|${v.tag}`; if (tagUse.has(k)) add('error', `VLANs ${bare(tagUse.get(k))} and ${bare(v.name)} both use tag ${v.tag} on ${i.name}`, '', [v.id]); else tagUse.set(k, v.name); }
      if (trunkOf.has(i.name)) add('error', `${L} uses interface ${i.name}, which is a member of trunk ${trunkOf.get(i.name)}`, 'A trunk member cannot also be in a VLAN on its own.', [v.id], `Use trunk ${trunkOf.get(i.name)} in the VLAN instead.`);
      const f = N.ifaces.get(i.name); if (f && f.disabled) add('warn', `${L} uses interface ${i.name}, which is disabled`, '', [v.id]);
      if (!trunkOf.has(i.name) && !N.trunks.has(i.name) && N.ifaces.size && !N.ifaces.has(i.name) && /^\d+\.\d+$/.test(i.name)) add('info', `${L} uses interface ${i.name}, which is not listed`, 'Add the output of tmsh list net interface to check it.', [v.id]);
    }
    const used = N.selfs.some(s => s.vlan === v.name) || N.vsOn.has(v.name);
    if (!used && !v.tunnel) add('info', `${L} has no self IP${N.ltm ? ' and no virtual server' : ''}`, N.ltm ? 'Nothing uses it.' : 'Add bigip.conf to see whether a virtual server listens on it.', [v.id]);
  }
  for (const t of N.trunks.values()) {
    if (t.members.length === 1) add('info', `Trunk ${t.name} has one interface`, 'It gives no protection if that link fails.', [t.id]);
    for (const m of t.members) { const f = N.ifaces.get(m); if (f && f.disabled) add('warn', `Trunk ${t.name} member ${m} is disabled`, '', [t.id]); }
  }
  // Routes
  const seenNet = new Map(), defaults = new Map();
  for (const r of N.routes) {
    const L = `Route ${bare(r.name)}`;
    if (!r.a) { add('error', `${L} has a network BIG-IP cannot use`, r.network, [r.id]); continue; }
    if (r.gw && !r.g) add('error', `${L} has a gateway BIG-IP cannot use`, r.gw, [r.id]);
    if (r.g) {
      if (!N.selfFor(r.g.ip, r.rd).length) add('error', `${L}: gateway ${r.g.text} is not on any self IP subnet${r.rd ? ` in route domain ${r.rd}` : ''}`, 'BIG-IP cannot reach the gateway, so the route does not work.', [r.id], 'Use a gateway on a directly connected subnet.');
      if (N.selfs.some(s => s.a && s.rd === r.rd && s.a.ip.v === r.g.ip.v)) add('error', `${L}: the gateway ${r.g.text} is a BIG-IP self IP`, 'Traffic would be sent to BIG-IP itself.', [r.id]);
    }
    const k = `${r.rd}|${r.a.ip.bits}|${first(r.a.ip, r.a.len)}|${r.a.len}`;
    if (seenNet.has(k)) add('error', `Routes ${bare(seenNet.get(k))} and ${bare(r.name)} are for the same network`, `${netText(r.a)} in route domain ${r.rd}. BIG-IP refuses this.`, [r.id]); else seenNet.set(k, r.name);
    if (r.a.len === 0) defaults.set(`${r.rd}|${r.a.ip.bits}`, r);
    const conn = N.selfs.find(s => s.a && s.rd === r.rd && s.a.ip.bits === r.a.ip.bits && r.a.len >= s.a.len && first(r.a.ip, s.a.len) === first(s.a.ip, s.a.len) && r.a.len > 0);
    if (conn) add('info', `${L} is inside connected subnet ${netText(conn.a)}`, `The subnet is on VLAN ${bare(conn.vlan)}; check that the static route is meant to override it.`, [r.id]);
  }
  if (N.selfs.some(s => s.a && s.a.ip.bits === 32 && s.rd === 0) && !defaults.has('0|32')) add('info', 'No IPv4 default route', 'BIG-IP reaches only its own subnets and the routes listed. Replies to clients elsewhere rely on auto last hop.', []);
  // Route domains
  for (const [v, a, b] of N.vlanInTwoRds || []) add('error', `VLAN ${bare(v)} is in route domains ${a} and ${b}`, 'A VLAN belongs to one route domain.', ['vlan:' + v]);
  for (const rd of N.rds.values()) {
    for (const v of rd.vlans) if (!vlanNames.has(v)) add('warn', `Route domain ${rd.num} lists VLAN ${bare(v)}, which is not in this config`, '', [rd.id]);
    if (rd.parent && ![...N.rds.values()].some(x => x.name === rd.parent)) add('error', `Route domain ${rd.num} has parent ${bare(rd.parent)}, which is not in this config`, '', [rd.id]);
  }
  // Management network
  if (N.mgmt && N.mgmt.a) for (const s of N.selfs.filter(s => s.a && s.rd === 0 && s.a.ip.bits === N.mgmt.a.ip.bits)) {
    const l = Math.min(s.a.len, N.mgmt.a.len);
    if (first(s.a.ip, l) === first(N.mgmt.a.ip, l)) { add('warn', `The management address ${N.mgmt.address} overlaps VLAN ${bare(s.vlan)}`, `Self IP ${bare(s.name)} (${s.address}) is in the same network. Replies can leave on the wrong interface, which breaks management or data traffic.`, [s.id], 'Put the management port on its own network.'); break; }
  }
  F.sort((a, b) => RANK[a.sev] - RANK[b.sev]);
  return F;
}

/* ---------- 4. Route lookup ---------- */
function lookup(N, ipText, rd = 0) {
  const a = addr(ipText); if (!a) return { error: `"${ipText}" is not an IP address.` };
  const ip = a.ip; rd = a.rd !== null ? a.rd : rd;
  const self = N.selfs.find(s => s.a && s.rd === rd && s.a.ip.v === ip.v && s.a.ip.bits === ip.bits);
  if (self) return { kind: 'self', self, rd, text: `${a.text} is self IP ${bare(self.name)} on VLAN ${bare(self.vlan)}.` };
  const conn = N.selfFor(ip, rd).sort((x, y) => y.a.len - x.a.len), routes = N.routes.filter(r => r.a && r.rd === rd && r.a.ip.bits === ip.bits && ipIn(ip, { ...r.a.ip, len: r.a.len })).sort((x, y) => y.a.len - x.a.len);
  const best = [conn[0] && { len: conn[0].a.len, c: conn[0] }, routes[0] && { len: routes[0].a.len, r: routes[0] }].filter(Boolean).sort((x, y) => y.len - x.len)[0];
  const src = vlan => { const l = N.selfs.filter(s => s.vlan === vlan && s.rd === rd && s.a && s.a.ip.bits === ip.bits); return l.find(s => s.floating) || l[0]; };
  if (!best) return { kind: 'none', rd, text: `No route to ${a.text} in route domain ${rd}${rd ? '' : ' and no default route'}. BIG-IP can only answer it through auto last hop.` };
  if (best.c) { const s = src(best.c.vlan); return { kind: 'connected', rd, vlan: best.c.vlan, source: s, text: `${a.text} is on a connected subnet (${netText(best.c.a)}): BIG-IP sends it out directly on VLAN ${bare(best.c.vlan)}${s ? `, from ${s.floating ? 'floating ' : ''}self IP ${s.a.text}` : ''}.` }; }
  const r = best.r;
  if (r.blackhole) return { kind: 'blackhole', rd, route: r, text: `Route ${bare(r.name)} (${netText(r.a)}) is a blackhole: BIG-IP drops it.` };
  if (!r.g) return { kind: 'route', rd, route: r, text: `Route ${bare(r.name)} (${netText(r.a)}) sends it to ${r.pool ? 'pool ' + bare(r.pool) : 'interface ' + r.iface}.` };
  const s = r.via && src(r.via);
  return { kind: 'route', rd, route: r, vlan: r.via, source: s, text: `Route ${bare(r.name)} (${netText(r.a)}): next hop ${r.g.text}${r.via ? ` on VLAN ${bare(r.via)}${s ? `, from ${s.floating ? 'floating ' : ''}self IP ${s.a.text}` : ''}` : ', which is not on any self IP subnet, so the route does not work'}.` };
}
function netMarkdown(N) {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' };
  const v = [...N.vlans.values()].map(x => `| ${bare(x.name)} | ${x.tag || ''} | ${x.ifs.map(i => i.name + (i.tagged ? ' (tagged)' : '')).join(', ')} | ${N.rdOf(x.name)} | ${N.selfs.filter(s => s.vlan === x.name).map(s => s.address + (s.floating ? ' (floating)' : '')).join(', ')} |`).join('\n');
  const r = N.routes.map(x => `| ${bare(x.name)} | ${x.network} | ${x.gw || x.pool || x.iface || (x.blackhole ? 'blackhole' : '')} | ${bare(x.via) || ''} |`).join('\n');
  return `# Network report\n\n## VLANs\n\n| VLAN | Tag | Interfaces | Route domain | Self IPs |\n|---|---|---|---|---|\n${v}\n\n## Routes\n\n| Route | Network | Gateway | Via VLAN |\n|---|---|---|---|\n${r}\n\n## Findings\n\n${N.findings.map(f => `- **${sev[f.sev]}**: ${f.title}${f.detail ? `\n  ${f.detail}` : ''}${f.fix ? `\n  Fix: ${f.fix}` : ''}`).join('\n') || 'None.'}\n`;
}
