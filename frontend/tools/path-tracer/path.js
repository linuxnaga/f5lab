/* ---------- 2. End-to-end path ----------
 * Follows one connection through every part of the config the toolkit reads: the VLAN it arrives
 * on (network view), the AFM policies (firewall viewer), the virtual server, iRules, policies, pool
 * and member (LTM viewer), the way out to the member with its source address, and the reply's way
 * back. Each model does its own part; this file joins them and checks the joins: return traffic
 * that skips BIG-IP, members BIG-IP cannot reach, SNAT addresses that do not follow a failover.
 */
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const bare = n => String(n || '').replace(/^\/[^/]+\//, '');
const RANK = { error: 0, warn: 1, info: 2 };

function buildPath(text, opts = {}) {
  const t = String(text || '');
  const M = LTM.buildModel(t, opts), N = NET.buildNet(t, opts), F = /^security firewall |fw-(enforced|staged)-policy/m.test(t) ? AFM.buildFw(t, opts) : null;
  // Live state (tmsh show output): what was down when it was taken, as LTM model ids.
  const S = opts.state ? readState(opts.state) : null;
  return { M, N, F, S, down: S ? downIds(S, M) : new Set(), text: t, ok: M.vss.size > 0 || N.netCount > 0 };
}
const sameSubnet = (N, a, b, rd = 0) => { const s = N.selfFor(a, rd); return s.find(x => N.selfFor(b, rd).some(y => y.vlan === x.vlan)); };

function tracePath(P, q) {
  const { M, N, F } = P, hops = [], issues = [], issue = (sev, title, detail = '', fix = '') => issues.push({ sev, title, detail, fix });
  const hop = (kind, title, lines = [], state = 'ok') => hops.push({ kind, title, lines, state });
  const client = LTM.parseIp(q.src || ''), dst = LTM.parseIp(q.dst || '');
  if (!dst) return { error: `"${q.dst}" is not an IP address.` };
  if (q.src && !client) return { error: `"${q.src}" is not an IP address.` };
  const proto = (q.proto || 'tcp').toLowerCase(), port = q.port === '' || q.port === undefined ? 443 : q.port;
  // 1. The client side
  let vlan = q.vlan || '';
  if (client) {
    const back = NET.lookup(N, q.src);
    if (!vlan && back.vlan) vlan = back.vlan;
    hop('client', `Client ${q.src}`, [back.kind === 'connected' ? `On a subnet of VLAN ${bare(back.vlan)}, so it reaches BIG-IP directly.` : back.kind === 'route' && back.vlan ? `Behind ${back.route.g ? back.route.g.text : 'a router'} on VLAN ${bare(back.vlan)} (route ${bare(back.route.name)}).` : back.kind === 'none' ? 'BIG-IP has no route back to it. Replies rely on auto last hop (the MAC address the request came from).' : back.text], back.kind === 'none' || /does not work/.test(back.text || '') ? 'warn' : 'ok');
    if (back.kind === 'none' && N.netCount) issue('warn', `BIG-IP has no route back to ${q.src}`, 'Replies go to the MAC address the request came from (auto last hop). If that is turned off, or the request came through a load balancer or firewall that does not see the reply, it fails.', 'Add a route, or a default route, toward the client.');
  } else hop('client', 'Client (any address)', ['Enter the client address to check the way in and the way back.'], 'info');
  // 2. The firewall
  if (F && F.contexts.length && !q.skipFw) {
    const r = AFM.flowTest(F, { src: client ? q.src : '0.0.0.1', dst: q.dst, proto, dport: String(LTM.portNum ? LTM.portNum(port) : port), target: '' });
    if (r.error) hop('fw', 'Firewall (AFM)', [r.error], 'info');
    else {
      const blocked = /^blocked|default (drop|reject)/.test(r.verdict);
      const none = r.steps.some(s => /No firewall policy is enforced/.test(s.t));
      if (none) hop('fw', 'Firewall (AFM): no policy on this path', [], 'info'); else hop('fw', `Firewall (AFM): ${r.verdict}`, r.steps.filter(s => s.s !== 'end').map(s => s.t).concat(client ? [] : ['Without a client address, rules that test the source are judged with 0.0.0.1.']), blocked ? 'no' : 'ok');
      if (blocked) { issue('error', `The firewall blocks it: ${r.by}`, '', 'Add an allow rule above it, in that policy.'); return { hops, issues: sortI(issues), result: 'blocked' }; }
    }
  }
  // 3. The virtual server, and what it picks
  const T = LTM.trace(M, { src: client ? q.src : '', dst: q.dst, port: String(port), proto, host: q.host || '', path: q.path || '', vlan: vlan || '', down: P.down });
  const vsLines = T.steps.filter(s => s.s !== 'end').map(s => s.t), end = (T.steps.find(s => s.s === 'end') || {}).t || '';
  const kind = T.result.kind;
  if (!T.vs) { hop('vs', 'No virtual server', vsLines.concat(end ? [end] : []), 'no'); issue('error', `No virtual server takes ${q.dst}:${port} (${proto})`, end); return { hops, issues: sortI(issues), result: 'nomatch' }; }
  const v = T.vs;
  const live = P.S && P.S.vss.get(stateBare(v.name));
  if (live && !/^available$/i.test(live.avail)) { vsLines.push(`Live state: ${live.avail}${live.state && !/enabled/i.test(live.state) ? `, ${live.state}` : ''}${live.reason ? ` (${live.reason})` : ''}.`); issue(/^(offline|unknown)$/i.test(live.avail) || /disabled/i.test(live.state) ? 'error' : 'warn', `Virtual server ${bare(v.name)} was ${/disabled/i.test(live.state) ? 'disabled' : live.avail.toLowerCase()} in the live state`, live.reason || ''); }
  const liveDown = T.result.kind !== 'answer' && P.down.size && /No member can take|marked down|no member is available/i.test(end);
  if (liveDown) issue('error', `No member of the pool was up in the live state`, end);
  hop('vs', `Virtual server ${bare(v.name)}`, vsLines, kind === 'answer' || kind === 'forward' || kind === 'redirect' ? 'ok' : 'no');
  if (kind === 'redirect') { hop('end', 'Answered by BIG-IP', [end], 'ok'); return { hops, issues: sortI(issues), result: 'redirect', vs: v }; }
  if (kind === 'forward') { hop('end', 'Routed on', [end], 'ok'); return { hops, issues: sortI(issues), result: 'forward', vs: v }; }
  if (kind !== 'answer') { hop('end', 'Stops here', [end], 'no'); issue('error', end || 'The connection stops at the virtual server.'); return { hops, issues: sortI(issues), result: kind, vs: v }; }
  // 4. The way to each member, the source address it gets, and the way back
  const members = T.result.members.slice(0, 6), snat = v.snat.type;
  const sp = snat === 'snat' ? M.snatpools.get('snat:' + v.snat.pool) : null;
  // The VLAN clients come from: the one asked for, else the one the default route leaves on.
  const dflt = N.routes.find(r => r.a && r.a.len === 0 && r.rd === (v.rd || 0) && r.via), clientVlan = vlan || (dflt ? dflt.via : '');
  for (const m of members) {
    const ip = m.ip || '', mi = LTM.parseIp(ip), lines = [], rd = v.rd || 0;
    if (!mi) { hop('member', `Member ${m.node ? bare(m.node) : ip}`, ['Its address is not in this config, so the path cannot be followed.'], 'info'); continue; }
    const out = NET.lookup(N, ip, rd);
    let state = 'ok';
    if (!N.netCount) lines.push('Add bigip_base.conf to follow the way to the member.');
    else if (out.kind === 'none' || /does not work/.test(out.text) || out.kind === 'blackhole') { lines.push(out.text); state = 'no'; issue('error', `BIG-IP cannot reach member ${ip}`, out.text, 'Add a route to its network, or fix the route\'s gateway.'); }
    else lines.push(out.kind === 'connected' ? `On VLAN ${bare(out.vlan)}, directly connected.` : `Through ${out.route.g ? out.route.g.text : 'route ' + bare(out.route.name)} on VLAN ${bare(out.vlan)}.`);
    // Source address the member sees
    let source = client ? q.src : 'the client address', srcSelf = null;
    if (snat === 'automap') {
      srcSelf = out.source || null; source = srcSelf ? srcSelf.a.text : 'a self IP on the way out';
      lines.push(`SNAT automap: the member sees ${source}${srcSelf ? ` (${srcSelf.floating ? 'floating' : 'this unit only'} self IP ${bare(srcSelf.name)})` : ''}.`);
      if (srcSelf && !srcSelf.floating && N.selfs.some(s => s.floating)) { state = state === 'no' ? 'no' : 'warn'; issue('warn', `SNAT automap toward ${ip} uses a self IP of this unit only`, `VLAN ${bare(out.vlan)} has no floating self IP, so after a failover the other unit uses its own address and the member's replies to the old one are lost until the connections restart.`, `Add a floating self IP on VLAN ${bare(out.vlan)}.`); }
      if (!srcSelf && N.netCount && out.vlan) { state = 'no'; issue('error', `SNAT automap has no self IP to use toward ${ip}`, `VLAN ${bare(out.vlan)} has no self IP in that address family.`); }
    } else if (snat === 'snat') {
      const addrs = sp ? sp.members : [];
      source = addrs.join(' or ') || 'an address of SNAT pool ' + bare(v.snat.pool);
      lines.push(`SNAT pool ${bare(v.snat.pool)}: the member sees ${source}.`);
      for (const a of addrs) { const ai = LTM.parseIp(a); if (ai && N.netCount && out.vlan && !N.selfFor(ai, rd).some(s => s.vlan === out.vlan)) lines.push(`${a} is not on VLAN ${bare(out.vlan)}'s subnet, so the member's network must route it to BIG-IP.`); }
    } else {
      lines.push(`No SNAT: the member sees the client address${client ? ` ${q.src}` : ''} and must send its reply through BIG-IP.`);
      if (out.vlan) {
        const gw = N.selfs.filter(s => s.vlan === out.vlan && s.a && s.a.ip.bits === mi.bits), fl = gw.find(s => s.floating) || gw[0];
        if (client && out.kind === 'connected' && sameSubnet(N, client, mi, rd)) { state = 'no'; issue('error', `The client ${q.src} and member ${ip} are on the same subnet, and there is no SNAT`, 'The member answers the client directly, not through BIG-IP. The client gets a reply from an address it never connected to and drops it.', 'Turn on SNAT automap on the virtual server.'); }
        else if (out.kind === 'connected' && clientVlan && out.vlan === clientVlan) { state = state === 'no' ? 'no' : 'warn'; issue('warn', `Member ${ip} is on the client-side VLAN ${bare(out.vlan)}, and there is no SNAT`, `Clients reach BIG-IP through VLAN ${bare(out.vlan)}, and so does the member. Unless the member's default gateway is ${fl ? `${fl.floating ? 'floating ' : ''}self IP ${fl.a.text}` : 'BIG-IP'}, it sends replies straight to the client or its router, and the connection fails.`, 'Turn on SNAT automap, or make BIG-IP the member\'s gateway.'); }
        else if (out.kind === 'connected') lines.push(`The member's default gateway (or a route to the client) must be ${fl ? `${fl.floating ? 'floating ' : ''}self IP ${fl.a.text}` : 'a BIG-IP self IP on that VLAN'}.`);
        else { state = state === 'no' ? 'no' : 'warn'; issue('warn', `Member ${ip} is behind a router, and there is no SNAT`, `The router at ${out.route && out.route.g ? out.route.g.text : 'the next hop'} must send replies for the client back to BIG-IP. If it routes them another way, the connection fails.`, 'Use SNAT, or make sure the return route points at BIG-IP.'); }
        if (fl && !fl.floating && N.selfs.some(s => s.floating)) issue('warn', `The member's gateway on VLAN ${bare(out.vlan)} can only be a self IP of this unit`, 'There is no floating self IP on that VLAN, so after a failover the member\'s replies go to the standby.', `Add a floating self IP on VLAN ${bare(out.vlan)}.`);
      }
    }
    hop('member', `Member ${ip}:${Number.isFinite(m.port) ? m.port : m.portRaw}`, lines, state);
  }
  if (T.result.members.length > members.length) hop('member', `${plural(T.result.members.length - members.length, 'more member')}`, ['Not shown, same pool.'], 'info');
  // 5. Back to the client
  if (client && N.netCount) {
    const back = NET.lookup(N, q.src, v.rd || 0), lines = [];
    lines.push(`BIG-IP replies from ${v.ip}:${v.portRaw || v.port}${back.vlan ? ` out of VLAN ${bare(back.vlan)}` : ''}${back.kind === 'route' && back.route.g ? ` through ${back.route.g.text}` : ''}.`);
    if (vlan && back.vlan && vlan !== back.vlan) lines.push(`The request arrived on VLAN ${bare(vlan)}; auto last hop sends the reply back there.`);
    if (v.vlanMode === 'enabled' && vlan && !v.vlans.includes(vlan)) issue('error', `The virtual server does not listen on VLAN ${bare(vlan)}, where the client arrives`, `It listens only on ${v.vlans.map(bare).join(', ')}.`, `Add ${bare(vlan)} to its VLANs, or pick the right arrival VLAN.`);
    hop('back', `Reply to ${q.src}`, lines, back.kind === 'none' ? 'warn' : 'ok');
  }
  return { hops, issues: sortI(issues), result: 'answer', vs: v };
}
const sortI = l => l.sort((a, b) => RANK[a.sev] - RANK[b.sev]);

/* Every virtual server, with a client on the far side of the default route. */
function allPaths(P) {
  const rows = [];
  for (const v of [...P.M.vss.values()].filter(v => !v.ghost && v.ipv)) {
    const port = v.port || 443, q = { dst: v.ip, port, proto: v.proto === 'any' ? 'tcp' : v.proto, src: '', skipFw: true };
    const r = tracePath(P, q);
    rows.push({ vs: v, q, r, worst: r.error ? 'info' : r.issues.length ? r.issues[0].sev : '' });
  }
  return rows.sort((a, b) => (RANK[a.worst] ?? 3) - (RANK[b.worst] ?? 3) || a.vs.name.localeCompare(b.vs.name));
}
function pathMarkdown(P, q, r) {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' };
  return `# Connection path\n\n${q.src || 'any client'} → ${q.dst}:${q.port} (${q.proto})\n\n${r.hops.map((h, i) => `${i + 1}. **${h.title}**${h.lines.map(l => `\n   - ${l}`).join('')}`).join('\n')}\n\n## Problems\n\n${r.issues.map(f => `- **${sev[f.sev]}**: ${f.title}${f.detail ? `\n  ${f.detail}` : ''}${f.fix ? `\n  Fix: ${f.fix}` : ''}`).join('\n') || 'None found.'}\n`;
}
