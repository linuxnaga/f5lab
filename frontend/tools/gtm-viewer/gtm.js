/* ---------- 2. GTM model ----------
 * The tmsh parser above (shared with the APM visualizer) gives objects with entries.
 * This turns the gtm objects into wide IPs, pools, servers, virtual servers and data centers,
 * links them, and keeps placeholders ("ghosts") for names that are used but never defined.
 */
const num = (s, d) => { const v = parseFloat(s); return Number.isFinite(v) ? v : d; };
const fqdn = id => id.replace(/^\/[^/]+\//, '');
const words = es => { const w = []; const go = l => { for (const e of l || []) { if (e.key) w.push(e.key); w.push(...e.vals); if (e.block) go(e.block); } }; go(es); return w.flatMap(x => String(x).split(/\s+/)).filter(x => x && x !== '{' && x !== '}'); };
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const BUILTIN_MON = new Set(['bigip', 'bigip_link', 'http', 'https', 'http_head_f5', 'https_head_f5', 'https_443', 'gateway_icmp', 'icmp', 'tcp', 'tcp_half_open', 'udp', 'none', 'real_server', 'snmp', 'snmp_link', 'external', 'ftp', 'imap', 'ldap', 'mssql', 'mysql', 'nntp', 'oracle', 'pop3', 'postgresql', 'radius', 'radius_accounting', 'scripted', 'sip', 'smtp', 'wap', 'wmi', 'firepass', 'gtp', 'dns', 'module_score'].map(m => '/Common/' + m));
const WIP_LB = ['global-availability', 'ratio', 'round-robin', 'topology'];
const STATIC_LB = new Set(['round-robin', 'ratio', 'global-availability', 'topology', 'static-persistence', 'fallback-ip', 'drop-packet', 'return-to-dns', 'none']);
const LB_NOTE = {
  'round-robin': 'rotates through available members in order',
  ratio: 'rotates through members in proportion to their ratio',
  'global-availability': 'always the first available member in order',
  topology: 'the member whose topology record scores highest for the client DNS server',
  'static-persistence': 'hashes the client DNS address so it always gets the same member',
  'fallback-ip': 'returns the fallback IP address',
  'return-to-dns': 'stops and hands the query back to DNS (BIND or the DNS profile)',
  'drop-packet': 'drops the query; the client gets no reply',
  none: 'skips this step',
};

/* IP helpers. Addresses become BigInt so IPv4 and IPv6 use the same subnet test. */
function parseIp(s) {
  s = String(s || '').trim().replace(/%\d+$/, '');
  let m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (m) { let v = 0n; for (let i = 1; i <= 4; i++) { if (+m[i] > 255) return null; v = v * 256n + BigInt(+m[i]); } return { v, bits: 32 }; }
  if (!s.includes(':') || !/^[0-9a-f:.]+$/i.test(s) || s.split('::').length > 2) return null;
  const [h, t] = s.split('::'), part = x => x ? x.split(':') : [], v4 = g => { const r = parseIp(g); return r && r.bits === 32 ? [(r.v >> 16n).toString(16), (r.v & 0xffffn).toString(16)] : null; };
  const fix = a => { const o = []; for (const g of a) { if (g.includes('.')) { const x = v4(g); if (!x) return null; o.push(...x); } else o.push(g); } return o; };
  const a = fix(part(h)), b = fix(t === undefined ? [] : part(t));
  if (!a || !b) return null;
  const fill = t === undefined ? 0 : 8 - a.length - b.length;
  if (t === undefined ? a.length !== 8 : fill < 1) return null;
  const g = [...a, ...Array(fill).fill('0'), ...b];
  if (!g.every(x => /^[0-9a-f]{1,4}$/i.test(x))) return null;
  return { v: g.reduce((v, x) => (v << 16n) + BigInt(parseInt(x, 16)), 0n), bits: 128 };
}
function parseCidr(s) {
  const [a, l] = String(s || '').split('/'), ip = parseIp(a);
  if (!ip) return null;
  const len = l === undefined ? ip.bits : +l;
  return Number.isInteger(len) && len >= 0 && len <= ip.bits ? { ...ip, len } : null;
}
const ipIn = (ip, net) => !!ip && !!net && ip.bits === net.bits && (ip.v >> BigInt(ip.bits - net.len)) === (net.v >> BigInt(net.bits - net.len));
function splitDest(d) {                            // 10.1.1.1:443, 2001:db8::1.443, /Common/10.1.1.1:443
  d = String(d || '').replace(/^\/[^/]+\//, '');
  if (!d) return { ip: '', port: '' };
  const i = (d.match(/:/g) || []).length > 1 ? d.lastIndexOf('.') : d.lastIndexOf(':');
  return i < 0 ? { ip: d, port: '' } : { ip: d.slice(0, i).replace(/%\d+$/, ''), port: d.slice(i + 1) };
}
function monRefs(e) {
  if (!e) return [];
  return words([e]).slice(1).filter(x => !/^(and|min|of|\d+|default)$/i.test(x)).map(x => canon(x));
}

function buildModel(text) {
  const { objects, warnings } = parseConfig(text);
  const M = { text, objects, warnings, wideips: new Map(), pools: new Map(), servers: new Map(), vss: new Map(), dcs: new Map(), monitors: new Map(), rules: new Map(), regions: new Map(), probers: new Map(), links: new Map(), targets: new Map(), topo: [], listeners: [], longest: true, gtmCount: 0 };
  const base = (o, t, id, name) => ({ id, t, name, obj: o, line: o ? o.line : 0 });
  for (const o of objects) {
    const k = o.kind, es = o.entries; let m;
    if (k.startsWith('gtm ')) M.gtmCount++;
    if ((m = /^gtm wideip(?: (a|aaaa|cname|mx|naptr|srv))?$/.exec(k))) {
      const rtype = m[1] || 'a', name = canon(o.name), pools = [];
      const add = (key, t) => sub(es, key).forEach((e, i) => e.key && pools.push({ rtype: t, name: canon(e.key), order: num(val(e.block, 'order'), pools.length), ratio: num(val(e.block, 'ratio'), 1), i }));
      add('pools', rtype); add('pools-cname', 'cname');
      pools.sort((a, b) => a.order - b.order || a.i - b.i);
      const lr = ent(es, 'last-resort-pool'), lv = lr ? lr.vals.filter(x => x !== 'none') : [];
      M.wideips.set(`wideip:${rtype}:${name}`, { ...base(o, 'wideip', `wideip:${rtype}:${name}`, name), rtype, fqdn: fqdn(name).toLowerCase(), pools,
        aliases: words(sub(es, 'aliases')).map(x => fqdn(x).toLowerCase()), lb: val(es, 'pool-lb-mode') || 'round-robin',
        lastResort: lv.length ? { rtype: lv.length > 1 ? lv[0] : rtype, name: canon(lv[lv.length - 1]) } : null,
        persist: val(es, 'persistence') === 'enabled', persistTtl: num(val(es, 'ttl-persistence'), 3600),
        rules: words(sub(es, 'rules')).map(x => canon(x)), disabled: !!ent(es, 'disabled'), minimal: val(es, 'minimal-response'), failRcode: val(es, 'failure-rcode-response') === 'enabled' ? val(es, 'failure-rcode') || 'nxdomain' : '' });
    } else if ((m = /^gtm pool(?: (a|aaaa|cname|mx|naptr|srv))?$/.exec(k))) {
      const rtype = m[1] || 'a', name = canon(o.name), id = `pool:${rtype}:${name}`, members = [];
      sub(es, 'members').forEach(e => {
        if (!e.key) return;
        const b = e.block || [], mem = { id: `member:${id}|${e.key}`, key: e.key, order: num(val(b, 'member-order') || val(b, 'order'), members.length), ratio: num(val(b, 'ratio'), 1), disabled: !!ent(b, 'disabled'), i: members.length };
        if (rtype === 'a' || rtype === 'aaaa') {
          const c = e.key.indexOf(':'), left = c < 0 ? e.key : e.key.slice(0, c);
          if (parseIp(splitDest(e.key).ip) && !e.key.startsWith('/')) mem.dest = e.key;       // pre-11 "ip:port" members
          else { mem.server = canon(left); mem.vs = c < 0 ? '' : canon(e.key.slice(c + 1)); }
        } else { mem.target = fqdn(e.key).toLowerCase(); mem.static = val(b, 'static-target') === 'yes'; mem.priority = val(b, 'priority'); mem.port = val(b, 'port'); }
        members.push(mem);
      });
      members.sort((a, b) => a.order - b.order || a.i - b.i);
      M.pools.set(id, { ...base(o, 'pool', id, name), rtype, members, lb: val(es, 'load-balancing-mode') || 'round-robin', alt: val(es, 'alternate-mode') || 'round-robin', fb: val(es, 'fallback-mode') || 'return-to-dns',
        fbIp: (v => v && v !== 'any' && v !== 'any6' && v !== '0.0.0.0' && v !== '::' ? v : '')(val(es, 'fallback-ip')), ttl: num(val(es, 'ttl'), 30), max: num(val(es, 'max-answers-returned'), 1),
        verify: val(es, 'verify-member-availability') !== 'disabled', manual: val(es, 'manual-resume') === 'enabled', monitor: monRefs(ent(es, 'monitor')), disabled: !!ent(es, 'disabled') });
    } else if (k === 'gtm server') {
      const name = canon(o.name), vsIds = [];
      for (const e of sub(es, 'virtual-servers')) {
        if (!e.key) continue;
        const b = e.block || [], vn = canon(e.key), id = `vs:${name}:${vn}`, d = val(b, 'destination');
        M.vss.set(id, { ...base(o, 'vs', id, vn), server: name, dest: d, ...splitDest(d), monitor: monRefs(ent(b, 'monitor')), disabled: !!ent(b, 'disabled'), dependsOn: words(sub(b, 'depends-on')).map(x => x.includes(':') ? x : canon(x)), ltm: val(b, 'ltm-name'), translation: val(b, 'translation-address') });
        vsIds.push(id);
      }
      M.servers.set('server:' + name, { ...base(o, 'server', 'server:' + name, name), dc: val(es, 'datacenter') ? canon(val(es, 'datacenter')) : '', product: val(es, 'product') || 'bigip',
        addresses: sub(es, 'addresses').filter(e => e.key).map(e => ({ ip: e.key, device: val(e.block, 'device-name'), translation: val(e.block, 'translation') })),
        monitor: monRefs(ent(es, 'monitor')), disabled: !!ent(es, 'disabled'), discovery: val(es, 'virtual-server-discovery') || 'disabled', prober: val(es, 'prober-pool') ? canon(val(es, 'prober-pool')) : '', vs: vsIds });
    } else if (k === 'gtm datacenter') {
      const name = canon(o.name);
      M.dcs.set('dc:' + name, { ...base(o, 'dc', 'dc:' + name, name), location: val(es, 'location'), contact: val(es, 'contact'), disabled: !!ent(es, 'disabled'), prober: val(es, 'prober-pool') ? canon(val(es, 'prober-pool')) : '' });
    } else if ((m = /^gtm monitor (\S+)$/.exec(k))) {
      const name = canon(o.name);
      M.monitors.set('mon:' + name, { ...base(o, 'monitor', 'mon:' + name, name), type: m[1], parent: val(es, 'defaults-from') ? canon(val(es, 'defaults-from')) : '', interval: num(val(es, 'interval'), NaN), timeout: num(val(es, 'timeout'), NaN), dest: val(es, 'destination'), send: val(es, 'send'), recv: val(es, 'recv') });
    } else if (k === 'gtm rule') {
      const name = canon(o.name); M.rules.set('rule:' + name, { ...base(o, 'rule', 'rule:' + name, name), raw: o.raw || '' });
    } else if (k === 'gtm region') {
      const name = canon(o.name);
      M.regions.set('region:' + name, { ...base(o, 'region', 'region:' + name, name), members: sub(es, 'region-members').filter(e => e.key).map(e => side(e.key === 'not' ? ['not', ...e.vals] : [e.key, ...e.vals])) });
    } else if (k.startsWith('gtm topology')) {
      const full = (k.slice(12) + ' ' + o.name).trim(), mm = /^ldns:\s*(.*?)\s+server:\s*(.*)$/.exec(full);
      if (!mm) { M.warnings.push({ line: o.line, msg: `Topology record not understood: ${full}` }); continue; }
      M.topo.push({ ...base(o, 'topo', 'topo:' + (M.topo.length + 1), full), ldns: side(mm[1].split(/\s+/)), server: side(mm[2].split(/\s+/)), order: num(val(es, 'order'), NaN), score: num(val(es, 'score') || val(es, 'weight'), 1), i: M.topo.length });
    } else if (k === 'gtm global-settings' && o.name === 'load-balancing') {
      M.longest = val(es, 'topology-longest-match') !== 'no';
    } else if (k === 'gtm listener' || (k === 'ltm virtual' && words(sub(es, 'profiles')).some(p => /(^|\/)dns(_|$|\b)/i.test(p)))) {
      const d = k === 'gtm listener' ? `${val(es, 'address')}:${val(es, 'port') || '53'}` : val(es, 'destination');
      M.listeners.push({ ...base(o, 'listener', 'listener:' + canon(o.name), canon(o.name)), dest: d, ...splitDest(d), disabled: !!ent(es, 'disabled'), ltm: k === 'ltm virtual' });
    } else if (k === 'gtm prober-pool') {
      const name = canon(o.name); M.probers.set(name, { ...base(o, 'prober', 'prober:' + name, name) });
    } else if (k === 'gtm link') {
      const name = canon(o.name); M.links.set(name, { ...base(o, 'link', 'link:' + name, name), dc: val(es, 'datacenter') ? canon(val(es, 'datacenter')) : '' });
    }
  }
  function side(w) {                               // "not country US" -> { neg, type, value }
    w = w.filter(Boolean); const neg = w[0] === 'not'; if (neg) w = w.slice(1);
    const type = w[0] || '', v = w.slice(1).join(' ');
    return { neg, type, value: /^(region|pool|datacenter|server)$/.test(type) ? canon(v) : v };
  }

  /* Links. A name that is used but not defined gets a ghost so it still shows on the map. */
  const ghost = (map, id, mk) => { if (!map.has(id)) map.set(id, { ...mk, id, ghost: true, line: 0, obj: null }); return map.get(id); };
  M.poolId = (rtype, name) => `pool:${rtype}:${name}`;
  M.down = new Map(); M.up = new Map(); M.uses = new Map(); M.usedBy = new Map();
  const edge = (a, b, kind, extra) => { const e = { from: a, to: b, kind, ...extra }; (M.down.get(a) || M.down.set(a, []).get(a)).push(e); (M.up.get(b) || M.up.set(b, []).get(b)).push(e); };
  const use = (a, b) => { (M.uses.get(a) || M.uses.set(a, new Set()).get(a)).add(b); (M.usedBy.get(b) || M.usedBy.set(b, new Set()).get(b)).add(a); };
  const byDest = new Map(); for (const v of M.vss.values()) if (v.ip) byDest.set(`${parseIp(v.ip) ? parseIp(v.ip).v : v.ip}|${v.port}`, v.id);
  for (const w of M.wideips.values()) {
    for (const r of w.pools) { const id = M.poolId(r.rtype, r.name); ghost(M.pools, id, { t: 'pool', name: r.name, rtype: r.rtype, members: [], lb: '', alt: '', fb: '', monitor: [] }); edge(w.id, id, 'pool', { ref: r }); }
    if (w.lastResort) { const id = M.poolId(w.lastResort.rtype, w.lastResort.name); ghost(M.pools, id, { t: 'pool', name: w.lastResort.name, rtype: w.lastResort.rtype, members: [], lb: '', alt: '', fb: '', monitor: [] }); edge(w.id, id, 'last-resort'); }
    for (const r of w.rules) use(w.id, 'rule:' + r);
  }
  const names = new Map(); for (const w of M.wideips.values()) for (const n of [w.fqdn, ...w.aliases]) (names.get(n) || names.set(n, []).get(n)).push(w);
  M.names = names;
  for (const p of [...M.pools.values()].filter(p => !p.ghost)) {
    for (const m of p.members) {
      if (m.target !== undefined) {
        const id = 'target:' + m.target, local = (names.get(m.target) || []).filter(w => !w.ghost);
        if (!M.targets.has(id)) M.targets.set(id, { id, t: 'target', name: m.target, wideips: local.map(w => w.id), line: 0 });
        m.tid = id; edge(p.id, id, 'member', { m });
        continue;
      }
      if (m.dest) { const d = splitDest(m.dest), ip = parseIp(d.ip); m.vsId = byDest.get(`${ip ? ip.v : d.ip}|${d.port}`) || ''; if (m.vsId) { m.server = M.vss.get(m.vsId).server; m.vs = M.vss.get(m.vsId).name; } else { m.server = ''; m.vs = m.dest; } }
      if (!m.vsId) {
        if (m.server) ghost(M.servers, 'server:' + m.server, { t: 'server', name: m.server, dc: '', addresses: [], monitor: [], vs: [], product: '' });
        m.vsId = `vs:${m.server}:${m.vs}`;
        if (!M.vss.has(m.vsId)) { ghost(M.vss, m.vsId, { t: 'vs', name: m.vs, server: m.server, monitor: [], dest: '', ip: '', port: '', dependsOn: [] }); if (m.server) M.servers.get('server:' + m.server).vs.push(m.vsId); }
      }
      edge(p.id, m.vsId, 'member', { m });
    }
    for (const x of p.monitor) use(p.id, 'mon:' + x);
  }
  for (const v of M.vss.values()) { if (v.server) edge(v.id, 'server:' + v.server, 'on'); for (const x of v.monitor) use(v.id, 'mon:' + x); }
  for (const s of [...M.servers.values()]) {
    if (s.dc) { ghost(M.dcs, 'dc:' + s.dc, { t: 'dc', name: s.dc }); edge(s.id, 'dc:' + s.dc, 'in'); }
    for (const x of s.monitor || []) use(s.id, 'mon:' + x);
  }
  for (const r of M.topo) for (const sd of [r.ldns, r.server]) { if (sd.type === 'region') use(r.id, 'region:' + sd.value); if (sd.type === 'datacenter') use(r.id, 'dc:' + sd.value); if (sd.type === 'pool') use(r.id, 'poolname:' + sd.value); }
  for (const g of M.regions.values()) for (const x of g.members) { if (x.type === 'region') use(g.id, 'region:' + x.value); if (x.type === 'datacenter') use(g.id, 'dc:' + x.value); if (x.type === 'pool') use(g.id, 'poolname:' + x.value); }
  for (const mo of M.monitors.values()) if (mo.parent) use(mo.id, 'mon:' + mo.parent);
  // Pools that an iRule names, so they are not reported as unused.
  M.rulePools = new Set(); for (const r of M.rules.values()) for (const x of r.raw.matchAll(/\bpool\s+(?:-\w+\s+)*"?([\w./-]+)/g)) if (!x[1].startsWith('$')) M.rulePools.add(canon(x[1]));
  // Topology records in the order BIG-IP evaluates them.
  const W = { subnet: 1000, region: 900, isp: 800, 'geoip-isp': 800, state: 700, country: 600, continent: 500, pool: 450, datacenter: 400, server: 350 };
  // Longer subnets first; a catch-all /0 goes last. The exact weights BIG-IP uses are not public, so this is close, not exact.
  const wt = s => { if (s.type !== 'subnet') return W[s.type] || 0; const c = parseCidr(s.value); return !c || !c.len ? 10 : W.subnet + c.len * (c.bits === 32 ? 4 : 1); };
  M.topoSorted = [...M.topo].sort(M.longest ? (a, b) => wt(b.ldns) - wt(a.ldns) || wt(b.server) - wt(a.server) || (a.order || 0) - (b.order || 0) || a.i - b.i : (a, b) => (a.order || 0) - (b.order || 0) || a.i - b.i);
  M.all = new Map(); for (const mp of [M.wideips, M.pools, M.vss, M.servers, M.dcs, M.targets, M.monitors, M.rules, M.regions]) for (const [k, v] of mp) M.all.set(k, v);
  for (const r of M.topo) M.all.set(r.id, r); for (const l of M.listeners) M.all.set(l.id, l);
  M.issues = checks(M);
  M.issuesFor = new Map(); for (const i of M.issues) for (const id of i.ids) (M.issuesFor.get(id) || M.issuesFor.set(id, []).get(id)).push(i);
  return M;
}

/* ---------- 3. Troubleshooting checks ---------- */
function checks(M) {
  const out = [], add = (sev, title, ids, detail, fix) => out.push({ sev, title, ids: ids.filter(Boolean), detail, fix: fix || '' });
  const live = mp => [...mp.values()].filter(x => !x.ghost);
  const n = id => short(id.replace(/^[a-z]+:(?:(?:a|aaaa|cname|mx|naptr|srv):)?/, ''));
  const monOk = x => M.monitors.has('mon:' + x) || BUILTIN_MON.has(x) || x === '/Common/none';
  const hasMon = l => l && l.some(x => x !== '/Common/none');
  const used = new Set(); for (const w of M.wideips.values()) { for (const r of w.pools) used.add(M.poolId(r.rtype, r.name)); if (w.lastResort) used.add(M.poolId(w.lastResort.rtype, w.lastResort.name)); }
  const poolByName = name => live(M.pools).filter(p => p.name === name);
  // Static view: is a member usable at all, before health monitors decide?
  const memberStatic = m => { if (m.disabled) return false; if (m.target !== undefined) return true; const v = M.vss.get(m.vsId), s = v && M.servers.get('server:' + v.server), d = s && s.dc && M.dcs.get('dc:' + s.dc); return !!(v && !v.ghost && !v.disabled && s && !s.ghost && !s.disabled && d && !d.ghost && !d.disabled); };
  const poolStatic = p => p && !p.ghost && !p.disabled && p.members.some(memberStatic);

  for (const w of M.warnings) add('error', `Config could not be read cleanly (line ${w.line})`, [], w.msg, 'Fix the braces or quotes near that line. Objects after it may be missing from this view.');
  if (!M.gtmCount) return out;
  if (!M.wideips.size) add('info', 'No wide IPs in this config', [], 'Nothing here answers DNS queries. Paste bigip_gtm.conf or the output of tmsh list gtm to see wide IPs.');
  if (!M.listeners.length) add('info', 'No DNS listener in this config', [], 'BIG-IP DNS answers only on a listener (a virtual server with a DNS profile). Listeners are kept in bigip.conf, not bigip_gtm.conf, so this is expected if you pasted only bigip_gtm.conf.', 'Add the output of tmsh list gtm listener to check them too.');
  for (const l of M.listeners) if (l.disabled) add('warn', `Listener ${short(l.name)} is disabled`, [l.id], `Queries sent to ${l.dest} get no answer from BIG-IP DNS.`);

  // Wide IPs
  for (const w of live(M.wideips)) {
    const label = `Wide IP ${fqdn(w.name)} (${w.rtype.toUpperCase()})`;
    if (w.disabled) add('warn', `${label} is disabled`, [w.id], 'BIG-IP DNS does not answer for this name. Queries fall through to the listener\'s DNS profile: BIND if it is turned on, otherwise the unhandled-query action.', 'Enable it with tmsh modify gtm wideip ' + w.rtype + ' ' + w.name + ' enabled');
    if (!w.pools.length) add('error', `${label} has no pools`, [w.id], 'A wide IP without pools never answers from GTM' + (w.lastResort ? ', except through its last-resort pool.' : '. Every query falls through to the DNS profile.'), 'Add a pool: tmsh modify gtm wideip ' + w.rtype + ' ' + w.name + ' pools add { <pool> }');
    for (const r of w.pools) {
      const p = M.pools.get(M.poolId(r.rtype, r.name));
      if (p.ghost) { const other = poolByName(r.name); add('error', `${label} uses pool ${short(r.name)}, which does not exist`, [w.id, p.id], other.length ? `A pool with that name exists, but as type ${other.map(x => x.rtype.toUpperCase()).join(', ')}. A wide IP can use only pools of its own record type (or CNAME pools).` : 'The pool is not in this config, so the wide IP skips it.', other.length ? '' : 'Create the pool, or remove it from the wide IP. If the pool is in another partition, paste that partition\'s config too.'); }
    }
    const real = w.pools.map(r => M.pools.get(M.poolId(r.rtype, r.name)));
    if (w.pools.length && !real.some(poolStatic)) add('error', `${label} can never answer from its pools`, [w.id, ...real.map(p => p.id)], 'Every pool is missing, disabled, empty, or has only members that are disabled (or whose server or data center is disabled). Health monitors cannot bring any of them up.' + (w.lastResort ? ' Only the last-resort pool is left.' : ''), 'Enable a pool and its members, or add a working pool.');
    if (!WIP_LB.includes(w.lb)) add('warn', `${label} uses an unknown pool load-balancing mode "${w.lb}"`, [w.id], 'Wide IPs choose pools with global-availability, ratio, round-robin or topology.');
    if (w.lb === 'ratio' && w.pools.length && w.pools.every(r => r.ratio <= 0)) add('error', `${label} uses ratio, but every pool has ratio 0`, [w.id], 'With ratio 0 a pool is never picked, so no pool is chosen.', 'Give the pools a ratio above 0.');
    if (w.lb === 'topology' && w.pools.length > 1 && !M.topo.some(r => r.server.type === 'pool' && w.pools.some(p => p.name === r.server.value)) && !M.topo.some(r => r.server.type === 'region')) add('error', `${label} picks pools by topology, but no topology record names its pools`, [w.id], 'Every pool scores 0, so topology cannot pick one. GTM then answers from the last-resort pool, if there is one, or falls through to DNS.', 'Add records like: tmsh create gtm topology ldns: subnet 10.0.0.0/8 server: pool ' + w.pools[0].name + ' score 100');
    if (w.lastResort) {
      const p = M.pools.get(M.poolId(w.lastResort.rtype, w.lastResort.name));
      if (p.ghost) add('error', `${label} has a last-resort pool that does not exist`, [w.id, p.id], `Pool ${short(w.lastResort.name)} (${w.lastResort.rtype.toUpperCase()}) is not in this config, so there is no safety net when every pool is down.`);
      if (w.pools.some(r => r.name === w.lastResort.name && r.rtype === w.lastResort.rtype)) add('info', `${label} uses the same pool as a normal pool and as last resort`, [w.id, p.id], 'The last-resort pool is tried only after every pool is down. Since it is one of those pools, it adds nothing.');
    }
    if (w.persist && w.persistTtl <= 0) add('warn', `${label} has persistence on with a 0-second timeout`, [w.id], 'Persistence records expire at once, so persistence does nothing.');
    for (const r of w.rules) if (!M.rules.has('rule:' + r)) add('error', `${label} uses iRule ${short(r)}, which does not exist`, [w.id], 'BIG-IP refuses a config that names a missing iRule, so the paste may be incomplete.');
    if (!/[.*?]/.test(w.fqdn)) add('info', `${label} is not a fully qualified name`, [w.id], 'Wide IP names are normally full DNS names such as www.example.com.');
  }
  for (const [nm, ws] of M.names) {
    const byType = new Map(); for (const w of ws) (byType.get(w.rtype) || byType.set(w.rtype, []).get(w.rtype)).push(w);
    for (const [t, l] of byType) if (l.length > 1 || (l.length === 1 && l[0].aliases.filter(a => a === nm).length > 1)) add('error', `More than one ${t.toUpperCase()} wide IP answers for ${nm}`, l.map(w => w.id), 'A name or alias may belong to only one wide IP of each type. Which one answers is not what you expect.', 'Remove the duplicate alias.');
  }
  // CNAME loops between local wide IPs
  const next = w => w.pools.flatMap(r => { const p = M.pools.get(M.poolId(r.rtype, r.name)); return p && r.rtype === 'cname' ? p.members.flatMap(m => (M.names.get(m.target) || [])) : []; });
  const seenLoop = new Set();
  for (const w of live(M.wideips)) {
    const path = [], on = new Set();
    (function dfs(x) {
      if (on.has(x.id)) { const cyc = path.slice(path.indexOf(x.id)); const key = [...cyc].sort().join(); if (!seenLoop.has(key)) { seenLoop.add(key); add('error', 'CNAME loop between wide IPs', cyc, cyc.map(id => fqdn(M.wideips.get(id).name)).join(' → ') + ' → ' + fqdn(x.name) + '. Resolvers give up after a few hops and the client gets SERVFAIL.', 'Make one of these CNAME pools point outside the loop.'); } return; }
      if (path.length > 20) return; on.add(x.id); path.push(x.id); for (const y of next(x)) dfs(y); path.pop(); on.delete(x.id);
    })(w);
  }

  // Pools
  for (const p of live(M.pools)) {
    const label = `Pool ${short(p.name)} (${p.rtype.toUpperCase()})`, isUsed = used.has(p.id), uses = [...(M.up.get(p.id) || [])].map(e => e.from);
    if (!isUsed && !M.rulePools.has(p.name) && !M.topo.some(r => r.server.type === 'pool' && r.server.value === p.name)) add('info', `${label} is not used by any wide IP`, [p.id], 'No wide IP, last-resort setting, topology record or iRule names it.');
    if (p.disabled) add(isUsed ? 'warn' : 'info', `${label} is disabled`, [p.id, ...uses], 'Wide IPs skip a disabled pool.');
    if (!p.members.length) add(isUsed ? 'error' : 'warn', `${label} has no members`, [p.id, ...uses], 'An empty pool can only answer through its fallback mode.' + (p.fb === 'fallback-ip' && p.fbIp ? ` Here that is the fallback IP ${p.fbIp}.` : ''));
    else if (!p.members.some(memberStatic) && !p.disabled) add(isUsed ? 'error' : 'warn', `${label} has no member that can come up`, [p.id, ...uses], 'Each member is disabled, missing, or sits on a disabled server or data center.');
    for (const m of p.members) {
      if (m.target !== undefined) continue;
      const v = M.vss.get(m.vsId), s = M.servers.get('server:' + m.server);
      if (m.dest && !m.server) add('error', `${label} member ${m.dest} matches no virtual server`, [p.id], 'Older configs name members by IP and port. No GTM server has a virtual server with that destination.');
      else if (!s || s.ghost) add('error', `${label} uses server ${short(m.server)}, which does not exist`, [p.id, 'server:' + m.server], 'The member can never be available.', 'Create the server, or remove the member.');
      else if (v.ghost) add(/^enabled/.test(s.discovery) ? 'warn' : 'error', `${label} uses virtual server ${short(m.vs)}, which server ${short(m.server)} does not have`, [p.id, m.vsId, s.id], /^enabled/.test(s.discovery) ? 'Virtual server discovery is on for that server, so it may appear at run time if the LTM has it.' : 'The member can never be available.', 'Add the virtual server to the server, or fix the member name.');
      else if (v.ip && ((p.rtype === 'a' && parseIp(v.ip) && parseIp(v.ip).bits !== 32) || (p.rtype === 'aaaa' && parseIp(v.ip) && parseIp(v.ip).bits !== 128))) add('error', `${label} member ${short(m.vs)} has an ${p.rtype === 'a' ? 'IPv6' : 'IPv4'} address`, [p.id, v.id], `${p.rtype.toUpperCase()} records need ${p.rtype === 'a' ? 'IPv4' : 'IPv6'} addresses, but this virtual server is ${v.dest}.`);
      if (m.disabled) add('info', `${label} member ${short(m.vs || m.key)} is disabled`, [p.id, m.vsId], 'It is never returned.');
    }
    for (const [mode, what] of [[p.lb, 'preferred'], [p.alt, 'alternate'], [p.fb, 'fallback']]) {
      if (mode === 'topology' && !M.topo.length) add('error', `${label} uses topology as its ${what} mode, but there are no topology records`, [p.id], 'Every member scores 0, so this step never picks a member.', 'Add topology records, or use another mode.');
      if (mode === 'ratio' && p.members.length && p.members.every(m => m.ratio <= 0)) add('error', `${label} uses ratio as its ${what} mode, but every member has ratio 0`, [p.id], 'This step never picks a member.');
      if (mode === 'fallback-ip' && !p.fbIp) add('error', `${label} uses fallback-ip as its ${what} mode, but has no fallback IP`, [p.id], 'With fallback-ip set to "any" this step returns nothing.', 'Set one: tmsh modify gtm pool ' + p.rtype + ' ' + p.name + ' fallback-ip <address>');
    }
    if (p.fbIp && ![p.lb, p.alt, p.fb].includes('fallback-ip')) add('info', `${label} has a fallback IP that is never used`, [p.id], `${p.fbIp} is returned only when a mode is fallback-ip.`);
    if (!STATIC_LB.has(p.alt)) add('warn', `${label} uses ${p.alt} as its alternate mode`, [p.id], 'The alternate mode should be a static mode, because it runs when live metrics are missing.');
    if (p.members.length) {
      const bare = p.members.filter(m => m.target === undefined && !hasMon(p.monitor) && !hasMon((M.vss.get(m.vsId) || {}).monitor) && !hasMon((M.servers.get('server:' + m.server) || {}).monitor));
      if (bare.length) add('warn', `${label}: ${plural(bare.length, 'member has', 'members have')} no health monitor`, [p.id, ...bare.map(m => m.vsId)], 'Neither the pool, the virtual server nor its server has a monitor. The status stays "unknown" and GTM keeps handing out the address even when the service is down.', 'Add a monitor to the pool, for example: tmsh modify gtm pool ' + p.rtype + ' ' + p.name + ' monitor /Common/gateway_icmp');
    }
    for (const x of p.monitor) if (!monOk(x)) add('error', `${label} uses monitor ${short(x)}, which does not exist`, [p.id, 'mon:' + x], 'BIG-IP refuses a config that names a missing monitor, so the paste may be incomplete.');
    if (p.ttl === 0) add('warn', `${label} has a TTL of 0`, [p.id], 'Resolvers cannot cache the answer, so every lookup reaches BIG-IP DNS. Some resolvers also misbehave with TTL 0.');
    else if (p.ttl > 3600) add('warn', `${label} has a TTL of ${p.ttl} seconds`, [p.id], 'After a failover, clients keep using the old address until the TTL runs out. Most GSLB pools use 30 to 300 seconds.');
    if (p.max > 1 && p.max > p.members.length && p.members.length) add('info', `${label} returns up to ${p.max} answers but has ${plural(p.members.length, 'member')}`, [p.id], 'It can never return that many.');
    if (p.manual) add('info', `${label} has manual resume on`, [p.id], 'After a member goes down and comes back, it stays down until someone enables it again.');
    if (!p.verify && p.fb !== 'fallback-ip' && p.fb !== 'return-to-dns' && p.fb !== 'none') add('warn', `${label} does not check member health in fallback`, [p.id], 'verify-member-availability is disabled, so the fallback mode can return members that are down.');
  }

  // Servers and virtual servers
  const addrSeen = new Map();
  for (const s of live(M.servers)) {
    const label = `Server ${short(s.name)}`, usedVs = s.vs.filter(id => (M.up.get(id) || []).length);
    if (s.disabled) add(usedVs.length ? 'warn' : 'info', `${label} is disabled`, [s.id], `Its ${plural(s.vs.length, 'virtual server')} are never returned.`);
    if (!s.dc) add('error', `${label} has no data center`, [s.id], 'Every GTM server must belong to a data center.');
    else if (M.dcs.get('dc:' + s.dc).ghost) add('error', `${label} is in data center ${short(s.dc)}, which does not exist`, [s.id, 'dc:' + s.dc], 'BIG-IP refuses this, so the paste may be incomplete.');
    if (!s.addresses.length) add('error', `${label} has no addresses`, [s.id], 'GTM cannot probe or reach a server without an address.');
    if (!s.vs.length && !/^enabled/.test(s.discovery)) add('warn', `${label} has no virtual servers`, [s.id], 'Pools have nothing on this server to point to.');
    const idle = s.vs.filter(id => !M.vss.get(id).ghost && !(M.up.get(id) || []).length);
    if (idle.length) add('info', `${label}: ${plural(idle.length, 'virtual server is', 'virtual servers are')} not in any pool`, [s.id, ...idle], idle.map(id => short(M.vss.get(id).name)).join(', '));
    if (s.product === 'bigip' || s.product === 'redundant-bigip') { if (!hasMon(s.monitor)) add('warn', `${label} is a BIG-IP without the bigip monitor`, [s.id], 'Without it GTM does not get virtual server status over iQuery, so their status depends only on other monitors.', 'tmsh modify gtm server ' + s.name + ' monitor /Common/bigip'); }
    for (const x of s.monitor) if (!monOk(x)) add('error', `${label} uses monitor ${short(x)}, which does not exist`, [s.id, 'mon:' + x], '');
    if (s.prober && !M.probers.has(s.prober)) add('warn', `${label} uses prober pool ${short(s.prober)}, which is not in this config`, [s.id], '');
    for (const a of s.addresses) { const k = (parseIp(a.ip) || { v: a.ip }).v; if (addrSeen.has(k)) add('error', `Servers ${short(addrSeen.get(k).name)} and ${short(s.name)} share address ${a.ip}`, [addrSeen.get(k).id, s.id], 'Each server address must be unique. GTM cannot tell which one answered a probe.'); else addrSeen.set(k, s); }
    for (const id of s.vs) {
      const v = M.vss.get(id); if (v.ghost) continue;
      if (!v.dest) add('warn', `Virtual server ${short(v.name)} on ${short(s.name)} has no destination`, [v.id, s.id], 'GTM has no address to return for it.');
      else if (!parseIp(v.ip)) add('warn', `Virtual server ${short(v.name)} has an address GTM cannot use`, [v.id], `Destination "${v.dest}" is not an IP address and port.`);
      if (v.disabled && (M.up.get(id) || []).length) add('warn', `Virtual server ${short(v.name)} on ${short(s.name)} is disabled`, [v.id, ...(M.up.get(id) || []).map(e => e.from)], 'Pools that use it never return it.');
      for (const x of v.monitor) if (!monOk(x)) add('error', `Virtual server ${short(v.name)} uses monitor ${short(x)}, which does not exist`, [v.id, 'mon:' + x], '');
      for (const d of v.dependsOn) { const [ds, dv] = d.includes(':') ? [canon(d.slice(0, d.indexOf(':'))), canon(d.slice(d.indexOf(':') + 1))] : [s.name, d]; if (!M.vss.has(`vs:${ds}:${dv}`) || M.vss.get(`vs:${ds}:${dv}`).ghost) add('error', `Virtual server ${short(v.name)} depends on ${short(d)}, which does not exist`, [v.id], 'A dependency that is missing keeps this virtual server down.'); }
    }
  }
  const dest = new Map(); for (const v of live(M.vss)) if (v.ip) { const k = `${(parseIp(v.ip) || { v: v.ip }).v}|${v.port}`; if (dest.has(k) && M.vss.get(dest.get(k)).server !== v.server) add('info', `Virtual servers on two servers share ${v.dest}`, [dest.get(k), v.id], 'This is normal behind NAT or for redundant pairs, but a mistake otherwise.'); else dest.set(k, v.id); }

  // Data centers
  for (const d of live(M.dcs)) {
    const srv = (M.up.get(d.id) || []).map(e => e.from);
    if (d.disabled) add(srv.length ? 'warn' : 'info', `Data center ${short(d.name)} is disabled`, [d.id, ...srv], `Every server in it (${srv.length}) and all their virtual servers are unavailable.`);
    if (!srv.length) add('info', `Data center ${short(d.name)} has no servers`, [d.id], '');
    if (d.prober && !M.probers.has(d.prober)) add('warn', `Data center ${short(d.name)} uses prober pool ${short(d.prober)}, which is not in this config`, [d.id], '');
  }
  for (const l of M.links.values()) if (l.dc && (!M.dcs.has('dc:' + l.dc) || M.dcs.get('dc:' + l.dc).ghost)) add('error', `Link ${short(l.name)} is in data center ${short(l.dc)}, which does not exist`, [], '');

  // Monitors
  for (const mo of M.monitors.values()) {
    const label = `Monitor ${short(mo.name)}`;
    const i = Number.isNaN(mo.interval) ? 30 : mo.interval, t = Number.isNaN(mo.timeout) ? 120 : mo.timeout;
    if (t <= i) add('error', `${label}: timeout (${t}s) is not longer than interval (${i}s)`, [mo.id], 'One late probe marks objects down, so they flap between up and down.', `A common setting is timeout = 3 × interval + 1 (${3 * i + 1}s).`);
    else if (t < 3 * i) add('info', `${label}: timeout (${t}s) allows fewer than 3 probes`, [mo.id], 'Two missed probes mark objects down.', `A common setting is timeout = 3 × interval + 1 (${3 * i + 1}s).`);
    if (mo.parent && !monOk(mo.parent)) add('error', `${label} inherits from ${short(mo.parent)}, which does not exist`, [mo.id], '');
    if (/^https?$/.test(mo.type) && !mo.recv) add('info', `${label} has no receive string`, [mo.id], 'Any reply, even an error page, marks the object up.', 'Set recv to text that only a healthy page returns, such as "200 OK".');
    if (!(M.usedBy.get(mo.id) || new Set()).size) add('info', `${label} is not used`, [mo.id], '');
  }
  // Topology and regions
  const exists = (t, v) => t === 'pool' ? poolByName(v).length > 0 : t === 'datacenter' ? M.dcs.has('dc:' + v) && !M.dcs.get('dc:' + v).ghost : t === 'region' ? M.regions.has('region:' + v) : true;
  const seenRec = new Map();
  for (const r of M.topo) {
    for (const sd of [r.ldns, r.server]) if (!exists(sd.type, sd.value)) add('error', `Topology record names ${sd.type} ${short(sd.value)}, which does not exist`, [r.id], r.name);
    if (r.ldns.type === 'subnet' && !parseCidr(r.ldns.value)) add('error', 'Topology record has a bad subnet', [r.id], r.name);
    if (r.score === 0) add('info', 'Topology record scores 0', [r.id], `${r.name}: a matching candidate gets score 0, which means it is never picked by topology.`);
    const k = JSON.stringify([r.ldns, r.server]); if (seenRec.has(k)) add('warn', 'Two topology records have the same condition', [seenRec.get(k), r.id], `${r.name}: only the first one that BIG-IP evaluates ever counts.`); else seenRec.set(k, r.id);
  }
  for (const g of M.regions.values()) {
    for (const x of g.members) if (!exists(x.type, x.value)) add('error', `Region ${short(g.name)} names ${x.type} ${short(x.value)}, which does not exist`, [g.id], '');
    if (!(M.usedBy.get(g.id) || new Set()).size) add('info', `Region ${short(g.name)} is not used`, [g.id], 'No topology record or region names it.');
  }
  for (const r of M.rules.values()) {
    if (!(M.usedBy.get(r.id) || new Set()).size) add('info', `iRule ${short(r.name)} is not used by any wide IP`, [r.id], '');
    for (const x of r.raw.matchAll(/\bpool\s+(?:-\w+\s+)*"?([\w./-]+)/g)) if (!x[1].startsWith('$') && !poolByName(canon(x[1])).length) add('warn', `iRule ${short(r.name)} names pool ${x[1]}, which does not exist`, [r.id], 'The pool command fails at run time and the query gets the normal wide IP answer, or none.');
  }
  const rank = { error: 0, warn: 1, info: 2 };
  return out.sort((a, b) => rank[a.sev] - rank[b.sev]);
}

/* ---------- 4. Answer simulator ----------
 * Walks the same decisions BIG-IP DNS makes for a query: wide IP match, pool choice, then
 * preferred, alternate and fallback modes inside the pool. Health comes from the config
 * (disabled objects) plus what the person marks down; live metrics cannot be known here.
 */
function health(M, down) {
  const no = why => [false, why], ok = [true, ''];
  const dc = id => { if (!id) return no('its server has no data center'); const d = M.dcs.get('dc:' + id); if (!d || d.ghost) return no(`data center ${short(id)} is not defined`); if (d.disabled) return no(`data center ${short(id)} is disabled`); if (down.has(d.id)) return no(`data center ${short(id)} is marked down`); return ok; };
  const srv = id => { const s = M.servers.get('server:' + id); if (!s || s.ghost) return no(`server ${short(id)} is not defined`); if (s.disabled) return no(`server ${short(id)} is disabled`); if (down.has(s.id)) return no(`server ${short(id)} is marked down`); return dc(s.dc); };
  const vs = id => { const v = M.vss.get(id); if (!v || v.ghost) return no(v ? `virtual server ${short(v.name)} is not defined on ${short(v.server) || 'any server'}` : 'virtual server is not defined'); if (v.disabled) return no(`virtual server ${short(v.name)} is disabled`); if (down.has(v.id)) return no(`virtual server ${short(v.name)} is marked down`); return srv(v.server); };
  const member = m => { if (m.disabled) return no('the member is disabled'); if (down.has(m.id)) return no('the member is marked down'); if (m.target !== undefined) return down.has(m.tid) ? no(`${m.target} is marked down`) : ok; return vs(m.vsId); };
  const pool = p => { if (!p || p.ghost) return no('the pool is not defined'); if (p.disabled) return no('the pool is disabled'); if (down.has(p.id)) return no('the pool is marked down'); return p.members.some(m => member(m)[0]) ? ok : no(p.members.length ? 'no member is available' : 'the pool has no members'); };
  return { dc, srv, vs, member, pool };
}
function matchLdns(M, s, ld, seen = new Set()) {
  let r = false;
  if (s.type === 'subnet') r = ipIn(ld.ip, parseCidr(s.value));
  else if (s.type === 'region') { const g = M.regions.get('region:' + s.value); if (g && !seen.has(g.id)) { seen.add(g.id); r = g.members.some(x => matchLdns(M, x, ld, seen)); } }
  else if (/^(country|continent|state|isp|geoip-isp)$/.test(s.type)) { const k = s.type === 'geoip-isp' ? 'isp' : s.type, have = (ld[k] || '').trim().toLowerCase(), want = s.value.replace(/^"|"$/g, '').toLowerCase(); r = !!have && (have === want || (k === 'state' && want.endsWith('/' + have))); }
  return s.neg ? !r : r;
}
function matchServer(M, s, c, seen = new Set()) {   // c: { pool, dc, ip, server }
  let r = false;
  if (s.type === 'pool') r = c.pool === s.value;
  else if (s.type === 'datacenter') r = !!c.dc && c.dc === s.value;
  else if (s.type === 'server') r = !!c.server && c.server === s.value;
  else if (s.type === 'subnet') r = !!c.ip && ipIn(c.ip, parseCidr(s.value));
  else if (s.type === 'region') { const g = M.regions.get('region:' + s.value); if (g && !seen.has(g.id)) { seen.add(g.id); r = g.members.some(x => matchServer(M, x, c, seen)); } }
  return s.neg ? !r : r;
}
function topoScore(M, ld, c) {
  for (const r of M.topoSorted) if (matchLdns(M, r.ldns, ld) && matchServer(M, r.server, c)) return { score: r.score, rec: r };
  return { score: 0, rec: null };
}
const memberCand = (M, p, m) => { const v = M.vss.get(m.vsId) || {}, s = M.servers.get('server:' + v.server) || {}; return { pool: p.name, dc: s.dc || '', server: v.server || '', ip: parseIp(v.ip) }; };
const memberLabel = (M, m) => { if (m.target !== undefined) return m.target; const v = M.vss.get(m.vsId) || {}; return v.ip ? v.ip : short(m.vs || m.key); };

function resolve(M, q) {
  const steps = [], path = new Set(), down = q.down || new Set(), H = health(M, down), ld = { ...q.ldns, ip: parseIp(q.ldns && q.ldns.ip) };
  const say = (s, t, ids = []) => steps.push({ s, t, ids });
  const name = String(q.name || '').trim().toLowerCase().replace(/\.$/, ''), qt = (q.type || 'a').toLowerCase();
  if (!name) return { steps, path, result: { kind: 'empty' } };
  // 1. Which wide IP answers?
  const glob = p => new RegExp('^' + p.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$');
  const types = qt === 'cname' ? ['cname'] : [qt, 'cname'];
  let w = null, how = '';
  for (const t of types) {
    const l = [...M.wideips.values()].filter(x => !x.ghost && x.rtype === t);
    w = l.find(x => x.fqdn === name) || l.find(x => x.aliases.includes(name));
    if (w) { how = w.fqdn === name ? 'its name' : 'an alias'; break; }
    const wild = l.flatMap(x => [x.fqdn, ...x.aliases].filter(n => /[*?]/.test(n) && glob(n).test(name)).map(n => ({ x, n }))).sort((a, b) => b.n.replace(/[*?]/g, '').length - a.n.replace(/[*?]/g, '').length);
    if (wild.length) { w = wild[0].x; how = `the wildcard ${wild[0].n}`; break; }
  }
  if (!w) { say('no', `No ${qt.toUpperCase()} or CNAME wide IP matches ${name}.`); say('end', 'BIG-IP DNS does not handle this name. The listener\'s DNS profile decides what happens next: BIND (if enabled) answers from its zones, otherwise the unhandled-query action applies (by default the query is passed on or refused).'); return { steps, path, result: { kind: 'nomatch' } }; }
  path.add(w.id);
  say('ok', `${name} matches ${w.rtype.toUpperCase()} wide IP ${fqdn(w.name)} by ${how}.`, [w.id]);
  if (w.rtype === 'cname' && qt !== 'cname') say('info', `There is no ${qt.toUpperCase()} wide IP for this name, so the answer is a CNAME.`);
  if (w.disabled) { say('no', 'The wide IP is disabled.', [w.id]); say('end', 'The query falls through to the DNS profile (BIND or the unhandled-query action).'); return { steps, path, wideip: w, result: { kind: 'dns' } }; }
  if (w.rules.length) say('info', `iRule${w.rules.length > 1 ? 's' : ''} ${w.rules.map(short).join(', ')} run${w.rules.length > 1 ? '' : 's'} first and can change or replace this answer. The steps below ignore ${w.rules.length > 1 ? 'them' : 'it'}.`, w.rules.map(r => 'rule:' + r));
  if (w.persist) say('info', `Persistence is on: after the first answer, this client DNS server keeps getting the same answer for ${w.persistTtl} seconds while it stays available.`);

  // 2. Pool choice
  const refs = w.pools.map(r => ({ r, p: M.pools.get(M.poolId(r.rtype, r.name)) }));
  for (const x of refs) { const [ok, why] = H.pool(x.p); x.ok = ok; say(ok ? 'ok' : 'no', `Pool ${short(x.r.name)} (${x.r.rtype.toUpperCase()}${w.lb === 'ratio' ? `, ratio ${x.r.ratio}` : ''}${w.lb === 'global-availability' ? `, order ${x.r.order}` : ''}) is ${ok ? 'available' : 'unavailable: ' + why}.`, [x.p.id]); }
  if (!refs.length) say('no', 'The wide IP has no pools.', [w.id]);
  let groups = [];                                   // each group is a set of pools BIG-IP rotates between
  const up = refs.filter(x => x.ok);
  if (w.lb === 'global-availability') { groups = up.map(x => [x]); if (up.length) say('info', 'Pool mode global-availability: use the first available pool in order.'); }
  else if (w.lb === 'topology') {
    if (!ld.ip && !ld.country && !ld.continent) say('info', 'Pool mode topology: enter the client DNS server address (and country or continent if your records use them) to score the pools.');
    for (const x of up) { const t = topoScore(M, ld, { pool: x.r.name }); x.score = t.score; say(t.score > 0 ? 'ok' : 'no', `Topology: pool ${short(x.r.name)} scores ${t.score}${t.rec ? ` (record ${t.rec.name})` : ' (no record matches)'}.`, [x.p.id, ...(t.rec ? [t.rec.id] : [])]); }
    const sc = [...new Set(up.filter(x => x.score > 0).map(x => x.score))].sort((a, b) => b - a);
    groups = sc.map(s => up.filter(x => x.score === s));
  } else {
    const l = w.lb === 'ratio' ? up.filter(x => x.r.ratio > 0) : up;
    if (l.length) { groups = [l]; say('info', l.length === 1 ? `Pool ${short(l[0].r.name)} is the only available pool.` : w.lb === 'ratio' ? `Pool mode ratio: queries are spread ${l.map(x => `${short(x.r.name)} ${x.r.ratio}`).join(' : ')}.` : `Pool mode ${w.lb}: queries rotate between ${l.map(x => short(x.r.name)).join(', ')}.`); }
  }
  for (const g of groups) {
    if (g.length > 1 && w.lb === 'topology') say('info', `Pools ${g.map(x => short(x.r.name)).join(' and ')} tie on score; BIG-IP alternates between them.`);
    const opts = [];
    for (const x of g) { const r = poolAnswer(M, x.p, ld, H, say, path); if (r) opts.push({ pool: x.p, ...r }); }
    if (opts.length) return finish(opts, g.length > 1);
    if (w.lb === 'global-availability' || w.lb === 'topology') say('info', 'Trying the next pool.');
  }
  // 3. Last resort
  if (w.lastResort) {
    const p = M.pools.get(M.poolId(w.lastResort.rtype, w.lastResort.name));
    say('info', `No pool answered, so GTM uses the last-resort pool ${short(w.lastResort.name)}.`, [p.id]);
    const r = poolAnswer(M, p, ld, H, say, path, true); if (r) return finish([{ pool: p, ...r }], false);
  }
  say('end', 'GTM has no answer for this query. The DNS profile decides what happens next: BIND (if enabled) answers from its zones, otherwise the client usually gets an empty answer.' + (w.failRcode ? ` This wide IP is set to return ${w.failRcode.toUpperCase()} instead.` : ''));
  return { steps, path, wideip: w, result: { kind: 'none' } };

  function finish(opts, rotate) {
    const r = opts.length === 1 ? opts[0] : null;
    if (r && r.dns) { say('end', 'The pool hands the query back to DNS: BIND (if enabled) answers, otherwise the unhandled-query action applies.'); return { steps, path, wideip: w, result: { kind: 'dns', pool: r.pool } }; }
    if (r && r.drop) { say('end', 'The query is dropped. The client gets no reply and times out.'); return { steps, path, wideip: w, result: { kind: 'drop', pool: r.pool } }; }
    const ttl = opts.map(o => o.pool.ttl).filter(x => x !== undefined);
    say('end', `Answer${rotate || opts.some(o => o.rotate) ? ' (one of these per query)' : ''}: ${opts.map(o => o.answers.map(a => a.text).join(', ')).join(' | ')}${ttl.length ? `, TTL ${Math.min(...ttl)}s` : ''}.`);
    return { steps, path, wideip: w, result: { kind: 'answer', opts, rotate: rotate || opts.some(o => o.rotate) } };
  }
}
function poolAnswer(M, p, ld, H, say, path, force) {
  if (!p || p.ghost) { say('no', 'The pool is not defined.', p ? [p.id] : []); return null; }
  path.add(p.id);
  const [ok, why] = H.pool(p);
  if (!ok && !force) return null;
  say('info', `Inside pool ${short(p.name)}: preferred ${p.lb}, alternate ${p.alt}, fallback ${p.fb}.`, [p.id]);
  if (p.disabled) { say('no', 'The pool is disabled.', [p.id]); return null; }
  for (const [mode, step] of [[p.lb, 'Preferred'], [p.alt, 'Alternate'], [p.fb, 'Fallback']]) {
    const anyHealth = step === 'Fallback' && !p.verify;
    const avail = p.members.filter(m => anyHealth ? !m.disabled : H.member(m)[0]);
    const r = pickMembers(M, p, mode, avail, ld, say);
    if (r && r.dns) { say('ok', `${step} mode ${mode}: ${LB_NOTE[mode]}.`, [p.id]); return { dns: true }; }
    if (r && r.drop) { say('ok', `${step} mode ${mode}: ${LB_NOTE[mode]}.`, [p.id]); return { drop: true }; }
    if (r) {
      const n = Math.max(1, p.max);
      const answers = r.ip ? [{ text: r.ip, ids: [p.id] }] : r.set.map(m => ({ text: memberLabel(M, m), ids: [m.vsId || m.tid].filter(Boolean), m }));
      say('ok', `${step} mode ${mode}: ${r.note}${anyHealth ? ' Health is not checked here because verify-member-availability is disabled.' : ''}`, answers.flatMap(a => a.ids));
      for (const a of answers) for (const id of a.ids) { path.add(id); const v = M.vss.get(id); if (v) { path.add('server:' + v.server); const s = M.servers.get('server:' + v.server); if (s && s.dc) path.add('dc:' + s.dc); } }
      const rotate = !r.ip && r.set.length > n;
      if (n > 1 && r.set.length > 1) say('info', `The pool returns up to ${n} records per answer.`);
      for (const a of answers) if (a.m && a.m.target !== undefined && M.names.has(a.m.target)) say('info', `${a.m.target} is itself a wide IP here, so the resolver asks BIG-IP DNS again for it.`, M.names.get(a.m.target).map(x => x.id));
      return { answers, rotate };
    }
    const skip = p.members.filter(m => !avail.includes(m));
    say('no', `${step} mode ${mode}: no answer${mode === 'none' ? ' (mode is none)' : ''}.${skip.length && !['fallback-ip', 'return-to-dns', 'drop-packet', 'none'].includes(mode) ? ' Unavailable: ' + skip.map(m => `${memberLabel(M, m)} (${H.member(m)[1]})`).join('; ') + '.' : ''}`, [p.id]);
  }
  return null;
}
function pickMembers(M, p, mode, avail, ld, say) {
  switch (mode) {
    case 'return-to-dns': return { dns: true };
    case 'drop-packet': return { drop: true };
    case 'none': return null;
    case 'fallback-ip': return p.fbIp ? { ip: p.fbIp, note: `returns the fallback IP ${p.fbIp}. It is not health checked.` } : null;
  }
  if (!avail.length) return null;
  switch (mode) {
    case 'global-availability': return { set: [avail[0]], note: `${memberLabel(M, avail[0])} is the first available member in order.` };
    case 'round-robin': return { set: avail, note: avail.length > 1 ? `rotates between ${avail.map(m => memberLabel(M, m)).join(', ')}.` : `${memberLabel(M, avail[0])} is the only available member.` };
    case 'ratio': { const l = avail.filter(m => m.ratio > 0); return l.length ? { set: l, note: `spreads queries ${l.map(m => `${memberLabel(M, m)} ${m.ratio}`).join(' : ')}.` } : null; }
    case 'static-persistence': return { set: avail, note: 'a hash of the client DNS address picks one of these members and keeps it.' };
    case 'topology': {
      if (p.rtype !== 'a' && p.rtype !== 'aaaa') return null;
      const sc = avail.map(m => ({ m, ...topoScore(M, ld, memberCand(M, p, m)) }));
      for (const x of sc) say(x.score > 0 ? 'ok' : 'no', `Topology: ${memberLabel(M, x.m)} scores ${x.score}${x.rec ? ` (record ${x.rec.name})` : ' (no record matches)'}.`, [x.m.vsId, ...(x.rec ? [x.rec.id] : [])]);
      const best = Math.max(0, ...sc.map(x => x.score)); if (best <= 0) return null;
      const set = sc.filter(x => x.score === best).map(x => x.m);
      return { set, note: set.length > 1 ? `${set.map(m => memberLabel(M, m)).join(' and ')} tie with score ${best}.` : `${memberLabel(M, set[0])} has the best score (${best}).` };
    }
    default: return { set: avail, note: `${mode} picks by live metrics, which this page cannot see. One of: ${avail.map(m => memberLabel(M, m)).join(', ')}. If metrics are missing, BIG-IP moves on to the alternate mode.` };
  }
}

/* ---------- 5. JSON export ---------- */
function exportModel(M) {
  const red = s => String(s).replace(/((?:password|secret|passphrase)\s+)\S+/gi, '$1<redacted>');
  const pick = (x, keys) => Object.fromEntries(keys.filter(k => x[k] !== undefined && x[k] !== '').map(k => [k, x[k]]));
  const live = mp => [...mp.values()].filter(x => !x.ghost);
  return {
    generator: 'F5 Toolkit GTM viewer', note: 'Read in the browser; nothing was sent anywhere.',
    wideIps: live(M.wideips).map(w => ({ ...pick(w, ['name', 'rtype', 'aliases', 'lb', 'persist', 'persistTtl', 'rules', 'disabled']), lastResort: w.lastResort, pools: w.pools.map(r => pick(r, ['name', 'rtype', 'order', 'ratio'])) })),
    pools: live(M.pools).map(p => ({ ...pick(p, ['name', 'rtype', 'lb', 'alt', 'fb', 'fbIp', 'ttl', 'max', 'verify', 'monitor', 'disabled']), members: p.members.map(m => pick(m, ['server', 'vs', 'target', 'order', 'ratio', 'disabled'])) })),
    servers: live(M.servers).map(s => ({ ...pick(s, ['name', 'dc', 'product', 'addresses', 'monitor', 'disabled', 'discovery']), virtualServers: s.vs.map(id => M.vss.get(id)).filter(v => !v.ghost).map(v => pick(v, ['name', 'dest', 'monitor', 'disabled'])) })),
    datacenters: live(M.dcs).map(d => pick(d, ['name', 'location', 'disabled'])),
    monitors: [...M.monitors.values()].map(m => ({ ...pick(m, ['name', 'type', 'parent', 'interval', 'timeout', 'dest']), send: m.send ? red(m.send) : undefined, recv: m.recv || undefined })),
    topology: M.topo.map(r => pick(r, ['name', 'order', 'score'])), regions: [...M.regions.values()].map(g => pick(g, ['name', 'members'])),
    issues: M.issues.map(i => ({ severity: i.sev, title: i.title, detail: i.detail, fix: i.fix || undefined, objects: i.ids })),
  };
}
