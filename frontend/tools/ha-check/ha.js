/* ---------- 2. HA pair check ----------
 * Two units' configs side by side: what has to match (versions, device trust, device group and
 * traffic groups, floating self IPs, VLANs, routes, the synced configuration) and what has to
 * differ (host names, local self IPs, management addresses), plus the addresses HA itself uses:
 * config sync, failover and mirroring must be self IPs of their own unit, with port lockdown
 * that lets sync (TCP 4353) and failover (UDP 1026) through.
 */
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const bare = n => String(n || '').replace(/^\/[^/]+\//, '');
const RANK = { error: 0, warn: 1, info: 2 };
const AREAS = [['ha', 'Failover and sync'], ['net', 'Network'], ['sync', 'Synced configuration']];
// Objects config sync copies between the units; the rest of bigip_base.conf belongs to each unit.
const SYNCED = /^(ltm |gtm |apm |asm |security |pem |ilx |sys application |sys file |sys folder|auth partition|cm traffic-group)/;
const norm = es => JSON.stringify(es);

function readUnit(text, label) {
  const { objects, warnings } = parseConfig(text || '');
  const U = { label, text, objects, warnings, version: (/^#TMSH-VERSION:\s*(\S+)/m.exec(text || '') || [])[1] || '', hostname: '', devices: new Map(), groups: new Map(), tgs: new Map(), vlans: new Map(), selfs: [], routes: new Map(), mgmt: '', synced: new Map() };
  for (const o of objects) {
    const k = o.kind, es = o.entries, name = canon(o.name);
    if (k === 'sys global-settings') U.hostname = val(es, 'hostname');
    else if (k === 'cm device') {
      const uni = sub(es, 'unicast-address').map(e => val(e.block || [], 'ip') || val(e.block || [], 'effective-ip')).filter(Boolean);
      U.devices.set(name, { name, self: val(es, 'self-device') === 'true', hostname: val(es, 'hostname'), sync: val(es, 'configsync-ip'), unicast: uni, mirror: val(es, 'mirror-ip'), mirror2: val(es, 'mirror-secondary-ip'), mgmt: val(es, 'management-ip'), version: val(es, 'version') });
    } else if (k === 'cm device-group') U.groups.set(name, { name, type: val(es, 'type'), devices: sub(es, 'devices').filter(e => e.key).map(e => canon(e.key)), autoSync: val(es, 'auto-sync') === 'enabled', netFailover: val(es, 'network-failover') !== 'disabled' });
    else if (k === 'cm traffic-group') U.tgs.set(name, { name, order: words(sub(es, 'ha-order')).map(canon), mac: val(es, 'mac'), autoFailback: val(es, 'auto-failback-enabled') === 'true', haGroup: val(es, 'ha-group') });
    else if (k === 'net vlan') U.vlans.set(name, { name, tag: val(es, 'tag'), mtu: val(es, 'mtu') || '1500', ifs: sub(es, 'interfaces').filter(e => e.key).map(e => e.key) });
    else if (k === 'net self') {
      const a = val(es, 'address'), tg = val(es, 'traffic-group') || '/Common/traffic-group-local-only', as = ent(es, 'allow-service');
      U.selfs.push({ name, address: a, ip: a.split('/')[0], len: +(a.split('/')[1] || 32), vlan: canon(val(es, 'vlan')), tg, floating: !/local-only/.test(tg), allow: !as ? 'none' : as.block ? words(as.block) : as.vals });
    } else if (k === 'net route') U.routes.set(name, { name, network: val(es, 'network') || 'default', gw: val(es, 'gw') || val(es, 'pool') || val(es, 'interface') });
    else if (k === 'sys management-ip') U.mgmt = o.name.split('/')[0];
    if (SYNCED.test(k) && o.name) U.synced.set(`${k} ${name}`, norm(es));
  }
  U.me = [...U.devices.values()].find(d => d.self) || [...U.devices.values()].find(d => d.hostname && d.hostname === U.hostname) || null;
  if (!U.hostname && U.me) U.hostname = U.me.hostname;
  return U;
}
// Does port lockdown let this service through? "default" includes TCP 4353 and UDP 1026.
const allows = (s, svc) => { const l = (Array.isArray(s.allow) ? s.allow : [s.allow]).join(' '); return /\b(all|default)\b/.test(l) || new RegExp(`\\b${svc}\\b`).test(l); };
const net = (ip, len) => { const p = LTM.parseIp(ip); return p ? (p.v >> BigInt(p.bits - len)).toString() + '/' + len : ''; };

function checkPair(textA, textB) {
  const A = readUnit(textA, 'Unit A'), B = readUnit(textB, 'Unit B'), out = [], add = (area, sev, title, detail = '', fix = '') => out.push({ area, sev, title, detail, fix });
  const R = { A, B, findings: out, rows: [] };
  if (!A.objects.length || !B.objects.length) { R.empty = true; return R; }
  const nameOf = U => U.hostname || (U.me && bare(U.me.name)) || U.label;
  for (const U of [A, B]) for (const w of U.warnings) add('ha', 'error', `${nameOf(U)}: line ${w.line} could not be read`, w.msg);
  // Identity
  if (A.version && B.version && A.version !== B.version) add('ha', 'error', `The units run different versions: ${A.version} and ${B.version}`, 'Config sync between different versions is not supported. During an upgrade this is expected for a while; otherwise upgrade the older unit.');
  if (A.hostname && A.hostname === B.hostname) add('ha', 'error', `Both units are called ${A.hostname}`, 'Each unit needs its own host name and device name, or device trust cannot tell them apart.', 'Are these two exports of the same unit? Load the other unit\'s config as Unit B.');
  if (A.mgmt && A.mgmt === B.mgmt) add('net', 'error', `Both units have management address ${A.mgmt}`, 'Two units with one management address conflict on the management network.');
  // Device trust and the HA addresses
  for (const [U, O] of [[A, B], [B, A]]) {
    const who = nameOf(U);
    if (!U.devices.size) { add('ha', 'warn', `${who}: no cm device objects`, 'Add the output of tmsh list cm (or the whole bigip_base.conf) to check device trust and the HA addresses.'); continue; }
    if (O.me && !U.devices.has(O.me.name)) add('ha', 'error', `${who} does not know ${bare(O.me.name)}`, 'The other unit is not in its device trust, so they cannot sync or fail over to each other.', 'Add the peer to the trust domain (Device Management > Device Trust), from either unit.');
    if (!U.me) { add('ha', 'info', `${who}: cannot tell which cm device is this unit`, 'No cm device has self-device true or this host name.'); continue; }
    const me = U.me, selfIps = new Set(U.selfs.filter(s => !s.floating).map(s => s.ip)), selfOf = ip => U.selfs.find(s => s.ip === ip);
    if (!me.sync || me.sync === 'none') add('ha', 'error', `${who} has no config sync address`, '', 'Set it to a self IP of this unit on the HA VLAN (Device Management > Devices > ConfigSync).');
    else if (!selfIps.has(me.sync)) add('ha', 'error', `${who}: config sync address ${me.sync} is not a self IP of this unit`, U.selfs.some(s => s.ip === me.sync) ? 'It is a floating self IP, which moves on failover.' : 'No local self IP has this address.', 'Use a non-floating self IP on the HA VLAN.');
    else if (!allows(selfOf(me.sync), 'tcp:4353')) add('ha', 'error', `${who}: port lockdown on ${bare(selfOf(me.sync).name)} blocks config sync`, `Allow-service is "${[].concat(selfOf(me.sync).allow).join(' ')}"; config sync needs TCP 4353.`, 'Set allow-service default on that self IP, or add tcp:4353.');
    if (me.unicast.length) {
      for (const ip of me.unicast) {
        if (ip === 'management-ip' || ip === U.mgmt) continue;
        if (!selfIps.has(ip)) add('ha', 'error', `${who}: failover address ${ip} is not a self IP of this unit`, '', 'Use a non-floating self IP.');
        else if (!allows(selfOf(ip), 'udp:1026')) add('ha', 'error', `${who}: port lockdown on ${bare(selfOf(ip).name)} blocks network failover`, 'Network failover needs UDP 1026.', 'Set allow-service default, or add udp:1026.');
      }
      if (me.unicast.length === 1) add('ha', 'info', `${who} has one failover address`, 'If that network fails, each unit thinks the other is down and both go active.', 'Add the management address as a second failover address.');
    }
    if (me.mirror && me.mirror !== 'any6' && me.mirror !== 'none' && !selfIps.has(me.mirror)) add('ha', 'warn', `${who}: mirroring address ${me.mirror} is not a self IP of this unit`, '');
  }
  if (A.me && B.me && A.me.name === B.me.name) add('ha', 'error', `Both configs say they are ${bare(A.me.name)}`, 'Load the other unit\'s config as Unit B.');
  // Device group
  const sf = U => [...U.groups.values()].filter(g => g.type === 'sync-failover');
  const gA = sf(A), gB = sf(B);
  if (A.devices.size && B.devices.size) {
    if (!gA.length && !gB.length) add('ha', 'error', 'No sync-failover device group', 'Without one the units do not sync or fail over as a pair.', 'Create a sync-failover device group with both devices.');
    for (const g of gA) {
      const h = gB.find(x => x.name === g.name);
      if (!h) { add('ha', 'error', `Device group ${bare(g.name)} is only on ${nameOf(A)}`, ''); continue; }
      const da = [...g.devices].sort().join(', '), db = [...h.devices].sort().join(', ');
      if (da !== db) add('ha', 'error', `Device group ${bare(g.name)} has different members`, `${nameOf(A)}: ${g.devices.map(bare).join(', ')}. ${nameOf(B)}: ${h.devices.map(bare).join(', ')}.`);
      for (const [x, U] of [[g, A], [h, B]]) if (A.me && B.me && !(x.devices.includes(A.me.name) && x.devices.includes(B.me.name))) add('ha', 'error', `Device group ${bare(g.name)} does not hold both units on ${nameOf(U)}`, `It lists ${x.devices.map(bare).join(', ') || 'no devices'}.`);
      if (!g.netFailover) add('ha', 'info', `Device group ${bare(g.name)} has network failover off`, 'That is right only for appliances joined by a failover cable.');
    }
    for (const g of gB) if (!gA.some(x => x.name === g.name)) add('ha', 'error', `Device group ${bare(g.name)} is only on ${nameOf(B)}`, '');
  }
  // Traffic groups
  const tgs = new Set([...A.tgs.keys(), ...B.tgs.keys()].filter(t => !/local-only/.test(t)));
  for (const t of tgs) {
    const a = A.tgs.get(t), b = B.tgs.get(t);
    if (!a || !b) { if (A.tgs.size && B.tgs.size) add('ha', 'error', `Traffic group ${bare(t)} is only on ${a ? nameOf(A) : nameOf(B)}`, ''); continue; }
    if (a.order.join() !== b.order.join()) add('ha', 'warn', `Traffic group ${bare(t)} has a different failover order`, `${nameOf(A)}: ${a.order.map(bare).join(', ') || 'none'}. ${nameOf(B)}: ${b.order.map(bare).join(', ') || 'none'}. The units are probably not in sync.`);
    if (!a.mac || a.mac === 'none') add('ha', 'info', `Traffic group ${bare(t)} has no MAC masquerade address`, 'After a failover, neighbours keep sending to the old MAC address until their ARP entries are updated.', 'Set a locally administered MAC address on the traffic group.');
  }
  // Network
  const vlans = new Set([...A.vlans.keys(), ...B.vlans.keys()]);
  for (const v of vlans) {
    const a = A.vlans.get(v), b = B.vlans.get(v);
    if (!a || !b) { add('net', 'error', `VLAN ${bare(v)} is only on ${a ? nameOf(A) : nameOf(B)}`, 'Synced objects (virtual servers, floating self IPs) that use it fail to load on the other unit, and the sync fails.', 'Create the VLAN on both units.'); continue; }
    if ((a.tag || '') !== (b.tag || '')) add('net', 'error', `VLAN ${bare(v)} has tag ${a.tag || 'none'} on ${nameOf(A)} and ${b.tag || 'none'} on ${nameOf(B)}`, 'After a failover the active unit is on a different network segment.');
    if (a.mtu !== b.mtu) add('net', 'warn', `VLAN ${bare(v)} has MTU ${a.mtu} and ${b.mtu}`, '');
  }
  const fl = U => new Map(U.selfs.filter(s => s.floating).map(s => [s.name, s]));
  const fa = fl(A), fb = fl(B);
  for (const n of new Set([...fa.keys(), ...fb.keys()])) {
    const a = fa.get(n), b = fb.get(n);
    if (!a || !b) { add('net', 'error', `Floating self IP ${bare(n)} is only on ${a ? nameOf(A) : nameOf(B)}`, `${(a || b).address} on VLAN ${bare((a || b).vlan)}. After a failover the address does not move to the other unit.`, 'Sync the units, or create it on the other unit.'); continue; }
    if (a.address !== b.address || a.vlan !== b.vlan || a.tg !== b.tg) add('net', 'error', `Floating self IP ${bare(n)} differs`, `${nameOf(A)}: ${a.address} on ${bare(a.vlan)} in ${bare(a.tg)}. ${nameOf(B)}: ${b.address} on ${bare(b.vlan)} in ${bare(b.tg)}.`);
  }
  const local = U => U.selfs.filter(s => !s.floating);
  for (const a of local(A)) {
    const same = local(B).find(b => b.ip === a.ip);
    if (same) add('net', 'error', `Both units use ${a.ip} as a local self IP`, `${bare(a.name)} on ${nameOf(A)} and ${bare(same.name)} on ${nameOf(B)}. The two units fight over the address.`, 'Give each unit its own local self IP.');
  }
  for (const v of vlans) {
    if (!A.vlans.has(v) || !B.vlans.has(v)) continue;
    const la = local(A).filter(s => s.vlan === v), lb = local(B).filter(s => s.vlan === v), fv = [...fa.values()].filter(s => s.vlan === v);
    if (la.length && lb.length && !la.some(a => lb.some(b => net(a.ip, a.len) === net(b.ip, b.len)))) add('net', 'error', `The local self IPs on VLAN ${bare(v)} are in different subnets`, `${la.map(s => s.address).join(', ')} and ${lb.map(s => s.address).join(', ')}.`);
    if (la.length !== lb.length && (la.length === 0 || lb.length === 0)) add('net', 'warn', `VLAN ${bare(v)} has a local self IP on ${la.length ? nameOf(A) : nameOf(B)} only`, '');
    for (const f of fv) if (la.length && !la.some(a => net(a.ip, a.len) === net(f.ip, f.len))) add('net', 'warn', `Floating self IP ${bare(f.name)} is not in the subnet of the local self IPs on VLAN ${bare(v)}`, '');
  }
  const rs = new Set([...A.routes.keys(), ...B.routes.keys()]);
  for (const n of rs) {
    const a = A.routes.get(n), b = B.routes.get(n);
    if (!a || !b) add('net', 'warn', `Route ${bare(n)} is only on ${a ? nameOf(A) : nameOf(B)}`, `${(a || b).network} via ${(a || b).gw}. Traffic that needs it fails after a failover.`, 'Add it to the other unit.');
    else if (a.network !== b.network || a.gw !== b.gw) add('net', 'warn', `Route ${bare(n)} differs`, `${nameOf(A)}: ${a.network} via ${a.gw}. ${nameOf(B)}: ${b.network} via ${b.gw}.`);
  }
  // Synced configuration
  const keys = new Set([...A.synced.keys(), ...B.synced.keys()]), onlyA = [], onlyB = [], diff = [];
  for (const k of keys) { const a = A.synced.get(k), b = B.synced.get(k); if (a === undefined) onlyB.push(k); else if (b === undefined) onlyA.push(k); else if (a !== b) diff.push(k); }
  R.sync = { onlyA, onlyB, diff, same: keys.size - onlyA.length - onlyB.length - diff.length };
  const n = onlyA.length + onlyB.length + diff.length, auto = gA.some(g => g.autoSync);
  if (n) add('sync', auto ? 'warn' : 'error', `The synced configuration differs: ${plural(n, 'object')}`, `${onlyA.length} only on ${nameOf(A)}, ${onlyB.length} only on ${nameOf(B)}, ${diff.length} changed.${auto ? ' Auto sync is on, so these may be changes made since the exports were taken.' : ' After a failover the other unit serves the older configuration.'}`, 'Sync the device group from the unit with the right configuration.');
  else if (keys.size) add('sync', 'info', `The synced configuration matches (${plural(keys.size, 'object')})`, '');
  out.sort((a, b) => AREAS.findIndex(x => x[0] === a.area) - AREAS.findIndex(x => x[0] === b.area) || RANK[a.sev] - RANK[b.sev]);
  // Side-by-side rows
  const row = (what, a, b, must) => R.rows.push({ what, a: a || '', b: b || '', must, ok: must === 'same' ? (a || '') === (b || '') : must === 'differ' ? !a || !b || a !== b : true });
  row('Host name', A.hostname, B.hostname, 'differ'); row('Version', A.version, B.version, 'same'); row('Management address', A.mgmt, B.mgmt, 'differ');
  row('Config sync address', A.me && A.me.sync, B.me && B.me.sync, 'differ'); row('Failover addresses', A.me && A.me.unicast.join(', '), B.me && B.me.unicast.join(', '), 'differ'); row('Mirroring address', A.me && A.me.mirror, B.me && B.me.mirror, 'differ');
  row('Device groups', [...A.groups.keys()].map(bare).sort().join(', '), [...B.groups.keys()].map(bare).sort().join(', '), 'same');
  row('Traffic groups', [...A.tgs.keys()].map(bare).sort().join(', '), [...B.tgs.keys()].map(bare).sort().join(', '), 'same');
  for (const v of [...vlans].sort()) row(`VLAN ${bare(v)}`, A.vlans.has(v) ? `tag ${A.vlans.get(v).tag || '-'}, ${local(A).filter(s => s.vlan === v).map(s => s.address).join(' ') || 'no local self IP'}` : 'missing', B.vlans.has(v) ? `tag ${B.vlans.get(v).tag || '-'}, ${local(B).filter(s => s.vlan === v).map(s => s.address).join(' ') || 'no local self IP'}` : 'missing', 'info');
  row('Floating self IPs', [...fa.values()].map(s => s.address).sort().join(', '), [...fb.values()].map(s => s.address).sort().join(', '), 'same');
  row('Synced objects', String(A.synced.size), String(B.synced.size), 'same');
  R.names = [nameOf(A), nameOf(B)];
  return R;
}
function haMarkdown(R) {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' };
  return `# HA pair check\n\n${R.names[0]} and ${R.names[1]}\n\n| | ${R.names[0]} | ${R.names[1]} |\n|---|---|---|\n${R.rows.map(r => `| ${r.what} | ${r.a} | ${r.b} |`).join('\n')}\n`
    + AREAS.map(([k, l]) => { const f = R.findings.filter(x => x.area === k); return f.length ? `\n## ${l}\n\n${f.map(x => `- **${sev[x.sev]}**: ${x.title}${x.detail ? `\n  ${x.detail}` : ''}${x.fix ? `\n  Fix: ${x.fix}` : ''}`).join('\n')}\n` : ''; }).join('');
}
