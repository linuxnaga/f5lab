/* ---------- 2. AS3 declarations ----------
 * Reads an AS3 declaration (the AS3 wrapper or a bare ADC), lists what it would create, and writes
 * the tmsh configuration those objects become, so the LTM checks, health report and path tracer
 * read AS3 like bigip.conf. Checks that only AS3 has come on top: use pointers to nothing,
 * services that share an address and port, HTTPS services without TLS, and references to objects
 * that must already exist on the BIG-IP.
 */
const abare = n => String(n || '').replace(/^\/[^/]+\//, '');
const aplural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const ARANK = { error: 0, warn: 1, info: 2 };
const SERVICE = /^Service_(HTTP|HTTPS|TCP|UDP|L4|SCTP|Generic|Forwarding)$/;
const KNOWN = new Set(['Tenant', 'Application', 'Pool', 'Monitor', 'TLS_Server', 'TLS_Client', 'Certificate', 'iRule', 'SNAT_Pool', 'Persist', 'HTTP_Profile', 'TCP_Profile', 'UDP_Profile', 'Endpoint_Policy', 'Data_Group', 'CA_Bundle', 'Multiplex_Profile', 'Firewall_Policy', 'Firewall_Rule_List', 'Firewall_Address_List', 'Firewall_Port_List']);
const DEFAULT_PORT = { Service_HTTP: 80, Service_HTTPS: 443 };
const BUILTIN_MONITOR = /^(http|https|tcp|udp|icmp|gateway_icmp|tcp_half_open|dns|smtp|ldap|mysql|mssql|postgresql|radius|sip|http2|none)$/;

function readAs3(text) {
  let j;
  try { j = JSON.parse(String(text || '')); } catch (e) { return { error: `This is not valid JSON: ${e.message}` }; }
  const adc = j && j.class === 'AS3' ? j.declaration : j && j.class === 'ADC' ? j : j && j.declaration && j.declaration.class === 'ADC' ? j.declaration : null;
  if (!adc || typeof adc !== 'object') return { error: 'This JSON is not an AS3 declaration: it has no "class": "ADC".' };
  const R = { action: j.class === 'AS3' ? j.action || 'deploy' : 'deploy', schema: adc.schemaVersion || '', id: adc.id || '', label: adc.label || '', tenants: [], objects: [], findings: [], unsupported: new Map() };
  for (const [tn, t] of Object.entries(adc)) {
    if (!t || typeof t !== 'object' || t.class !== 'Tenant') continue;
    const T = { name: tn, apps: [] }; R.tenants.push(T);
    for (const [an, a] of Object.entries(t)) {
      if (!a || typeof a !== 'object' || a.class !== 'Application') continue;
      const A = { name: an, template: a.template || '', objects: [] }; T.apps.push(A);
      for (const [on, o] of Object.entries(a)) {
        if (!o || typeof o !== 'object' || !o.class) continue;
        const ob = { tenant: tn, app: an, name: on, cls: o.class, o, path: `/${tn}/${an}/${on}` };
        A.objects.push(ob); R.objects.push(ob);
        if (!SERVICE.test(o.class) && !KNOWN.has(o.class)) R.unsupported.set(o.class, (R.unsupported.get(o.class) || 0) + 1);
      }
    }
  }
  return R;
}

// A pointer: "name" or { use: "name" or "/T/A/name" } is in the declaration; { bigip: "/Common/x" } already exists.
function resolveRef(R, ob, ref) {
  if (ref === undefined || ref === null || ref === '') return null;
  if (typeof ref === 'object' && ref.bigip) return { bigip: ref.bigip };
  const n = typeof ref === 'string' ? ref : ref.use;
  if (!n) return null;
  const parts = n.split('/').filter(Boolean);
  const hit = n.startsWith('/') ? R.objects.find(x => x.path === '/' + parts.join('/'))
    : R.objects.find(x => x.tenant === ob.tenant && x.app === ob.app && x.name === n) || R.objects.find(x => x.tenant === 'Common' && x.app === 'Shared' && x.name === n);
  return hit ? { ob: hit } : { missing: n };
}

const tq = s => `"${String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\r/g, '\\r').replace(/\n/g, '\\n')}"`;
function as3ToTmsh(R) {
  const out = [], issues = [], add = (sev, title, detail = '', fix = '', where = '') => issues.push({ sev, title, detail, fix, where });
  const refName = (ob, ref, what) => {
    const r = resolveRef(R, ob, ref); if (!r) return '';
    if (r.bigip) return r.bigip;
    if (r.missing) { add('error', `${ob.path}: ${what} "${r.missing}" is not in the declaration`, 'AS3 rejects the whole declaration when a pointer leads nowhere.', 'Fix the name, or point to an existing object with { "bigip": "/Common/…" }.', ob.path); return ''; }
    return r.ob.path;
  };
  const bigips = new Set();
  const noteBigip = (ob, ref) => { if (ref && typeof ref === 'object' && ref.bigip) bigips.add(ref.bigip); };
  const listen = new Map();
  out.push(`#TMSH-VERSION: 17.1.0\n# Written by the F5 Toolkit from an AS3 declaration${R.id ? ` (${R.id})` : ''}: what AS3 would create.`);
  for (const T of R.tenants) out.push(`auth partition ${T.name} { }`);
  for (const ob of R.objects) {
    const o = ob.o, c = ob.cls, P = ob.path, part = `/${ob.tenant}`;
    for (const v of Object.values(o)) { if (v && typeof v === 'object') { noteBigip(ob, v); if (Array.isArray(v)) v.forEach(x => noteBigip(ob, x)); } }
    if (c === 'Monitor') {
      const type = o.monitorType || 'http', send = o.send !== undefined ? `\n    send ${tq(o.send)}` : '', recv = o.receive !== undefined ? `\n    recv ${tq(o.receive)}` : '';
      out.push(`ltm monitor ${type} ${P} {\n    defaults-from /Common/${type}\n    interval ${o.interval ?? 5}\n    timeout ${o.timeout ?? 16}${send}${recv}\n}`);
    } else if (c === 'Pool') {
      const mons = (o.monitors || []).map(m => typeof m === 'string' ? (BUILTIN_MONITOR.test(m) ? `/Common/${m}` : refName(ob, m, 'monitor')) : refName(ob, m, 'monitor')).filter(Boolean);
      const mem = [];
      for (const m of o.members || []) for (const ip of m.serverAddresses || []) {
        const node = m.shareNodes ? `/Common/${ip}` : `${part}/${ip}`;
        mem.push(`        ${node}:${m.servicePort ?? 80} {\n            address ${ip}${m.priorityGroup ? `\n            priority-group ${m.priorityGroup}` : ''}${m.ratio ? `\n            ratio ${m.ratio}` : ''}${m.connectionLimit ? `\n            connection-limit ${m.connectionLimit}` : ''}${m.adminState === 'disable' || m.enable === false ? '\n            session user-disabled' : ''}\n        }`);
      }
      if (!mem.length && !(o.members || []).some(m => m.addressDiscovery && m.addressDiscovery !== 'static')) add('warn', `${P}: the pool has no members`, 'Every connection to a virtual server using it is reset.', 'Add members.', P);
      if ((o.members || []).some(m => m.addressDiscovery && m.addressDiscovery !== 'static')) add('info', `${P}: members come from ${[...new Set(o.members.map(m => m.addressDiscovery))].join(', ')} discovery`, 'They are found at run time, so the checks here do not see them.', '', P);
      out.push(`ltm pool ${P} {\n    load-balancing-mode ${o.loadBalancingMode || 'round-robin'}\n    members {\n${mem.join('\n')}\n    }\n    min-active-members ${o.minimumMembersActive ?? 0}${mons.length ? `\n    monitor ${(o.minimumMonitors && o.minimumMonitors !== 'all' && mons.length > 1 ? `min ${o.minimumMonitors} of { ${mons.join(' ')} }` : mons.join(' and '))}` : ''}${o.slowRampTime !== undefined ? `\n    slow-ramp-time ${o.slowRampTime}` : ''}\n}`);
    } else if (c === 'Certificate') {
      out.push(`sys file ssl-cert ${P} {\n    certificate-key-size 2048\n}`);
      if (o.certificate && !/BEGIN CERTIFICATE/.test(String(o.certificate.base64 || o.certificate.url ? '' : o.certificate))) add('info', `${P}: the certificate is a reference or URL`, 'Its expiry cannot be read here.', '', P);
    } else if (c === 'TLS_Server' || c === 'TLS_Client') {
      const certs = (o.certificates || []).map(x => refName(ob, x.certificate, 'certificate')).filter(Boolean);
      const client = c === 'TLS_Server', opts = [];
      if (o.tls1_0Enabled === false) opts.push('no-tlsv1'); if (o.tls1_1Enabled === false) opts.push('no-tlsv1.1'); if (o.tls1_3Enabled === false) opts.push('no-tlsv1.3');
      out.push(`ltm profile ${client ? 'client-ssl' : 'server-ssl'} ${P} {\n    defaults-from /Common/${client ? 'clientssl' : 'serverssl'}${certs.length ? `\n    cert-key-chain {\n${certs.map((cp, i) => `        c${i} {\n            cert ${cp}\n            key ${cp}\n        }`).join('\n')}\n    }` : ''}${o.ciphers ? `\n    ciphers ${o.ciphers}` : ''}${opts.length ? `\n    options { dont-insert-empty-fragments ${opts.join(' ')} }` : ''}\n}`);
      if (client && !certs.length) add('error', `${P}: TLS_Server has no certificate`, 'Clients cannot complete the handshake.', 'Add certificates: [{ "certificate": "…" }].', P);
    } else if (c === 'iRule') {
      const code = typeof o.iRule === 'string' ? o.iRule : o.iRule && o.iRule.base64 ? (() => { try { return atob(o.iRule.base64); } catch { return ''; } })() : '';
      if (!code) add('info', `${P}: the iRule text is a URL or reference`, 'It cannot be checked here.', '', P);
      out.push(`ltm rule ${P} {\n${code || '# (iRule text not in the declaration)'}\n}`);
    } else if (c === 'SNAT_Pool') out.push(`ltm snatpool ${P} {\n    members {\n${(o.snatAddresses || []).map(a => `        ${part}/${a}`).join('\n')}\n    }\n}`);
    else if (c === 'HTTP_Profile') out.push(`ltm profile http ${P} {\n    defaults-from /Common/http${o.xForwardedFor ? '\n    insert-xforwarded-for enabled' : ''}\n}`);
    else if (c === 'TCP_Profile') out.push(`ltm profile tcp ${P} {\n    defaults-from /Common/tcp\n}`);
    else if (c === 'Persist') out.push(`ltm persistence ${o.persistenceMethod === 'cookie' ? 'cookie' : o.persistenceMethod === 'source-address' ? 'source-addr' : 'universal'} ${P} {\n    defaults-from /Common/${o.persistenceMethod === 'source-address' ? 'source_addr' : o.persistenceMethod === 'cookie' ? 'cookie' : 'universal'}\n}`);
  }
  // Services last, so their pointers resolve against everything above.
  for (const ob of R.objects.filter(x => SERVICE.test(x.cls))) {
    const o = ob.o, c = ob.cls, P = ob.path, part = `/${ob.tenant}`, port = o.virtualPort ?? DEFAULT_PORT[c] ?? 0;
    const addrs = (o.virtualAddresses || []).map(a => Array.isArray(a) ? a[0] : typeof a === 'object' && a ? (a.use || a.bigip || '') : a).filter(Boolean);
    if (!addrs.length) add('error', `${P}: the service has no virtual address`, '', '', P);
    const pool = o.pool !== undefined ? refName(ob, o.pool, 'pool') : '';
    const prof = [], rules = (o.iRules || []).map(r => refName(ob, r, 'iRule')).filter(Boolean);
    const L4 = c === 'Service_UDP' ? 'udp' : c === 'Service_SCTP' ? 'sctp' : c === 'Service_L4' || c === 'Service_Forwarding' ? 'fastl4' : 'tcp';
    prof.push(o.profileTCP ? refName(ob, o.profileTCP, 'TCP profile') || `/Common/${L4}` : L4 === 'fastl4' ? '/Common/fastL4' : `/Common/${L4}`);
    if (c === 'Service_HTTP' || c === 'Service_HTTPS') prof.push(o.profileHTTP && o.profileHTTP !== 'basic' ? refName(ob, o.profileHTTP, 'HTTP profile') || '/Common/http' : '/Common/http');
    if (c === 'Service_HTTPS' && !o.serverTLS) add('error', `${P}: Service_HTTPS needs serverTLS`, 'AS3 rejects an HTTPS service without a TLS_Server to end the client\'s TLS.', 'Add "serverTLS": { "use": "…" }, or use Service_TCP to pass TLS through.', P);
    const ctls = o.serverTLS ? refName(ob, o.serverTLS, 'TLS_Server') : '', stls = o.clientTLS ? refName(ob, o.clientTLS, 'TLS_Client') : '';
    const persist = (o.persistenceMethods || []).map(p => typeof p === 'string' ? `/Common/${p === 'source-address' ? 'source_addr' : p}` : refName(ob, p, 'persistence profile')).filter(Boolean);
    const snat = o.snat === 'none' ? 'none' : o.snat && typeof o.snat === 'object' ? refName(ob, o.snat, 'SNAT pool') : 'automap';
    const policy = o.policyEndpoint ? [].concat(o.policyEndpoint).map(p => refName(ob, p, 'policy')).filter(Boolean) : [];
    const vlans = (o.allowVlans || []).map(v => typeof v === 'object' ? v.bigip || v.use : v).filter(Boolean);
    addrs.forEach((ad, i) => {
      const k = `${ad}:${port}:${L4 === 'udp' ? 'udp' : 'tcp'}`;
      if (listen.has(k)) add('error', `${P} and ${listen.get(k)} both listen on ${ad}:${port}`, 'AS3 refuses two virtual servers on the same address and port.', '', P);
      else listen.set(k, P);
      const name = addrs.length > 1 ? `${P}-${i}` : P, isNet = /\//.test(ad), ip = ad.replace(/\/\d+$/, '');
      out.push(`ltm virtual ${name} {\n    destination ${part}/${ip}${/:/.test(ip) ? '.' : ':'}${port}\n    ip-protocol ${L4 === 'udp' ? 'udp' : L4 === 'sctp' ? 'sctp' : c === 'Service_Forwarding' || o.layer4 === 'any' ? 'any' : 'tcp'}\n    mask ${isNet ? (ad.endsWith('/0') ? 'any' : 'any') : '255.255.255.255'}${pool ? `\n    pool ${pool}` : ''}\n    profiles {\n${[...prof, ...(ctls ? [ctls] : []), ...(stls ? [stls] : [])].map(p => `        ${p} {${p === ctls ? '\n            context clientside\n        ' : p === stls ? '\n            context serverside\n        ' : ' '}}`).join('\n')}\n    }${persist.length ? `\n    persist {\n${persist.map((p, k2) => `        ${p} {${k2 ? ' ' : '\n            default yes\n        '}}`).join('\n')}\n    }` : ''}${policy.length ? `\n    policies {\n${policy.map(p => `        ${p} { }`).join('\n')}\n    }` : ''}${rules.length ? `\n    rules {\n${rules.map(r => `        ${r}`).join('\n')}\n    }` : ''}\n    source-address-translation {\n        ${snat === 'none' ? 'type none' : snat === 'automap' ? 'type automap' : `pool ${snat}\n        type snat`}\n    }${vlans.length ? `\n    vlans {\n${vlans.map(v => `        ${v}`).join('\n')}\n    }\n    vlans-enabled` : ''}${c === 'Service_Forwarding' ? '\n    ip-forward' : ''}${o.translateServerAddress === false ? '\n    translate-address disabled' : ''}${o.translateServerPort === false ? '\n    translate-port disabled' : ''}${o.enable === false ? '\n    disabled' : ''}\n}`);
      // Service_HTTPS listens on port 80 too, sending clients to HTTPS (redirect80, on by default).
      if (c === 'Service_HTTPS' && o.redirect80 !== false) {
        const k80 = `${ad}:80:tcp`; if (listen.has(k80)) add('error', `${P}: its port 80 redirect clashes with ${listen.get(k80)}`, 'redirect80 (on by default) makes a virtual server on port 80 at the same address.', 'Set "redirect80": false on one of them.', P); else listen.set(k80, `${P} (redirect80)`);
        out.push(`ltm virtual ${name}-Redirect- {\n    destination ${part}/${ip}${/:/.test(ip) ? '.' : ':'}80\n    ip-protocol tcp\n    mask 255.255.255.255\n    profiles {\n        /Common/http { }\n        /Common/tcp { }\n    }\n    rules {\n        /Common/_sys_https_redirect\n    }\n    source-address-translation {\n        type automap\n    }\n}`);
      }
    });
  }
  for (const [cls, n] of R.unsupported) add('info', `${aplural(n, `${cls} object`)} not read here`, 'They are listed, but this page does not turn them into tmsh or check them.', '');
  if (bigips.size) add('info', `${aplural(bigips.size, 'object')} must already exist on the BIG-IP`, [...bigips].sort().join(', ') + '. Pointers with "bigip" are not checked here; AS3 fails if one is missing.', '');
  return { text: out.join('\n') + '\n', issues };
}

function checkAs3(text, opts = {}) {
  const R = readAs3(text);
  if (R.error) return R;
  const C = as3ToTmsh(R), M = LTM.buildModel(C.text, opts);
  // LTM findings on what AS3 would create, without those that only say the tmsh is partial
  // (objects in /Common it points to, certificate files) or repeat an AS3 finding.
  const skip = /which is not in this config|not in any pool|is not used$|No default route|No virtual servers|listen on the same address|parses HTTP on port 443 without a client SSL profile/;
  const ltm = M.issues.filter(i => !skip.test(i.title)).map(i => ({ sev: i.sev, title: i.title, detail: i.detail || '', fix: i.fix || '', where: 'LTM checks' }));
  const findings = [...C.issues, ...ltm].sort((a, b) => ARANK[a.sev] - ARANK[b.sev]);
  return { R, tmsh: C.text, M, findings, counts: { tenants: R.tenants.length, apps: R.tenants.reduce((n, t) => n + t.apps.length, 0), objects: R.objects.length, services: R.objects.filter(o => SERVICE.test(o.cls)).length } };
}
function as3Markdown(X) {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' };
  return `# AS3 declaration${X.R.id ? `: ${X.R.id}` : ''}\n\n${aplural(X.counts.tenants, 'tenant')}, ${aplural(X.counts.apps, 'application')}, ${aplural(X.counts.objects, 'object')} (${aplural(X.counts.services, 'service')}). Action: ${X.R.action}.\n\n`
    + X.R.tenants.map(t => `## ${t.name}\n\n${t.apps.map(a => `- **${a.name}**: ${a.objects.map(o => `${o.name} (${o.cls})`).join(', ')}`).join('\n')}`).join('\n\n')
    + `\n\n## Findings\n\n${X.findings.map(f => `- **${sev[f.sev]}**: ${f.title}${f.detail ? `\n  ${f.detail}` : ''}${f.fix ? `\n  Fix: ${f.fix}` : ''}`).join('\n') || 'None.'}\n`;
}

/* ---------- 3. Compared with a running config ----------
 * What the next deployment of this declaration would do to a BIG-IP, from that BIG-IP's config:
 * create what is missing, remove what is in the declared tenants but not declared (AS3 owns a
 * tenant whole), and set back whatever differs, including changes made by hand. Objects are compared
 * by what they do (address, pool, profiles, members, monitor timings, iRule code), not by every line,
 * because a running config also lists the defaults AS3 does not write.
 */
function fingerprint(M, x, kind) {
  const list = a => [...a].sort().join(', ');
  const profs = names => list(names.map(n => /^\/Common\//.test(n) ? `${M.profType(n) || abare(n)} (built-in)` : n));
  if (kind === 'vs') return {
    Destination: `${x.ip}:${x.port}`, Pool: x.pool || '(none)', Profiles: profs(x.profiles.map(p => p.name)), iRules: x.rules.join(', ') || '(none)',
    Policies: list(x.policies) || '(none)', SNAT: x.snat.type === 'snat' ? `pool ${x.snat.pool}` : x.snat.type || 'none', Persistence: x.persist.join(', ') || '(none)',
    VLANs: x.vlanMode === 'all' ? 'all' : `${x.vlanMode}: ${list(x.vlans)}`, State: x.disabled ? 'disabled' : 'enabled',
  };
  if (kind === 'pool') return {
    Members: list(x.members.map(m => `${m.ip || abare(m.node)}:${m.port}${m.pg ? ` pg ${m.pg}` : ''}${m.ratio !== 1 ? ` ratio ${m.ratio}` : ''}${m.disabled ? ' disabled' : ''}`)) || '(none)',
    Monitor: list(x.monitor) || '(none)', 'Load balancing': x.lb || 'round-robin', 'Min active members': String(x.minActive || 0),
  };
  if (kind === 'monitor') return { Type: x.type, Interval: String(Number.isFinite(x.interval) ? x.interval : 5), Timeout: String(Number.isFinite(x.timeout) ? x.timeout : 16), Send: x.send || '', Receive: x.recv || '' };
  if (kind === 'profile') return { Type: x.ptype, Parent: x.parent || '', Ciphers: M.pval(x.name, 'ciphers') || '(parent)', Options: M.pval(x.name, 'options') || '(parent)' };
  if (kind === 'rule') return { Code: String(x.raw || '').split('\n').map(l => l.trim()).filter(Boolean).join('\n') };
  if (kind === 'snatpool') return { Addresses: list(x.members) };
  if (kind === 'persist') return { Type: x.ptype, Parent: x.parent || '' };
  return {};
}
const COMPARED = [['vs', 'vss', 'Virtual server'], ['pool', 'pools', 'Pool'], ['monitor', 'monitors', 'Monitor'], ['profile', 'profiles', 'Profile'], ['rule', 'rules', 'iRule'], ['snatpool', 'snatpools', 'SNAT pool'], ['persist', 'persists', 'Persistence profile']];
function compareAs3(X, runningText, opts = {}) {
  if (X.error) return { error: X.error };
  const B = LTM.buildModel(String(runningText || ''), opts), A = X.M, tenants = X.R.tenants.map(t => t.name);
  if (!B.ltmCount) return { error: 'The running config has no LTM objects to compare with.' };
  const inScope = n => tenants.some(t => n.startsWith(`/${t}/`));
  const rows = [];
  for (const [kind, map, label] of COMPARED) {
    const a = new Map([...A[map].values()].filter(x => !x.ghost && !x.builtin && inScope(x.name)).map(x => [x.name, x]));
    const b = new Map([...B[map].values()].filter(x => !x.ghost && !x.builtin && inScope(x.name)).map(x => [x.name, x]));
    for (const [n, x] of a) {
      const y = b.get(n);
      if (!y) { rows.push({ name: n, kind: label, status: 'create', fields: [] }); continue; }
      const fa = fingerprint(A, x, kind), fb = fingerprint(B, y, kind);
      const fields = Object.keys(fa).filter(k => (fa[k] ?? '') !== (fb[k] ?? '')).map(k => ({ field: k, as3: fa[k], box: fb[k] ?? '' }));
      rows.push({ name: n, kind: label, status: fields.length ? 'change' : 'same', fields });
    }
    for (const [n] of b) if (!a.has(n)) rows.push({ name: n, kind: label, status: 'remove', fields: [] });
  }
  const order = { change: 0, remove: 1, create: 2, same: 3 };
  rows.sort((p, q) => order[p.status] - order[q.status] || p.name.localeCompare(q.name));
  const count = s => rows.filter(r => r.status === s).length;
  const present = tenants.filter(t => [...B.objects].some(o => (o.name || '').startsWith(`/${t}/`)) || B.objects.some(o => o.kind === 'auth partition' && o.name === t));
  return { rows, tenants, present, counts: { change: count('change'), remove: count('remove'), create: count('create'), same: count('same') }, B };
}
function compareMarkdown(C, name) {
  const W = { change: 'Set back to the declaration', remove: 'Removed', create: 'Created', same: 'Unchanged' };
  return `# AS3 declaration compared with ${name || 'a running config'}\n\nTenants: ${C.tenants.join(', ')}. ${C.counts.create} created, ${C.counts.change} set back, ${C.counts.remove} removed, ${C.counts.same} unchanged.\n\n`
    + ['change', 'remove', 'create'].map(s => { const l = C.rows.filter(r => r.status === s); return l.length ? `## ${W[s]}\n\n${l.map(r => `- ${r.kind} ${r.name}${r.fields.map(f => `\n  - ${f.field}: on the BIG-IP "${f.box}", declared "${f.as3}"`).join('')}`).join('\n')}\n` : ''; }).join('\n');
}
