/* ---------- 2. tmsh to AS3 ----------
 * Reads the LTM model (the LTM viewer's buildModel) and writes an AS3 declaration. Objects that
 * AS3 can describe become AS3 classes; anything in /Common that it cannot describe is kept as a
 * {bigip: path} reference to the object already on the box. Every decision goes into the report.
 */
const { BUILTIN_MON, BUILTIN_PROFILE, words } = LTM;
const bare = n => String(n || '').replace(/^\/[^/]+\/(?:[^/]+\.app\/)?/, '');
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const RESERVED = new Set(['class', 'label', 'remark', 'schemaVersion', 'id', 'constants', 'controls', 'template', 'enable', 'defaultRouteDomain', 'optimisticLockKey', 'updateMode']);
const PERSIST_MAP = { cookie: 'cookie', 'source-addr': 'source-address', 'dest-addr': 'destination-address', ssl: 'tls-session-id', msrdp: 'msrdp', sip: 'sip-info', universal: 'universal', hash: 'hash' };
const MON_TYPES = new Set(['http', 'https', 'tcp', 'udp', 'icmp', 'tcp-half-open', 'dns', 'http2']);
const MON_BUILTIN_STR = { '/Common/http': 'http', '/Common/https': 'https', '/Common/tcp': 'tcp', '/Common/udp': 'udp', '/Common/icmp': 'icmp', '/Common/tcp_half_open': 'tcp-half-open' };
const POLICY_OPS = { equals: ['equals', 'does-not-equal'], 'starts-with': ['starts-with', 'does-not-start-with'], 'ends-with': ['ends-with', 'does-not-end-with'], contains: ['contains', 'does-not-contain'] };
const partOfName = n => (/^\/([^/]+)\//.exec(n) || [0, 'Common'])[1];
const unescapeTmsh = s => String(s || '').replace(/\\r/g, '\r').replace(/\\n/g, '\n').replace(/\\t/g, '\t');

function convertAs3(M, opts = {}) {
  const o = { tenant: 'Converted', perVs: true, schema: '3.50.0', unused: false, id: 'converted-from-bigip-conf', ...opts };
  const notes = [], tenants = {}, placed = new Map(), names = new Map();
  const note = (kind, id, title, detail = '') => notes.push({ kind, id, title, detail });
  const live = mp => [...mp.values()].filter(x => !x.ghost);
  const clean = s => { let n = String(s).replace(/^.*\//, '').replace(/[^A-Za-z0-9_-]/g, '_'); if (!/^[A-Za-z]/.test(n)) n = 'x_' + n; if (RESERVED.has(n)) n += '_1'; return n.slice(0, 190); };
  const tenantOf = name => { const p = partOfName(name); return p === 'Common' ? clean(o.tenant || 'Converted') : clean(p); };
  const app = (t, a) => { tenants[t] = tenants[t] || { class: 'Tenant' }; tenants[t][a] = tenants[t][a] || { class: 'Application' }; return tenants[t][a]; };
  // Pick a unique AS3 name for a source object inside its application.
  const nameIn = (t, a, id, base) => {
    const k = `${t}/${a}`; if (!names.has(k)) names.set(k, new Map());
    const used = names.get(k); for (const [n, src] of used) if (src === id) return n;
    let n = clean(base), i = 2; while (used.has(n)) n = clean(base) + '_' + i++;
    used.set(n, id); return n;
  };
  const path = p => `/${p.t}/${p.a}/${p.n}`;
  const refFrom = (p, t, a) => p.t === t && p.a === a ? p.n : path(p);
  const use = (p, t, a) => ({ use: refFrom(p, t, a) });

  /* 1. Which services to write, and where each one goes. */
  const vss = live(M.vss).sort((a, b) => a.name.localeCompare(b.name)), svc = new Map(), absorbed = new Set();
  for (const v of vss) {
    if (v.types.has('http') && v.types.has('client-ssl') && v.port === 443) {
      const r = vss.find(x => x !== v && x.ip === v.ip && x.rd === v.rd && x.port === 80 && !x.pool && !x.policies.length && x.rules.length === 1 && x.rules[0] === '/Common/_sys_https_redirect');
      if (r) { absorbed.add(r.id); svc.set(v.id, { redirect: r }); }
    }
  }
  for (const v of vss) {
    if (absorbed.has(v.id)) continue;
    const t = tenantOf(v.name), a = t === 'Common' || !o.perVs ? (t === 'Common' ? 'Shared' : 'App') : clean(bare(v.name).replace(/^.*\//, ''));
    svc.set(v.id, { ...(svc.get(v.id) || {}), t, a });
  }
  // Who uses what: dependent objects go in the user's application, or in Shared when several applications use them.
  const users = new Map(), addUser = (id, ta) => { (users.get(id) || users.set(id, new Set()).get(id)).add(ta); };
  const ruleOf = id => M.rules.get(id), polOf = id => M.policies.get(id);
  for (const v of vss) {
    const s = svc.get(v.id); if (!s || !s.t) continue; const ta = `${s.t}/${s.a}`;
    const visit = (id, seen = new Set()) => {
      if (seen.has(id)) return; seen.add(id); addUser(id, ta);
      const x = M.all.get(id); if (!x || x.ghost) return;
      if (x.t === 'pool') { for (const m of x.monitor) visit('mon:' + m, seen); for (const m of x.members) for (const mm of m.monitor.list) visit('mon:' + mm, seen); }
      if (x.t === 'rule' && !x.builtin) { for (const p of x.an.pools) visit('pool:' + p, seen); for (const d of x.an.dgs) visit('dg:' + d, seen); for (const sp of x.an.snats) visit('snat:' + sp, seen); }
      if (x.t === 'policy') for (const r of x.rules) for (const ac of r.acts) if (ac.pool) visit('pool:' + ac.pool, seen);
      if (x.t === 'monitor' && x.parent) visit('mon:' + x.parent, seen);
    };
    if (v.pool) visit('pool:' + v.pool);
    for (const r of v.rules) visit('rule:' + r); for (const p of v.policies) visit('policy:' + p);
    for (const p of v.profiles) visit('prof:' + p.name);
    for (const p of [...v.persist, v.fallbackPersist].filter(Boolean)) visit('persist:' + p);
    if (v.snat.pool) visit('snat:' + v.snat.pool);
  }
  if (o.unused) for (const p of live(M.pools)) if (!users.has(p.id)) { const t = tenantOf(p.name); addUser(p.id, `${t}/Shared`); for (const m of p.monitor) addUser('mon:' + m, `${t}/Shared`); }
  const where = (id, name) => {
    if (placed.has(id)) return placed.get(id);
    const l = [...(users.get(id) || [])], t = l.length ? l[0].split('/')[0] : tenantOf(name), a = l.length === 1 ? l[0].split('/')[1] : 'Shared';
    const p = { t, a, n: nameIn(t, a, id, bare(name)) }; placed.set(id, p); return p;
  };

  /* 2. Monitors */
  const monChain = (mo, key) => { for (let x = mo, i = 0; x && i < 10; x = M.monitors.get('mon:' + x.parent), i++) { const v = val(x.obj ? x.obj.entries : [], key); if (v) return v; } return ''; };
  function monitorRef(name, t, a) {
    if (MON_BUILTIN_STR[name]) return MON_BUILTIN_STR[name];
    const mo = M.monitors.get('mon:' + name);
    if (!mo) { if (partOfName(name) === 'Common') return { bigip: name }; note('skip', 'mon:' + name, `Monitor ${bare(name)} is not in this config`, 'It is left out of the pool.'); return null; }
    if (!MON_TYPES.has(mo.type)) {
      if (partOfName(name) === 'Common') { note('ref', mo.id, `Monitor ${bare(name)} (${mo.type}) is kept as a reference`, 'AS3 output here covers http, https, tcp, udp, icmp, tcp-half-open and dns monitors. The pool points to the existing monitor in /Common.'); return { bigip: name }; }
      note('skip', mo.id, `Monitor ${bare(name)} (${mo.type}) is not converted`, 'Its partition becomes an AS3 tenant, so a reference would break. Add it to the declaration by hand.'); return null;
    }
    const p = where(mo.id, name), A = app(p.t, p.a);
    if (!A[p.n]) {
      const num = k => { const v = monChain(mo, k); return v === '' ? undefined : +v; };
      const dest = monChain(mo, 'destination'), dm = /^(.+)[:.](\d+|\*)$/.exec(dest || '');
      const m = { class: 'Monitor', monitorType: mo.type };
      const iv = num('interval'), to = num('timeout'); if (iv !== undefined) m.interval = iv; if (to !== undefined) m.timeout = to;
      if (/^(http|https|http2|tcp|udp)$/.test(mo.type)) { const s = monChain(mo, 'send'), r = monChain(mo, 'recv'), rd = monChain(mo, 'recv-disable'); if (s) m.send = unescapeTmsh(s); if (r || /^http/.test(mo.type)) m.receive = r; if (rd) m.receiveDown = rd; }
      if (mo.type === 'dns') { m.queryName = monChain(mo, 'qname') || 'localhost'; const qt = monChain(mo, 'qtype'); if (qt === 'aaaa') m.queryType = 'aaaa'; }
      if (dm && dm[1] !== '*') m.targetAddress = dm[1]; if (dm && dm[2] !== '*') m.targetPort = +dm[2];
      if (mo.reverse) m.reverse = true;
      if (monChain(mo, 'up-interval')) m.upInterval = +monChain(mo, 'up-interval');
      if (monChain(mo, 'time-until-up')) m.timeUntilUp = +monChain(mo, 'time-until-up');
      A[p.n] = m;
      note('ok', mo.id, `Monitor ${bare(name)} → ${path(p)}`);
      if (mo.hasPass || monChain(mo, 'username')) note('review', mo.id, `Monitor ${bare(name)} logs in`, 'Set username and passphrase in the AS3 Monitor yourself; passwords are not copied.');
      if (mo.parent && !BUILTIN_MON.has(mo.parent)) note('review', mo.id, `Monitor ${bare(name)} inherits from ${bare(mo.parent)}`, 'Settings from the parent were copied into this monitor. Check that nothing else from the parent is needed.');
      if (mo.manual) note('review', mo.id, `Monitor ${bare(name)} has manual resume on`, 'This is not set in the AS3 monitor.');
    }
    return { use: refFrom(p, t, a) };
  }

  /* 3. Pools */
  function poolRef(name, t, a) {
    const P = M.pools.get('pool:' + name);
    if (!P || P.ghost) { note('skip', 'pool:' + name, `Pool ${bare(name)} is not in this config`, 'Anything that sends to it is written without it.'); return null; }
    const p = where(P.id, name), A = app(p.t, p.a);
    if (!A[p.n]) {
      const out = { class: 'Pool' };
      A[p.n] = out;
      if (P.lb && P.lb !== 'round-robin') out.loadBalancingMode = P.lb;
      const mons = P.monitor.map(m => monitorRef(m, p.t, p.a)).filter(Boolean);
      if (mons.length) out.monitors = mons;
      if (mons.length > 1) out.minimumMonitors = P.monMin || 'all';
      out.minimumMembersActive = P.minActive;
      if (P.slowRamp !== 10) out.slowRampTime = P.slowRamp;
      if (P.sda && P.sda !== 'none') out.serviceDownAction = P.sda;
      if (P.reselect) out.reselectTries = P.reselect;
      const groups = new Map(), named = [];
      for (const m of P.members) {
        const node = M.nodes.get(m.nodeId) || {};
        if (!m.ip) { note('skip', P.id, `Pool ${bare(name)}: member ${m.key} has no address`, node.fqdn ? 'FQDN nodes are not converted. Add addressDiscovery "fqdn" by hand.' : ''); continue; }
        const adm = m.forced || node.forced ? 'offline' : m.disabled || node.disabled ? 'disable' : 'enable';
        const mm = m.monitor.list.map(x => monitorRef(x, p.t, p.a)).filter(Boolean);
        const k = JSON.stringify([m.port, m.ratio, m.pg, m.connLimit, adm, mm]);
        if (!groups.has(k)) { const g = { servicePort: Number.isFinite(m.port) ? m.port : 0, serverAddresses: [], shareNodes: true }; if (m.ratio !== 1) g.ratio = m.ratio; if (m.pg) g.priorityGroup = m.pg; if (m.connLimit) g.connectionLimit = m.connLimit; if (adm !== 'enable') g.adminState = adm; if (mm.length) g.monitors = mm; groups.set(k, g); }
        groups.get(k).serverAddresses.push(m.ip + (/%\d+$/.test(node.address || '') ? '%' + node.address.split('%')[1] : ''));
        if (node.name && bare(node.name) !== m.ip && !node.implicit) named.push(bare(node.name));
      }
      out.members = [...groups.values()];
      note('ok', P.id, `Pool ${bare(name)} → ${path(p)}`);
      if (named.length) note('review', P.id, `Pool ${bare(name)}: node names are not kept`, `AS3 names nodes by address, so ${named.slice(0, 5).join(', ')}${named.length > 5 ? ' and others' : ''} ${named.length === 1 ? 'becomes a plain address' : 'become plain addresses'}. shareNodes is on, so existing nodes in /Common are reused.`);
      if (P.members.some(m => m.monitor.list.length)) note('review', P.id, `Pool ${bare(name)}: some members have their own monitors`, 'They are set on the member groups; check that this matches.');
    }
    return refFrom(p, t, a);
  }

  /* 4. Profiles, TLS, persistence */
  const profRef = (name, t, a, what) => {
    const pr = M.profiles.get('prof:' + name);
    if (partOfName(name) === 'Common') { if (pr && !pr.builtin) note('ref', pr.id, `Profile ${bare(name)} (${what}) is kept as a reference`, 'The service points to the existing profile in /Common.'); return { bigip: name }; }
    note('skip', 'prof:' + name, `Profile ${bare(name)} (${what}) is not converted`, 'It is in a partition that becomes an AS3 tenant, so a reference would break. Add an AS3 profile by hand.'); return null;
  };
  function httpProfile(name, t, a) {
    const pr = M.profiles.get('prof:' + name);
    if (!pr || pr.builtin) return name === '/Common/http' ? undefined : { bigip: name };
    const p = where(pr.id, name), A = app(p.t, p.a);
    if (!A[p.n]) {
      const h = { class: 'HTTP_Profile', xForwardedFor: M.pval(name, 'insert-xforwarded-for') === 'enabled' };
      const fh = M.pval(name, 'fallback-host'); if (fh) h.fallbackRedirect = fh;
      const pt = M.pval(name, 'proxy-type'); if (pt && pt !== 'reverse') h.proxyType = pt;
      A[p.n] = h; note('ok', pr.id, `HTTP profile ${bare(name)} → ${path(p)}`);
      const other = (pr.es || []).map(e => e.key).filter(k => k && !/^(defaults-from|app-service|insert-xforwarded-for|fallback-host|proxy-type|description)$/.test(k));
      if (other.length) note('review', pr.id, `HTTP profile ${bare(name)}: some settings are not copied`, `Not copied: ${other.join(', ')}. Add them to the HTTP_Profile if they matter.`);
    }
    return use(p, t, a);
  }
  function chainOf(pr) { for (let x = pr, i = 0; x && i < 10; x = M.profiles.get('prof:' + x.parent), i++) { const c = sub(x.es || [], 'cert-key-chain').filter(e => e.key); if (c.length) return { c, from: x }; if (val(x.es || [], 'cert')) return { c: [{ key: 'cert', block: [{ key: 'cert', vals: [val(x.es, 'cert')] }, { key: 'key', vals: [val(x.es, 'key')] }] }], from: x }; } return null; }
  function tlsServer(name, t, a) {
    const pr = M.profiles.get('prof:' + name);
    if (!pr || pr.builtin) return { bigip: name };
    const p = where(pr.id, name), A = app(p.t, p.a);
    if (!A[p.n]) {
      const ch = chainOf(pr), certs = [];
      if (!ch) note('review', pr.id, `Client SSL profile ${bare(name)} has no certificate in this config`, 'Add certificates to the TLS_Server.');
      for (const e of (ch ? ch.c : [])) {
        const cert = val(e.block, 'cert'), key = val(e.block, 'key'), chain = val(e.block, 'chain');
        if (!cert || cert === 'none') continue;
        const cp = { t: p.t, a: p.a, n: nameIn(p.t, p.a, 'cert:' + cert + '|' + key, bare(cert).replace(/\.crt$/, '') + '_cert') };
        if (!A[cp.n]) { const c = { class: 'Certificate', certificate: { bigip: canon(cert) }, privateKey: { bigip: canon(key) } }; if (chain && chain !== 'none') c.chainCA = { bigip: canon(chain) }; A[cp.n] = c; }
        certs.push({ certificate: cp.n });
        if (val(e.block, 'passphrase')) note('review', pr.id, `Client SSL profile ${bare(name)}: key ${bare(key)} has a passphrase`, 'Add the passphrase to the AS3 Certificate; it is not copied.');
        if (/\/default\.(crt|key)$/.test(cert)) note('review', pr.id, `Client SSL profile ${bare(name)} uses default.crt`, 'Replace it with the site certificate.');
      }
      const s = { class: 'TLS_Server', certificates: certs };
      const ci = M.pval(name, 'ciphers'); if (ci && ci !== 'DEFAULT') s.ciphers = ci;
      const opt = words(sub(pr.es, 'options')).concat(words(sub(pr.es, 'tm-options')));
      if (opt.includes('no-tlsv1')) s.tls1_0Enabled = false; if (opt.includes('no-tlsv1.1')) s.tls1_1Enabled = false; if (opt.includes('no-tlsv1.3')) s.tls1_3Enabled = false;
      A[p.n] = s; note('ok', pr.id, `Client SSL profile ${bare(name)} → TLS_Server ${path(p)}`);
      if (partOfName(cert0(ch)) !== 'Common' && ch) note('review', pr.id, `Client SSL profile ${bare(name)}: certificates are outside /Common`, 'Certificate references point to existing files; files in a partition that becomes a tenant are removed. Import them into the declaration instead.');
      if (!certs.length && ch) note('review', pr.id, `Client SSL profile ${bare(name)}: no usable certificate`, '');
    }
    return use(p, t, a);
  }
  const cert0 = ch => ch && ch.c[0] ? canon(val(ch.c[0].block, 'cert') || '/Common/x') : '/Common/x';
  function tlsClient(name, t, a) {
    const pr = M.profiles.get('prof:' + name);
    if (!pr || pr.builtin) return { bigip: name };
    const p = where(pr.id, name), A = app(p.t, p.a);
    if (!A[p.n]) {
      const c = { class: 'TLS_Client' }, ci = M.pval(name, 'ciphers'), sn = M.pval(name, 'server-name'), pm = M.pval(name, 'peer-cert-mode');
      if (ci && ci !== 'DEFAULT') c.ciphers = ci; if (sn && sn !== 'none') c.serverName = sn; if (pm === 'require') c.validateCertificate = true;
      A[p.n] = c; note('ok', pr.id, `Server SSL profile ${bare(name)} → TLS_Client ${path(p)}`);
      if (pm === 'require') note('review', pr.id, `Server SSL profile ${bare(name)} checks the server certificate`, 'Set trustCA on the TLS_Client to the CA bundle it should trust.');
    }
    return use(p, t, a);
  }
  function persistRef(name, t, a) {
    const pr = M.persists.get('persist:' + name);
    if (!pr) return null;
    if (pr.builtin) { const m = PERSIST_MAP[pr.ptype]; if (m) return m; note('skip', pr.id, `Persistence ${bare(name)} is not converted`, ''); return null; }
    const method = PERSIST_MAP[pr.ptype];
    if (!method) { if (partOfName(name) === 'Common') { note('ref', pr.id, `Persistence ${bare(name)} (${pr.ptype}) is kept as a reference`, ''); return { bigip: name }; } note('skip', pr.id, `Persistence ${bare(name)} (${pr.ptype}) is not converted`, ''); return null; }
    const p = where(pr.id, name), A = app(p.t, p.a);
    if (!A[p.n]) {
      const pv = k => { for (let x = pr, i = 0; x && i < 10; x = M.persists.get('persist:' + x.parent), i++) { const v = val(x.es || [], k); if (v) return v; } return ''; };
      const out = { class: 'Persist', persistenceMethod: method };
      if (method === 'cookie') { const cm = pv('method'); if (cm && cm !== 'insert') out.cookieMethod = cm; const cn = pv('cookie-name'); if (cn) out.cookieName = cn; }
      const to = pv('timeout'); if (to && /^\d+$/.test(to) && method !== 'cookie') out.duration = +to;
      A[p.n] = out; note('ok', pr.id, `Persistence ${bare(name)} → ${path(p)}`);
      if (method === 'universal' || method === 'hash') note('review', pr.id, `Persistence ${bare(name)} uses an iRule`, 'Point the AS3 Persist at the iRule that sets the key.');
    }
    return use(p, t, a);
  }

  /* 5. iRules, data groups, SNAT pools, policies */
  function dgRef(name, t, a) {
    const d = M.dgroups.get('dg:' + name);
    if (!d) return null;
    const p = where(d.id, name), A = app(p.t, p.a);
    if (!A[p.n]) {
      if (d.where === 'external') { note('skip', d.id, `Data group ${bare(name)} is external`, 'External data groups are not converted; keep the file and reference it by hand.'); return null; }
      const recs = sub(d.obj.entries, 'records').filter(e => e.key).map(e => { const r = { key: e.key }; const v = val(e.block || [], 'data'); if (v) r.value = v; return r; });
      A[p.n] = { class: 'Data_Group', storageType: 'internal', keyDataType: d.type === 'ip' ? 'ip' : d.type === 'integer' ? 'integer' : 'string', records: recs };
      note('ok', d.id, `Data group ${bare(name)} → ${path(p)}`);
    }
    return path(p);
  }
  function snatRef(name, t, a) {
    const s = M.snatpools.get('snat:' + name);
    if (!s || s.ghost) { note('skip', 'snat:' + name, `SNAT pool ${bare(name)} is not in this config`, ''); return null; }
    const p = where(s.id, name), A = app(p.t, p.a);
    if (!A[p.n]) { A[p.n] = { class: 'SNAT_Pool', snatAddresses: s.members }; note('ok', s.id, `SNAT pool ${bare(name)} → ${path(p)}`); }
    return use(p, t, a);
  }
  function ruleRef(name, t, a) {
    const r = M.rules.get('rule:' + name);
    if (!r || r.ghost) { note('skip', 'rule:' + name, `iRule ${bare(name)} is not in this config`, ''); return null; }
    if (r.builtin) return { bigip: name };
    const p = where(r.id, name), A = app(p.t, p.a);
    if (!A[p.n]) {
      A[p.n] = { class: 'iRule', iRule: '' };
      let text = r.raw; const done = [];
      const swap = (word, from, to) => { if (!to || from === to) return; const re = new RegExp(`(\\b${word}\\s+(?:-\\w+\\s+)*"?)(?:/Common/)?${bare(from).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?=["\\s\\]};]|$)`, 'gm'); const before = text; text = text.replace(re, `$1${to}`); if (text !== before) done.push(`${bare(from)} → ${to}`); };
      for (const pn of r.an.pools) swap('pool', pn, poolRef(pn, p.t, p.a) && path(placed.get('pool:' + pn)));
      for (const sn of r.an.snats) swap('snatpool', sn, snatRef(sn, p.t, p.a) && path(placed.get('snat:' + sn)));
      for (const dn of r.an.dgs) { const to = dgRef(dn, p.t, p.a); if (to) { const before = text; text = text.replace(new RegExp(`(\\s"?)(?:/Common/)?${bare(dn).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?=["\\s\\]};]|$)`, 'g'), `$1${to}`); if (text !== before) done.push(`${bare(dn)} → ${to}`); } }
      A[p.n].iRule = text;
      note('ok', r.id, `iRule ${bare(name)} → ${path(p)}`);
      if (done.length) note('review', r.id, `iRule ${bare(name)}: names were rewritten to AS3 paths`, done.join('; ') + '. Check for other names the iRule builds at run time.');
    }
    return use(p, t, a);
  }
  function condition(c) {
    const ops = POLICY_OPS[c.op]; if (!ops) return null;
    const m = { operand: ops[c.neg ? 1 : 0], values: c.values };
    if (c.operand === 'http-uri' && (c.sel === 'path' || !c.sel)) return { type: 'httpUri', event: 'request', path: m };
    if (c.operand === 'http-uri' && c.sel === 'query-string') return { type: 'httpUri', event: 'request', queryString: m };
    if (c.operand === 'http-host') return { type: 'httpHeader', event: 'request', name: 'host', all: m };
    if (c.operand === 'http-header' && c.sel === 'name') { const w = c.text.split(' '), n = w[w.indexOf('name') + 1]; return n ? { type: 'httpHeader', event: 'request', name: n, all: m } : null; }
    return null;
  }
  function policyRef(name, t, a) {
    const P = M.policies.get('policy:' + name);
    if (!P || P.ghost) { note('skip', 'policy:' + name, `Policy ${bare(name)} is not in this config`, ''); return null; }
    if (P.draft) { note('skip', P.id, `Policy ${bare(name)} is a draft`, 'Drafts cannot be attached; publish it first.'); return null; }
    const rules = [], bad = [];
    for (const r of P.rules) {
      const conds = r.conds.map(condition), acts = r.acts.map(x => x.pool ? (q => q && { type: 'forward', event: 'request', select: { pool: { use: q } } })(poolRef(x.pool, t, a) && path(placed.get('pool:' + x.pool))) : x.redirect ? { type: 'httpRedirect', event: 'request', location: x.redirect } : x.reset ? { type: 'drop', event: 'request' } : null);
      if (conds.some(c => !c) || acts.some(x => !x)) { bad.push(r.name); continue; }
      rules.push({ name: clean(r.name), conditions: conds, actions: acts });
    }
    if (bad.length) {
      if (partOfName(name) === 'Common') { note('ref', P.id, `Policy ${bare(name)} is kept as a reference`, `Rules ${bad.join(', ')} use conditions or actions this converter does not write. The service points to the existing policy in /Common.`); return { bigip: name }; }
      note('skip', P.id, `Policy ${bare(name)} is not converted`, `Rules ${bad.join(', ')} use conditions or actions this converter does not write.`); return null;
    }
    const p = where(P.id, name), A = app(p.t, p.a);
    if (!A[p.n]) { A[p.n] = { class: 'Endpoint_Policy', strategy: /^(all|best|first)-match$/.test(P.strategy) ? P.strategy : 'first-match', rules }; note('ok', P.id, `Policy ${bare(name)} → Endpoint_Policy ${path(p)}`); note('review', P.id, `Policy ${bare(name)}: check the rules`, 'Host conditions are written as httpHeader "host" and pool actions as forward/select. Compare them with the original before deploying.'); }
    return use(p, t, a);
  }

  /* 6. Services */
  for (const v of vss) {
    if (absorbed.has(v.id)) { note('ok', v.id, `Virtual server ${bare(v.name)} → redirect80 of the HTTPS service on ${v.ip}`, 'Its only job was _sys_https_redirect, so Service_HTTPS creates it.'); continue; }
    const s = svc.get(v.id), { t, a } = s, T = v.types, has = x => T.has(x);
    if (['reject', 'internal', 'stateless', 'dhcp-relay'].includes(v.type) || v.type === 'performance-http') { note('skip', v.id, `Virtual server ${bare(v.name)} (${v.type}) is not converted`, 'This converter writes standard, performance (layer 4) and forwarding virtual servers.'); continue; }
    if (!v.ipv) { note('skip', v.id, `Virtual server ${bare(v.name)} has no usable address`, ''); continue; }
    const A = app(t, a), n = nameIn(t, a, v.id, bare(v.name));
    const cls = v.type === 'ip-forward' ? 'Service_Forwarding' : v.type === 'l2-forward' ? 'Service_Forwarding' : v.type === 'performance-l4' ? 'Service_L4' : has('http') ? (has('client-ssl') ? 'Service_HTTPS' : 'Service_HTTP') : v.proto === 'udp' || has('udp') ? 'Service_UDP' : has('tcp') || v.proto === 'tcp' ? 'Service_TCP' : 'Service_L4';
    const out = { class: cls };
    A[n] = out;
    if (v.description) out.remark = v.description.replace(/[\x00-\x1f"\\\x7f]/g, '').slice(0, 64);
    out.virtualAddresses = [v.ip + (v.rd ? '%' + v.rd : '') + (v.maskLen < v.ipv.bits ? '/' + v.maskLen : '')];
    out.virtualPort = Number.isFinite(v.port) ? v.port : 0;
    if (v.rd || v.maskLen < v.ipv.bits) note('review', v.id, `Virtual server ${bare(v.name)}: check the address ${out.virtualAddresses[0]}`, 'Route domains and network masks are written in the address; confirm your AS3 version accepts this form.');
    if (cls === 'Service_Forwarding') { out.forwardingType = v.type === 'l2-forward' ? 'l2' : 'ip'; out.layer4 = v.proto === 'any' ? 'any' : v.proto; }
    if (cls === 'Service_L4') out.layer4 = v.proto === 'any' ? 'any' : v.proto;
    if (cls !== 'Service_Forwarding' && v.pool) { const pr = poolRef(v.pool, t, a); if (pr) out.pool = pr; }
    // Persistence: AS3 turns cookie or source-address on unless told otherwise.
    if (cls !== 'Service_Forwarding') {
      const pm = v.persist.map(x => persistRef(x, t, a)).filter(Boolean); out.persistenceMethods = pm;
      if (v.fallbackPersist) { const f = persistRef(v.fallbackPersist, t, a); if (f) out.fallbackPersistenceMethod = f; }
    }
    // Profiles
    const side = (type, ctx) => (v.profiles.find(p => p.type === type && p.ctx === ctx) || v.profiles.find(p => p.type === type && p.ctx === 'all') || v.profiles.find(p => p.type === type) || {}).name;
    if (has('http') && /HTTP/.test(cls)) { const h = httpProfile(T.get('http')[0], t, a); if (h) out.profileHTTP = h; }
    if (has('tcp') && /HTTP|TCP/.test(cls)) {
      const c = side('tcp', 'clientside'), sv = side('tcp', 'serverside');
      if (c && c !== '/Common/tcp') out.profileTCP = { bigip: c };
      if (sv && c && sv !== c) note('review', v.id, `Virtual server ${bare(v.name)} has different client and server TCP profiles`, `AS3 here sets one profileTCP (${bare(c)}); ${bare(sv)} on the server side is not kept.`);
      if (c && c !== '/Common/tcp' && !BUILTIN_PROFILE[bare(c).toLowerCase()]) profRef(c, t, a, 'tcp');
    }
    if (has('udp') && cls === 'Service_UDP') { const u = T.get('udp')[0]; if (u !== '/Common/udp') out.profileUDP = profRef(u, t, a, 'udp') || undefined; }
    if (has('fastl4') && cls === 'Service_L4') { const f = T.get('fastl4')[0]; if (f !== '/Common/fastL4') out.profileL4 = profRef(f, t, a, 'fastL4') || undefined; }
    if (has('one-connect')) { if (/HTTP/.test(cls)) out.profileMultiplex = profRef(T.get('one-connect')[0], t, a, 'oneconnect') || undefined; else note('skip', v.id, `Virtual server ${bare(v.name)}: OneConnect profile not converted`, 'AS3 sets profileMultiplex on HTTP services only.'); }
    if (has('http-compression') && /HTTP/.test(cls)) out.profileHTTPCompression = profRef(T.get('http-compression')[0], t, a, 'compression') || undefined;
    if (has('client-ssl')) out.serverTLS = tlsServer(side('client-ssl', 'clientside'), t, a);
    if (has('server-ssl')) out.clientTLS = tlsClient(side('server-ssl', 'serverside'), t, a);
    const known = new Set(['http', 'tcp', 'udp', 'fastl4', 'one-connect', 'http-compression', 'client-ssl', 'server-ssl']);
    for (const [ty, l] of T) if (!known.has(ty)) note('skip', v.id, `Virtual server ${bare(v.name)}: ${ty} profile ${l.map(short).join(', ')} not converted`, 'Add it to the service by hand.');
    for (const p of v.profiles.filter(p => !p.type)) note('skip', v.id, `Virtual server ${bare(v.name)}: profile ${bare(p.name)} not converted`, 'Its type is unknown here.');
    if (cls === 'Service_HTTPS') { out.redirect80 = !!s.redirect; }
    // iRules and policies
    const rs = v.rules.map(r => ruleRef(r, t, a)).filter(Boolean); if (rs.length) out.iRules = rs;
    const ps = v.policies.map(p => policyRef(p, t, a)).filter(Boolean); if (ps.length) out.policyEndpoint = ps.length === 1 ? ps[0] : ps;
    // Addresses and limits
    out.snat = v.snat.type === 'automap' ? 'auto' : v.snat.type === 'snat' ? (snatRef(v.snat.pool, t, a) || 'none') : v.snat.type === 'none' || !v.snat.type ? 'none' : 'auto';
    if (v.snat.type === 'lsn') note('skip', v.id, `Virtual server ${bare(v.name)}: LSN source translation not converted`, '');
    if (v.vlanMode !== 'all' && v.vlans.length) out[v.vlanMode === 'enabled' ? 'allowVlans' : 'rejectVlans'] = v.vlans.map(x => ({ bigip: x }));
    if (!v.translateAddr) out.translateServerAddress = false; if (!v.translatePort) out.translateServerPort = false;
    if (v.connLimit) out.maxConnections = v.connLimit;
    if (v.src && v.src.len) { out.sourceAddress = v.source; note('review', v.id, `Virtual server ${bare(v.name)} only accepts clients from ${v.source}`, 'Written as sourceAddress; check it on your AS3 version.'); }
    if (v.disabled) out.enable = false;
    if (v.vaddr && (!v.vaddr.arp || v.vaddr.disabled)) note('review', v.id, `Virtual server ${bare(v.name)}: virtual address ${v.ip} has ARP off or is disabled`, 'Add a Service_Address with arpEnabled false if you need this.');
    note('ok', v.id, `Virtual server ${bare(v.name)} → ${cls} /${t}/${a}/${n}`);
  }
  if (M.defaultNodeMon.length) note('review', '', 'The default node monitor is not part of AS3', `${M.defaultNodeMon.map(short).join(', ')} stays as it is on the box.`);
  if (o.unused) for (const p of live(M.pools)) if (!placed.has(p.id)) { const t = tenantOf(p.name); poolRef(p.name, t, 'Shared'); }
  for (const p of live(M.pools)) if (!placed.has(p.id)) note('skip', p.id, `Pool ${bare(p.name)} is not used by a converted virtual server`, o.unused ? '' : 'Turn on "Include unused pools" to write it anyway.');
  if (tenants.Common) for (const a of Object.keys(tenants.Common)) if (a !== 'class' && a !== 'Shared') { tenants.Common.Shared = { ...(tenants.Common.Shared || { class: 'Application' }), ...tenants.Common[a], class: 'Application' }; delete tenants.Common[a]; }
  if (tenants.Common) note('review', '', 'Tenant Common', 'AS3 allows only the Shared application in the Common tenant, so everything for it is in Shared.');
  for (const T of Object.values(tenants)) for (const [k, A] of Object.entries(T)) if (k !== 'class' && A.class === 'Application' && k === 'Shared') A.template = 'shared';

  const errs = (M.issues || []).filter(i => i.sev === 'error' && !/could not be read/.test(i.title));
  if (errs.length) notes.unshift({ kind: 'review', id: '', title: `The LTM viewer finds ${plural(errs.length, 'error')} in this config`, detail: errs.slice(0, 4).map(i => i.title).join('; ') + (errs.length > 4 ? '; and more' : '') + '. A declaration made from it carries the same problems; fix them first.' });
  for (const w of M.warnings || []) notes.unshift({ kind: 'skip', id: '', title: `Line ${w.line} could not be read`, detail: w.msg + '. Objects there may be missing from the declaration.' });
  const decl = { class: 'AS3', action: 'deploy', persist: true, declaration: { class: 'ADC', schemaVersion: o.schema, id: o.id, label: 'Converted from bigip.conf', remark: 'Generated by the F5 Toolkit AS3 converter', ...tenants } };
  const count = k => notes.filter(x => x.kind === k).length;
  return { decl, notes, stats: { services: notes.filter(x => x.kind === 'ok' && /^Virtual server/.test(x.title)).length, ok: count('ok'), ref: count('ref'), review: count('review'), skip: count('skip'), tenants: Object.keys(tenants) } };
}
