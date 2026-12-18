/* ---------- 2. Health report ----------
 * Runs the toolkit's analyzers on one config (and any WAF policies) and puts their findings in
 * one list: LTM, network, firewall, GTM, SSL, iRules and WAF. Where two analyzers report the same problem, the more
 * specific one keeps it (certificates and ciphers in SSL, iRule code in iRules).
 */
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const bare = n => String(n || '').replace(/^\/[^/]+\//, '');
const AREAS = [['live', 'Live state'], ['ltm', 'LTM'], ['net', 'Network'], ['afm', 'Firewall (AFM)'], ['gtm', 'GTM (DNS)'], ['ssl', 'Certificates and SSL'], ['irule', 'iRules'], ['waf', 'WAF policies']];
const TOOL_NAME = { live: 'Health report', ltm: 'LTM viewer', net: 'Network view', afm: 'Firewall viewer', gtm: 'GTM viewer', ssl: 'SSL report', irule: 'iRule analyzer', waf: 'WAF policy' };
const RANK = { error: 0, warn: 1, info: 2 };
// LTM issues that the SSL report or iRule analyzer cover in more detail.
// SSL report findings about a virtual server that the LTM area already reports.
const SSL_DUPLICATE = /parses HTTP on port 443/;
const OWNED_ELSEWHERE = /^(Certificate |iRule )|^Profile \S+ (allows weak ciphers|still accepts TLS 1\.0|uses the built-in default\.crt|uses certificate )|uses iRule \S+, which needs /;

function healthReport(configText, policies = [], opts = {}) {
  const now = opts.now || Date.now(), text = String(configText || '');
  const out = { meta: {}, areas: {}, all: [], totals: { error: 0, warn: 0, info: 0 } };
  const area = (key, present, inventory, findings) => {
    findings.sort((a, b) => RANK[a.sev] - RANK[b.sev]);
    out.areas[key] = { present, inventory, findings, counts: { error: findings.filter(f => f.sev === 'error').length, warn: findings.filter(f => f.sev === 'warn').length, info: findings.filter(f => f.sev === 'info').length } };
    for (const f of findings) { out.all.push({ ...f, area: key }); out.totals[f.sev]++; }
  };
  out.meta.version = (/^#TMSH-VERSION:\s*(\S+)/m.exec(text) || [])[1] || '';
  out.meta.hostname = (/^sys global-settings\s*\{[\s\S]*?^\s+hostname\s+(\S+)/m.exec(text) || [])[1] || '';
  // LTM and the network
  const M = text.trim() ? LTM.buildModel(text, { now }) : null, live = mp => M ? [...mp.values()].filter(x => !x.ghost && !x.builtin).length : 0;
  const ltmOn = !!M && (M.ltmCount > 0 || M.netCount > 0);
  // The network view checks self IPs, routes and VLANs (route domains too), so it keeps those findings.
  const N = /^net (vlan|self|route|trunk|route-domain) /m.test(text) ? NET.buildNet(text, { now }) : null, netOn = !!N && N.netCount > 0;
  const netOwned = i => netOn && i.ids.length > 0 && i.ids.every(id => /^(self|route|vlan|trunk):/.test(id));
  area('ltm', ltmOn, ltmOn ? [['Virtual servers', live(M.vss)], ['Pools', live(M.pools)], ['Nodes', live(M.nodes)], ['Monitors', live(M.monitors)], ['Profiles', live(M.profiles)], ['Policies', live(M.policies)], ['Self IPs', M.selfs.size], ['Routes', M.routes.size]].filter(x => x[1]) : [],
    ltmOn ? M.issues.filter(i => !OWNED_ELSEWHERE.test(i.title) && !netOwned(i)).map(i => ({ sev: i.sev, title: i.title, detail: i.detail, fix: i.fix, jump: (id => id ? { tool: 'ltm', focus: { id, label: bare(M.all.get(id).name) } } : { tool: 'ltm' })(i.ids.find(id => M.all.has(id))) })) : []);
  area('net', netOn, netOn ? [['VLANs', N.vlans.size], ['Self IPs', N.selfs.length], ['Floating', N.selfs.filter(s => s.floating).length], ['Routes', N.routes.length], ['Trunks', N.trunks.size], ['Route domains', N.rds.size]].filter(x => x[1]) : [],
    netOn ? N.findings.map(f => ({ sev: f.sev, title: f.title, detail: f.detail, fix: f.fix, jump: f.ids[0] ? { tool: 'net', focus: { id: f.ids[0], label: f.title } } : { tool: 'net' } })) : []);
  // Firewall (AFM)
  const W = /^security firewall |fw-(enforced|staged)-policy/m.test(text) ? AFM.buildFw(text, { now }) : null, afmOn = !!W && (W.fwCount > 0 || W.contexts.length > 0);
  area('afm', afmOn, afmOn ? [['Policies', W.policies.size], ['Rules', [...W.policies.values()].reduce((n, p) => n + p.flat.length, 0)], ['Enforced in', W.contexts.filter(c => c.stage === 'enforced').length], ['Staged in', W.contexts.filter(c => c.stage === 'staged').length], ['Address lists', W.addrLists.size]].filter(x => x[1]) : [],
    afmOn ? W.findings.map(f => ({ sev: f.sev, title: f.title, detail: f.detail, fix: f.fix, jump: f.ids[0] ? { tool: 'afm', focus: { id: f.ids[0], label: f.title } } : { tool: 'afm' } })) : []);
  // GTM
  const G = /^gtm /m.test(text) ? GTM.buildModel(text) : null, glive = mp => [...mp.values()].filter(x => !x.ghost).length;
  area('gtm', !!G && G.gtmCount > 0, G ? [['Wide IPs', glive(G.wideips)], ['Pools', glive(G.pools)], ['Servers', glive(G.servers)], ['Data centers', glive(G.dcs)]].filter(x => x[1]) : [],
    G ? G.issues.map(i => ({ sev: i.sev, title: i.title, detail: i.detail, fix: i.fix, jump: (id => id ? { tool: 'gtm', focus: { id, label: bare(G.all.get(id).name) } } : { tool: 'gtm' })(i.ids.find(id => G.all.has(id))) })) : []);
  // Certificates and SSL
  const S = M ? SSL.sslReport(M, now) : { certs: [], profiles: [], findings: [] }, realCerts = S.certs.filter(c => !c.missing);
  const soon = realCerts.filter(c => c.days >= 0 && c.days < 30).length, expired = realCerts.filter(c => c.days < 0).length;
  area('ssl', realCerts.length > 0 || S.profiles.some(p => !p.builtin), [['Certificates', realCerts.length], ['Expired', expired], ['Expiring in 30 days', soon], ['Client SSL profiles', S.profiles.filter(p => p.client && !p.builtin).length], ['Server SSL profiles', S.profiles.filter(p => !p.client && !p.builtin).length]].filter(x => x[1]),
    S.findings.filter(f => !(ltmOn && SSL_DUPLICATE.test(f.title))).map(f => ({ sev: f.sev, title: f.title, detail: f.detail, fix: f.fix, jump: (id => !id ? { tool: 'ssl' } : id.startsWith('vs:') ? { tool: 'ltm', focus: { id, label: bare(id.slice(3)) } } : { tool: 'ssl', focus: { id, label: bare(id.replace(/^\w+:/, '')) } })(f.ids[0]) })));
  // iRules
  const R = /^(ltm|gtm) rule\s/m.test(text) ? IRULE.readRules(text, { now }) : { rules: [] };
  area('irule', R.rules.length > 0, [['iRules', R.rules.length], ['Used by no virtual server', R.rules.filter(r => r.users && !r.users.length).length]].filter(x => x[1]),
    R.rules.flatMap(r => r.findings.map(f => ({ sev: f.sev, title: `iRule ${bare(r.name)}: ${f.title}`, detail: `${f.detail}${f.detail ? ' ' : ''}(line ${f.line + r.offset})`, fix: f.fix, jump: { tool: 'irule', focus: { rule: r.name, label: 'iRule ' + bare(r.name) } } }))));
  // WAF policies
  const wf = [], winv = [];
  for (const p of policies) {
    const P = WAF.readPolicy(p.text);
    if (P.error || P.empty) { wf.push({ sev: 'info', title: `${p.name} could not be read as a WAF policy`, detail: P.error || 'It is empty.', fix: '', jump: { tool: 'waf' } }); continue; }
    winv.push([P.name, `${P.mode || 'mode from template'}`]);
    for (const f of WAF.checks(P)) wf.push({ sev: f.sev, title: `Policy ${bare(P.name)}: ${f.title}`, detail: f.detail, fix: f.fix, jump: { tool: 'waf' } });
  }
  area('waf', policies.length > 0, winv, wf);
  // Live state: what tmsh show output (pasted, or from a qkview) says is down right now.
  const L = opts.state ? readState(opts.state) : null, lf = [];
  if (L && L.count) {
    const d = L.down, poolsHit = new Map();
    for (const v of d.vss) lf.push({ sev: 'error', title: `Virtual server ${stateBare(v.name)} is ${/disabled/i.test(v.state) ? 'disabled' : v.avail.toLowerCase()}`, detail: v.reason || '', fix: '', jump: M && M.vss.has('vs:' + v.name) ? { tool: 'ltm', focus: { id: 'vs:' + v.name, label: stateBare(v.name) } } : { tool: 'path' } });
    for (const p of d.pools) lf.push({ sev: 'error', title: `Pool ${stateBare(p.name)} is ${p.avail.toLowerCase()}`, detail: p.reason || '', fix: '', jump: { tool: 'ltm' } });
    for (const m of d.members) poolsHit.set(m.pool, [...(poolsHit.get(m.pool) || []), m]);
    for (const [p, l] of poolsHit) {
      const all = [...L.members.values()].filter(x => x.pool === p), pd = d.pools.some(x => stateBare(x.name) === p);
      if (!pd) lf.push({ sev: l.length === all.length ? 'error' : 'warn', title: `Pool ${p}: ${l.length} of ${all.length} member${all.length === 1 ? '' : 's'} down`, detail: l.map(m => `${m.name}${m.reason ? ` (${m.reason})` : ''}`).join('; '), fix: '', jump: { tool: 'ltm' } });
    }
    for (const n of d.nodes) lf.push({ sev: 'warn', title: `Node ${stateBare(n.name)} is ${n.avail.toLowerCase()}`, detail: n.reason || '', fix: '', jump: { tool: 'ltm' } });
    if (L.failover && L.failover.status) lf.push({ sev: /ACTIVE/i.test(L.failover.status) ? 'info' : 'warn', title: `Failover status: ${L.failover.status}`, detail: /STANDBY/i.test(L.failover.status) ? 'This unit was standby when the output was taken, so it was not serving traffic: virtual servers can look fine here and still be down on the active unit.' : L.failover.summary || '', fix: '', jump: { tool: 'ha' } });
    if (L.sync && L.sync.status && !/in sync|standalone/i.test(L.sync.status)) lf.push({ sev: 'warn', title: `Config sync: ${L.sync.status}`, detail: L.sync.summary || '', fix: 'Sync the device group from the unit with the right configuration.', jump: { tool: 'ha' } });
    if (M) {
      const names = new Set([...M.vss.values(), ...M.pools.values()].map(x => stateBare(x.name))), extra = [...L.vss.keys(), ...L.pools.keys()].filter(n => !names.has(n));
      if (extra.length && extra.length >= (L.vss.size + L.pools.size) / 2) lf.push({ sev: 'info', title: 'The show output and the config may come from different systems', detail: `${extra.length} of the objects in the show output are not in this config, for example ${extra.slice(0, 3).join(', ')}.`, fix: '', jump: null });
    }
  }
  const up = L ? [...L.vss.values()].filter(v => /^available$/i.test(v.avail)).length : 0;
  area('live', !!(L && L.count), L && L.count ? [['Virtual servers up', up], ['Down', L.down.vss.length], ['Pool members down', L.down.members.length], ['Failover', L.failover ? L.failover.status : ''], ['Sync', L.sync ? L.sync.status : '']].filter(x => x[1] !== '' && x[1] !== 0) : [], lf);
  out.all.sort((a, b) => RANK[a.sev] - RANK[b.sev] || AREAS.findIndex(x => x[0] === a.area) - AREAS.findIndex(x => x[0] === b.area));
  out.date = now;
  return out;
}
function healthMarkdown(H, names = '') {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' }, ymd = t => new Date(t).toISOString().slice(0, 10);
  const head = `# BIG-IP health report\n\n${[H.meta.hostname && `Host: ${H.meta.hostname}`, H.meta.version && `Version: ${H.meta.version}`, names && `Files: ${names}`, `Date: ${ymd(H.date)}`].filter(Boolean).join('  \n')}\n\n${plural(H.totals.error, 'error')}, ${plural(H.totals.warn, 'warning')}, ${plural(H.totals.info, 'note')}.\n\n| Area | Errors | Warnings | Notes |\n|---|---|---|---|\n${AREAS.filter(([k]) => H.areas[k].present).map(([k, l]) => `| ${l} | ${H.areas[k].counts.error} | ${H.areas[k].counts.warn} | ${H.areas[k].counts.info} |`).join('\n')}\n`;
  const sec = AREAS.filter(([k]) => H.areas[k].present).map(([k, l]) => { const A = H.areas[k]; return `\n## ${l}\n\n${A.inventory.map(([a, b]) => `${a}: ${b}`).join(' · ')}\n\n${A.findings.filter(f => f.sev !== 'info').map(f => `- **${sev[f.sev]}**: ${f.title}${f.detail ? `\n  ${f.detail}` : ''}${f.fix ? `\n  Fix: ${f.fix}` : ''}`).join('\n') || 'No errors or warnings.'}${A.counts.info ? `\n\n${plural(A.counts.info, 'note')} not listed.` : ''}\n`; }).join('');
  return head + sec;
}

/* ---------- Tickets ----------
 * Findings as CSV for a ticket system: Jira (Summary, Description, Priority, Labels, Component,
 * External ID) or ServiceNow incidents (short_description, description, priority, impact, urgency,
 * category, correlation_id), or plain. The id is stable for the same host and finding, so a later
 * import can update tickets instead of making new ones.
 */
const fnv = s => { let h = 0x811c9dc5; for (const c of s) { h ^= c.codePointAt(0); h = Math.imul(h, 0x01000193) >>> 0; } return h.toString(16).padStart(8, '0'); };
// Quote for CSV, and keep spreadsheets from reading a cell as a formula.
const cell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
function ticketsCsv(H, opts = {}) {
  const format = opts.format || 'plain', host = H.meta.hostname || opts.host || 'BIG-IP', date = new Date(H.date || Date.now()).toISOString().slice(0, 10);
  const area = a => (AREAS.find(x => x[0] === a) || [a, a])[1];
  const seen = new Map();
  const rows = H.all.filter(f => opts.notes || f.sev !== 'info').map(f => {
    const object = f.jump && f.jump.focus ? f.jump.focus.label || f.jump.focus.id || '' : '';
    // The same host, area, finding and object give the same id; a repeat of all four gets -2, -3.
    // Day counts and dates in a title change every day; the finding does not.
    const stable = f.title.replace(/\b\d+ (days?|hours?)\b/g, 'N $1').replace(/\d{4}-\d{2}-\d{2}/g, 'DATE');
    const key = `${host}|${f.area}|${stable}|${f.jump && f.jump.focus ? f.jump.focus.id || '' : ''}`, k = (seen.get(key) || 0) + 1; seen.set(key, k);
    const id = `F5TK-${fnv(key)}${k > 1 ? `-${k}` : ''}`;
    const body = `${f.detail || ''}${f.fix ? `\n\nFix: ${f.fix}` : ''}\n\nFound by the F5 Toolkit health report on ${host}${H.meta.version ? ` (BIG-IP ${H.meta.version})` : ''}${opts.source ? `, from ${opts.source}` : ''}, ${date}. Area: ${area(f.area)}.${object ? ` Object: ${object}.` : ''} Toolkit id: ${id}.`;
    return { f, id, object, body };
  });
  const out = [];
  if (format === 'jira') {
    const pr = { error: 'High', warn: 'Medium', info: 'Low' };
    out.push(['Summary', 'Description', 'Priority', 'Labels', 'Labels', 'Component', 'External ID']);
    for (const r of rows) out.push([`[${host}] ${r.f.title}`.slice(0, 250), r.body, pr[r.f.sev], 'f5-toolkit', `f5-${r.f.area}`, area(r.f.area), r.id]);
  } else if (format === 'servicenow') {
    const level = { error: 2, warn: 3, info: 4 };
    out.push(['short_description', 'description', 'priority', 'impact', 'urgency', 'category', 'correlation_id']);
    for (const r of rows) out.push([`[${host}] ${r.f.title}`.slice(0, 160), r.body, level[r.f.sev], level[r.f.sev], level[r.f.sev], 'Network', r.id]);
  } else {
    out.push(['id', 'severity', 'area', 'title', 'detail', 'fix', 'object', 'host', 'found']);
    for (const r of rows) out.push([r.id, r.f.sev, area(r.f.area), r.f.title, r.f.detail || '', r.f.fix || '', r.object, host, date]);
  }
  return out.map(r => r.map(cell).join(',')).join('\r\n') + '\r\n';
}
