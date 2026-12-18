/* ---------- 2. Health report ----------
 * Runs the toolkit's analyzers on one config (and any WAF policies) and puts their findings in
 * one list: LTM, network, firewall, GTM, SSL, iRules and WAF. Where two analyzers report the same problem, the more
 * specific one keeps it (certificates and ciphers in SSL, iRule code in iRules).
 */
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const bare = n => String(n || '').replace(/^\/[^/]+\//, '');
const AREAS = [['ltm', 'LTM'], ['net', 'Network'], ['afm', 'Firewall (AFM)'], ['gtm', 'GTM (DNS)'], ['ssl', 'Certificates and SSL'], ['irule', 'iRules'], ['waf', 'WAF policies']];
const TOOL_NAME = { ltm: 'LTM viewer', net: 'Network view', afm: 'Firewall viewer', gtm: 'GTM viewer', ssl: 'SSL report', irule: 'iRule analyzer', waf: 'WAF policy' };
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
