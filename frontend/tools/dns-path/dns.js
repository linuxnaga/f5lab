/* ---------- 2. DNS end to end ----------
 * BIG-IP DNS (GTM) answers with virtual servers that live on other BIG-IPs. This joins the two:
 * each GTM virtual server is matched to the LTM virtual server behind it (by its ltm-name, or by
 * the address and port it sends clients to, after translation), in the LTM configs loaded. Where
 * that LTM virtual server cannot serve (its pool has no member up in the config, or the live state
 * says it is down), the GTM resolver treats it as down, so the answer is the one BIG-IP DNS would
 * give if its monitors see what the LTM side sees.
 */
const dbare = n => String(n || '').replace(/^\/[^/]+\//, '');
const dplural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const DRANK = { error: 0, warn: 1, info: 2 };

function buildDns(gtmText, units = [], opts = {}) {
  const G = GTM.buildModel(gtmText || '');
  const U = units.filter(u => u && String(u.text || '').trim()).map((u, i) => {
    const M = LTM.buildModel(u.text, opts), S = u.state ? readState(u.state) : null, down = S ? downIds(S, M) : new Set();
    const host = (/^sys global-settings\s*\{[\s\S]*?^\s+hostname\s+(\S+)/m.exec(u.text) || [])[1] || '';
    return { name: u.name || host || `BIG-IP ${i + 1}`, host, M, S, down, H: LTM.health(M, down), selfs: [...M.selfs.values()].map(s => s.ip) };
  });
  const links = new Map(), issues = [], issue = (sev, title, detail = '', fix = '') => issues.push({ sev, title, detail, fix });
  for (const g of [...G.vss.values()].filter(v => !v.ghost)) {
    const ip = g.translation && g.translation !== 'none' ? g.translation : g.ip, port = LTM.portNum(g.port), srv = G.servers.get('server:' + g.server);
    // The unit this GTM server is: one of its addresses is a self IP or the management address there.
    const own = srv ? U.filter(u => srv.addresses.some(a => u.selfs.includes(a.ip) || u.host && a.device === u.host)) : [];
    const pool = own.length ? own : U;
    let hit = null;
    for (const u of pool) {
      const l = [...u.M.vss.values()].filter(v => !v.ghost && (g.ltm ? v.name === LTM_canon(g.ltm) : v.ip === ip && (v.port === port || v.port === 0)));
      if (l.length) { hit = { u, v: l.sort((a, b) => (b.port !== 0) - (a.port !== 0))[0] }; break; }
    }
    if (!hit) { links.set(g.id, { g, ip, port, found: false }); continue; }
    const [ok, why] = hit.u.H.vs(hit.v), live = hit.u.S && hit.u.S.vss.get(stateBare(hit.v.name));
    const liveDown = live && !/^available$/i.test(live.avail);
    links.set(g.id, { g, ip, port, found: true, unit: hit.u, v: hit.v, ok: ok && !liveDown, why: liveDown ? `the live state says ${dbare(hit.v.name)} is ${/disabled/i.test(live.state) ? 'disabled' : live.avail.toLowerCase()}${live.reason ? ` (${live.reason})` : ''}` : why, live });
  }
  const down = new Set([...links.values()].filter(l => l.found && !l.ok).map(l => l.g.id));
  // Problems in the join
  if (U.length) for (const l of links.values()) {
    const where = `${dbare(l.g.name)} on GTM server ${dbare(l.g.server)}`;
    if (!l.found) issue('warn', `No LTM virtual server for ${where}`, `GTM sends clients to ${l.ip}:${l.port}${l.g.ltm ? ` (ltm-name ${l.g.ltm})` : ''}, but no virtual server in the loaded BIG-IP configs ${l.g.ltm ? 'has that name' : 'listens there'}.`, 'Load the config of the BIG-IP that serves it, or fix the destination (or translation address) in GTM.');
    else if (!l.ok) issue('error', `${where} would be down: ${l.why}`, `GTM answers with it only while its monitor says it is up. On ${l.unit.name}, LTM virtual server ${dbare(l.v.name)} cannot serve.`, 'Fix the LTM side, or check that GTM monitors it.');
    else if (l.g.disabled) issue('info', `${where} is disabled in GTM, but its LTM virtual server can serve`, '');
  }
  const D = { G, U, links, down, issues: issues.sort((a, b) => DRANK[a.sev] - DRANK[b.sev]), opts };
  D.wideips = [...G.wideips.values()].filter(w => !w.ghost).map(w => {
    const q = { name: fqdnOf(w), type: w.rtype, ldns: { ip: opts.ldns || '' } };
    const now = GTM.resolve(G, { ...q, down }), cfg = GTM.resolve(G, q);
    const needLdns = !opts.ldns && (w.lb === 'topology' || [...G.pools.values()].some(p => w.pools.some(r => G.poolId(r.rtype, r.name) === p.id) && /topology/.test(`${p.lb} ${p.alt}`)));
    return { w, now: needLdns && summary(now) === 'no answer' ? 'depends on the client DNS server' : summary(now), cfg: needLdns && summary(cfg) === 'no answer' ? 'depends on the client DNS server' : summary(cfg), changed: summary(now) !== summary(cfg) };
  });
  return D;
}
const LTM_canon = n => n.startsWith('/') ? n : '/Common/' + n;
const fqdnOf = w => dbare(w.name);
function summary(r) {
  const k = r.result.kind;
  return k === 'answer' ? r.result.opts.flatMap(o => o.answers.map(a => a.text)).join(', ') : k === 'none' ? 'no answer' : k === 'dns' ? 'handed to DNS (BIND)' : k === 'drop' ? 'dropped' : k;
}

// One query, with the LTM side of each answer.
function resolveDns(D, q) {
  const r = GTM.resolve(D.G, { name: q.name, type: q.type || 'a', ldns: { ip: q.ldns || '' }, down: D.down });
  const answers = r.result.kind === 'answer' ? r.result.opts.flatMap(o => o.answers.map(a => {
    const id = (a.ids || []).find(x => x.startsWith('vs:')), l = id && D.links.get(id);
    return { text: a.text, link: l || null };
  })) : [];
  const ltm = answers.map(a => {
    const l = a.link;
    if (!l) return { text: a.text, lines: ['Not a virtual server: nothing to follow on the LTM side.'], state: 'info' };
    if (!l.found) return { text: a.text, lines: [D.U.length ? `No LTM virtual server listens on ${l.ip}:${l.port} in the configs loaded.` : 'Load the BIG-IP configs to see the LTM side.'], state: D.U.length ? 'warn' : 'info' };
    const v = l.v, P = v.pool && l.unit.M.pools.get('pool:' + v.pool), mem = P && !P.ghost ? P.members : [], up = mem.filter(m => l.unit.H.member(m)[0]).length;
    return { text: a.text, state: l.ok ? 'ok' : 'no', unit: l.unit.name, vs: v.name, lines: [
      `${l.unit.name}: virtual server ${dbare(v.name)} (${v.ip}:${v.portRaw || v.port}).`,
      v.pool ? `Pool ${dbare(v.pool)}: ${up} of ${mem.length} member${mem.length === 1 ? '' : 's'} available${l.unit.S ? ' (with the live state)' : ' (by the config)'}.` : 'No default pool: iRules or policies choose.',
      ...(l.live ? [`Live state: ${l.live.avail}${l.live.reason ? `, ${l.live.reason}` : ''}.`] : []),
      ...(l.ok ? [] : [`It cannot serve: ${l.why}.`]),
    ] };
  });
  // What the answer would be from the config alone, if the LTM side changed it.
  const plain = GTM.resolve(D.G, { name: q.name, type: q.type || 'a', ldns: { ip: q.ldns || '' } });
  return { r, ltm, changed: summary(plain) !== summary(r) ? summary(plain) : '' };
}
function dnsMarkdown(D) {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' };
  return `# DNS end to end\n\n${dplural(D.wideips.length, 'wide IP')}, ${dplural(D.U.length, 'BIG-IP config')} loaded${D.U.some(u => u.S) ? ', with live state' : ''}.\n\n| Wide IP | Type | Answer now | From the GTM config alone |\n|---|---|---|---|\n`
    + D.wideips.map(x => `| ${fqdnOf(x.w)} | ${x.w.rtype.toUpperCase()} | ${x.now} | ${x.changed ? x.cfg : 'same'} |`).join('\n')
    + `\n\n## Problems\n\n${D.issues.map(f => `- **${sev[f.sev]}**: ${f.title}${f.detail ? `\n  ${f.detail}` : ''}${f.fix ? `\n  Fix: ${f.fix}` : ''}`).join('\n') || 'None found.'}\n`;
}
