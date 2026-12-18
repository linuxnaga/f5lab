/* ---------- 2. Handover report ----------
 * One document for a customer handover or a change review, from the toolkit's models: the
 * applications (virtual servers with their pools, SNAT, certificates, iRules and firewall policy),
 * the network and HA setup, certificates, firewall, every health finding, upgrade notes and path
 * problems, and the live state when tmsh show output is loaded. The page fills in names, purpose
 * and notes. It renders as HTML (for print, PDF and a standalone file) and as Markdown.
 */
const hbare = n => String(n || '').replace(/^\/[^/]+\//, '');
const hplural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const hesc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const ymd = t => Number.isFinite(t) ? new Date(t).toISOString().slice(0, 10) : '';
const SEV = { error: 'Error', warn: 'Warning', info: 'Note' };

function buildHandover(text, opts = {}) {
  const t = String(text || ''), now = opts.now || Date.now();
  if (!t.trim()) return { empty: true };
  const H = HEALTH.healthReport(t, [], { now, state: opts.state || '' });
  const M = LTM.buildModel(t, { now }), S = SSL.sslReport(M, now), N = NET.buildNet(t, { now });
  const F = /^security firewall |fw-(enforced|staged)-policy/m.test(t) ? AFM.buildFw(t, { now }) : null;
  const U = UPG.readiness(t, { now, target: opts.target || '' });
  const P = PATH.buildPath(t, { now, state: opts.state || '' }), paths = M.vss.size ? PATH.allPaths(P) : [];
  const L = opts.state ? readState(opts.state) : null;
  const certOf = id => S.certs.filter(c => !c.missing && c.vss.includes(id) && /server certificate/.test([...(c.roles || [])].join(' ') || 'server certificate'));
  const fwOf = name => F ? F.contexts.filter(c => c.kind === 'virtual' && c.vs === name).map(c => `${hbare(c.policy)}${c.stage === 'staged' ? ' (staged)' : ''}`) : [];
  const apps = [...M.vss.values()].filter(v => !v.ghost).sort((a, b) => a.name.localeCompare(b.name)).map(v => {
    const pool = v.pool && M.pools.get('pool:' + v.pool), live = L && L.vss.get(stateBare(v.name));
    const members = pool && !pool.ghost ? pool.members : [], down = members.filter(m => P.down.has(m.id)).length;
    const types = [...(v.types || new Map()).keys()];
    return {
      name: v.name, addr: `${v.ip}:${v.portRaw || v.port}`, proto: v.proto, type: v.type, disabled: v.disabled,
      services: types.filter(x => /^(http|http2|client-ssl|server-ssl|fasthttp|fastl4|dns|sip|ftp|websocket)$/.test(x)).join(', '),
      pool: v.pool ? hbare(v.pool) : '', members: members.length ? `${members.length}${L ? `, ${members.length - down} up` : ''}` : '',
      snat: v.snat.type === 'automap' ? 'automap' : v.snat.type === 'snat' ? `pool ${hbare(v.snat.pool)}` : 'none',
      certs: certOf(v.id).map(c => ({ name: hbare(c.name), cn: c.cn, days: c.days, exp: c.exp })),
      rules: v.rules.map(hbare), policies: v.policies.map(hbare), fw: fwOf(v.name), live: live ? (/disabled/i.test(live.state) ? 'disabled' : live.avail) : '',
    };
  });
  const devices = [...t.matchAll(/^cm device (\S+) \{[\s\S]*?^\}/gm)].map(m => m[1]), groups = [...t.matchAll(/^cm device-group (\S+) \{[\s\S]*?type sync-failover[\s\S]*?^\}/gm)].map(m => hbare(m[1]));
  const D = {
    meta: { host: H.meta.hostname || '', version: H.meta.version || '', modules: U.modules, date: now, ...opts.meta },
    totals: H.totals, health: H, apps, upgrade: U, paths: paths.filter(r => r.r.issues && r.r.issues.length),
    network: { vlans: [...N.vlans.values()].map(v => ({ name: hbare(v.name), tag: v.tag || '', ifs: v.ifs.map(i => i.name + (i.tagged ? ' (tagged)' : '')).join(', '), rd: N.rdOf(v.name), selfs: N.selfs.filter(s => s.vlan === v.name).map(s => `${s.address}${s.floating ? ' (floating)' : ''}`) })), routes: N.routes.map(r => ({ name: hbare(r.name), network: r.network, gw: r.gw || r.pool || r.iface || (r.blackhole ? 'blackhole' : '') })), mgmt: N.mgmt ? N.mgmt.address : '' },
    ha: { devices: devices.map(hbare), groups, tgs: [...N.tgs].map(hbare).filter(x => !/local-only/.test(x)) },
    certs: S.certs.filter(c => !c.missing && !c.builtin).map(c => ({ name: hbare(c.name), cn: c.cn, exp: c.exp, days: c.days, key: [c.keyType, c.keySize || c.curve || ''].filter(Boolean).join(' '), vss: c.vss.map(id => hbare(id.slice(3))) })),
    firewall: F ? { contexts: F.contexts.map(c => ({ where: c.label, policy: hbare(c.policy), stage: c.stage })), policies: F.policies.size, defaultAction: F.defaultAction } : null,
    live: L && L.count ? { failover: L.failover ? L.failover.status : '', sync: L.sync ? L.sync.status : '', vssDown: L.down.vss.map(v => stateBare(v.name)), membersDown: L.down.members.map(m => `${m.pool} ${m.name}`) } : null,
  };
  return D;
}

/* HTML: the same markup on the page, in print and in the downloaded file. */
function handoverHtml(D, f = {}) {
  if (D.empty) return '';
  const m = D.meta, top = D.health.all.filter(x => x.sev === 'error').slice(0, 8);
  const tbl = (head, rows) => rows.length ? `<table><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>` : '<p class="muted">None.</p>';
  const exp = c => Number.isFinite(c.days) ? `<span class="${c.days < 0 ? 'bad' : c.days < 30 ? 'warn' : ''}">${ymd(c.exp)} (${c.days < 0 ? `expired ${-c.days} days ago` : `${c.days} days`})</span>` : '';
  const finds = l => l.length ? `<ul class="finds">${l.map(x => `<li class="${x.sev}"><b>${SEV[x.sev]}</b> ${hesc(x.title)}${x.detail ? `<br><span class="muted">${hesc(x.detail)}</span>` : ''}${x.fix ? `<br><span class="fix">Fix: ${hesc(x.fix)}</span>` : ''}</li>`).join('')}</ul>` : '<p class="muted">Nothing to report.</p>';
  const purpose = { handover: 'Handover report', change: 'Change review', audit: 'Configuration review' }[f.purpose] || 'Handover report';
  const AREAS = D.health.areas, AN = { live: 'Live state', ltm: 'LTM', net: 'Network', afm: 'Firewall (AFM)', gtm: 'GTM (DNS)', ssl: 'Certificates and SSL', irule: 'iRules', waf: 'WAF policies' };
  const sections = [
    `<div class="cover"><p class="kicker">${hesc(purpose)}</p><h1>${hesc(m.host || 'BIG-IP')}</h1>
      <dl>${[['Customer or site', f.customer], ['Prepared by', f.author], ['Date', ymd(m.date)], ['BIG-IP version', m.version], ['Modules', m.modules.join(', ')], ['Based on', f.source]].filter(x => x[1]).map(([a, b]) => `<dt>${a}</dt><dd>${hesc(b)}</dd>`).join('')}</dl></div>`,
    `<section><h2>Summary</h2><p class="score"><span class="bad">${D.totals.error}</span> errors · <span class="warn">${D.totals.warn}</span> warnings · ${D.totals.info} notes, from the configuration${D.live ? ' and the live state' : ''}.</p>
      <ul>${[`${hplural(D.apps.length, 'virtual server')}, ${hplural(D.network.vlans.length, 'VLAN')}, ${hplural(D.certs.length, 'certificate')}.`, D.ha.groups.length ? `HA: device group ${D.ha.groups.join(', ')} with ${D.ha.devices.join(' and ')}.` : D.ha.devices.length ? 'No sync-failover device group: a standalone unit.' : '', D.live ? `Live state: failover ${D.live.failover || 'unknown'}, sync ${D.live.sync || 'unknown'}, ${hplural(D.live.vssDown.length, 'virtual server')} and ${hplural(D.live.membersDown.length, 'pool member')} down.` : '', D.upgrade.counts && (D.upgrade.counts.error || D.upgrade.counts.warn) ? `Upgrade: ${hplural(D.upgrade.counts.error, 'blocker')}, ${hplural(D.upgrade.counts.warn, 'warning')}.` : '', D.paths.length ? `${hplural(D.paths.length, 'virtual server')} with a path problem.` : ''].filter(Boolean).map(x => `<li>${hesc(x)}</li>`).join('')}</ul>
      ${top.length ? `<h3>Fix first</h3>${finds(top)}` : ''}</section>`,
    f.notes ? `<section><h2>Notes</h2><p class="notes">${hesc(f.notes).replace(/\n/g, '<br>')}</p></section>` : '',
    `<section><h2>Applications</h2>${tbl(['Virtual server', 'Address', 'Services', 'Pool', 'Members', 'SNAT', 'Certificate', 'iRules and policies', 'Firewall'], D.apps.map(a => [`<b>${hesc(hbare(a.name))}</b>${a.disabled ? ' <span class="warn">disabled</span>' : ''}${a.live && !/^available$/i.test(a.live) ? ` <span class="bad">${hesc(a.live)}</span>` : ''}`, hesc(`${a.addr} ${a.proto}`), hesc(a.services || a.type), hesc(a.pool), hesc(a.members), hesc(a.snat), a.certs.map(c => `${hesc(c.cn)}<br>${exp(c)}`).join('<br>'), hesc([...a.rules, ...a.policies].join(', ')), hesc(a.fw.join(', '))]))}</section>`,
    `<section><h2>Network</h2>${tbl(['VLAN', 'Tag', 'Interfaces', 'Route domain', 'Self IPs'], D.network.vlans.map(v => [hesc(v.name), hesc(v.tag), hesc(v.ifs), v.rd, hesc(v.selfs.join(', '))]))}
      <h3>Routes</h3>${tbl(['Route', 'Network', 'Next hop'], D.network.routes.map(r => [hesc(r.name), hesc(r.network), hesc(r.gw)]))}${D.network.mgmt ? `<p>Management address: ${hesc(D.network.mgmt)}</p>` : ''}
      ${D.ha.devices.length ? `<h3>High availability</h3><p>Devices: ${hesc(D.ha.devices.join(', '))}. Device groups: ${hesc(D.ha.groups.join(', ') || 'none')}. Traffic groups: ${hesc(D.ha.tgs.join(', ') || 'none')}.</p>` : ''}</section>`,
    `<section><h2>Certificates</h2>${tbl(['Certificate', 'Name', 'Expires', 'Key', 'Used by'], D.certs.map(c => [hesc(c.name), hesc(c.cn), exp(c), hesc(c.key), hesc(c.vss.join(', '))]))}</section>`,
    D.firewall ? `<section><h2>Firewall</h2>${tbl(['Where', 'Policy', 'Mode'], D.firewall.contexts.map(c => [hesc(c.where), hesc(c.policy), c.stage]))}${D.firewall.defaultAction ? `<p>Default action in firewall mode: ${hesc(D.firewall.defaultAction)}.</p>` : ''}</section>` : '',
    `<section class="break"><h2>Findings</h2>${Object.entries(AN).filter(([k]) => AREAS[k] && AREAS[k].present).map(([k, l]) => `<h3>${l} <span class="muted">${AREAS[k].counts.error} errors, ${AREAS[k].counts.warn} warnings, ${AREAS[k].counts.info} notes</span></h3>${finds(AREAS[k].findings.filter(x => x.sev !== 'info' || f.allNotes))}`).join('')}${f.allNotes ? '' : '<p class="muted">Notes are left out; tick "Include notes" to add them.</p>'}</section>`,
    D.paths.length ? `<section><h2>Connection paths</h2>${D.paths.map(p => `<h3>${hesc(hbare(p.vs.name))}</h3>${finds(p.r.issues)}`).join('')}</section>` : '',
    `<section><h2>Before an upgrade</h2>${finds(D.upgrade.findings.filter(x => x.sev !== 'info'))}<ol class="steps">${D.upgrade.steps.map(([a, b]) => `<li><b>${hesc(a)}</b>. ${hesc(b)}</li>`).join('')}</ol></section>`,
    `<footer><p class="muted">Made with the F5 Toolkit on ${ymd(m.date)}, from the configuration${D.live ? ' and tmsh show output' : ''} only: it cannot see traffic, hardware or anything not in those files.</p></footer>`,
  ];
  return `<article class="handover">${sections.join('')}</article>`;
}
const HANDOVER_CSS = `.handover{font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#111;background:#fff;max-width:1000px;margin:0 auto;padding:32px}
.handover h1{font-size:30px;margin:4px 0 12px}.handover h2{font-size:20px;border-bottom:2px solid #222;padding-bottom:4px;margin:28px 0 10px}.handover h3{font-size:15px;margin:16px 0 6px;color:#111}
.handover .kicker{text-transform:uppercase;letter-spacing:.08em;font-size:12px;color:#555;margin:0}.handover dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:0;padding:0;border:0;background:none}.handover dt{color:#555;font:inherit}.handover dd{margin:0;font:inherit;color:#111}
.handover table{width:100%;border-collapse:collapse;font-size:12.5px;margin:6px 0}.handover th,.handover td{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top}.handover th{background:#f1f1f1;color:#111}
.handover .bad{color:#b00020;font-weight:600}.handover .warn{color:#8a5a00;font-weight:600}.handover .muted{color:#666;font-weight:400}.handover .fix{color:#14532d}
.handover .finds{list-style:none;padding:0;margin:0;display:grid;gap:6px}.handover .finds li{border-left:4px solid #999;padding:2px 8px}.handover .finds li.error{border-color:#b00020}.handover .finds li.warn{border-color:#c28a00}
.handover .score{font-size:16px}.handover .notes{white-space:normal;background:#f7f7f7;padding:8px 12px;border-radius:6px}.handover footer{margin-top:28px}
@media print{.handover{padding:0;max-width:none}.handover .break{break-before:page}.handover table,.handover li{break-inside:avoid}}`;
function handoverFile(D, f) { return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${hesc((f.customer ? f.customer + ' - ' : '') + (D.meta.host || 'BIG-IP'))} report</title><style>body{margin:0;background:#fff}${HANDOVER_CSS}</style></head><body>${handoverHtml(D, f)}</body></html>\n`; }

function handoverMarkdown(D, f = {}) {
  if (D.empty) return '';
  const m = D.meta, row = r => `| ${r.map(x => String(x ?? '').replace(/[\\|]/g, c => '\\' + c).replace(/\n/g, ' ')).join(' | ')} |`, tbl = (h, rows) => rows.length ? `${row(h)}\n|${h.map(() => '---').join('|')}|\n${rows.map(row).join('\n')}\n` : 'None.\n';
  const fl = l => l.map(x => `- **${SEV[x.sev]}**: ${x.title}${x.detail ? `\n  ${x.detail}` : ''}${x.fix ? `\n  Fix: ${x.fix}` : ''}`).join('\n') || 'Nothing to report.';
  return `# ${({ handover: 'Handover report', change: 'Change review', audit: 'Configuration review' })[f.purpose] || 'Handover report'}: ${m.host || 'BIG-IP'}\n\n${[['Customer or site', f.customer], ['Prepared by', f.author], ['Date', ymd(m.date)], ['Version', m.version], ['Modules', m.modules.join(', ')]].filter(x => x[1]).map(([a, b]) => `${a}: ${b}`).join('  \n')}\n\n${D.totals.error} errors, ${D.totals.warn} warnings, ${D.totals.info} notes.\n`
    + (f.notes ? `\n## Notes\n\n${f.notes}\n` : '')
    + `\n## Applications\n\n${tbl(['Virtual server', 'Address', 'Services', 'Pool', 'Members', 'SNAT', 'Certificate', 'iRules and policies', 'Firewall'], D.apps.map(a => [hbare(a.name), `${a.addr} ${a.proto}`, a.services || a.type, a.pool, a.members, a.snat, a.certs.map(c => `${c.cn} ${ymd(c.exp)}`).join(', '), [...a.rules, ...a.policies].join(', '), a.fw.join(', ')]))}`
    + `\n## Network\n\n${tbl(['VLAN', 'Tag', 'Interfaces', 'Route domain', 'Self IPs'], D.network.vlans.map(v => [v.name, v.tag, v.ifs, v.rd, v.selfs.join(', ')]))}\n${tbl(['Route', 'Network', 'Next hop'], D.network.routes.map(r => [r.name, r.network, r.gw]))}`
    + `\n## Certificates\n\n${tbl(['Certificate', 'Name', 'Expires', 'Days left', 'Key', 'Used by'], D.certs.map(c => [c.name, c.cn, ymd(c.exp), Number.isFinite(c.days) ? c.days : '', c.key, c.vss.join(', ')]))}`
    + `\n## Findings\n\n${fl(D.health.all.filter(x => x.sev !== 'info' || f.allNotes))}\n`
    + (D.paths.length ? `\n## Connection paths\n\n${D.paths.map(p => `### ${hbare(p.vs.name)}\n\n${fl(p.r.issues)}`).join('\n\n')}\n` : '')
    + `\n## Before an upgrade\n\n${fl(D.upgrade.findings.filter(x => x.sev !== 'info'))}\n\n${D.upgrade.steps.map(([a, b], i) => `${i + 1}. **${a}**. ${b}`).join('\n')}\n`;
}
