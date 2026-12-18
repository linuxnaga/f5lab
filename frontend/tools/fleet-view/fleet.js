/* ---------- 2. Fleet ----------
 * Many BIG-IPs at once: each box is the files of one archive (or one set of configs). For every
 * box the health report, SSL report and HA details are run as in their own tabs; across boxes the
 * fleet view finds HA pairs (and runs the HA check on each), virtual server addresses used by
 * unrelated boxes, certificates shared between boxes, and the spread of versions.
 */
const fbare = n => String(n || '').replace(/^\/[^/]+\//, '');
const fplural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const FRANK = { error: 0, warn: 1, info: 2 };
const verKey = v => String(v || '').split('.').map(n => String(+n || 0).padStart(4, '0')).join('.');

// Files -> boxes: by the archive they came from, else by the start of their name.
function groupBoxes(files) {
  const by = new Map();
  for (const f of files) {
    const m = / \(from (.+)\)$/.exec(f.name);
    const key = m ? m[1] : f.name.replace(/\.(conf|scf|txt|json|xml|out)$/i, '').replace(/[-_.](base|gtm|show|state|live|bigip|ltm|policy|waf)$/i, '').replace(/^bigip(_base|_gtm)?$/i, 'box');
    (by.get(key) || by.set(key, []).get(key)).push(f);
  }
  return [...by].map(([name, l]) => ({ name, files: l }));
}

function readBox(b, opts) {
  const isState2 = t => isState(t), isJson = t => /^\s*[[{<]/.test(t), isLog = (n, t) => /(^|\/)(ltm|gtm|apm|audit)(\.\d+)?(\.gz)?( \(from|$)/.test(n) && !/^(ltm|net|sys|gtm) /m.test(t);
  const config = b.files.filter(f => !isState2(f.text) && !isJson(f.text) && !isLog(f.name, f.text)).map(f => f.text).join('\n');
  const state = b.files.filter(f => isState2(f.text)).map(f => f.text).join('\n');
  const policies = b.files.filter(f => isJson(f.text)).map(f => ({ name: f.name, text: f.text }));
  const H = HEALTH.healthReport(config, policies, { now: opts.now, state });
  const M = LTM.buildModel(config, { now: opts.now }), S = SSL.sslReport(M, opts.now);
  const U = HA.readUnit(config, b.name);
  const certs = S.certs.filter(c => !c.missing && !c.builtin && !Number.isNaN(c.days)).sort((x, y) => x.days - y.days);
  const groups = [...U.groups.values()].filter(g => g.type === 'sync-failover');
  const L = state ? readState(state) : null;
  return {
    objs: DIFF.readConfig(config),
    name: b.name, files: b.files.map(f => f.name), config, state, policies,
    host: H.meta.hostname || U.hostname || b.name, version: H.meta.version || U.version || '', H, M, S, U,
    vss: [...M.vss.values()].filter(v => !v.ghost && v.ipv), certs, nextCert: certs.find(c => c.vss.length) || certs[0] || null,
    ha: { group: groups.map(g => fbare(g.name)).join(', '), peers: U.me ? [...U.devices.values()].filter(d => d.name !== U.me.name).map(d => d.hostname || fbare(d.name)) : [], failover: L && L.failover ? L.failover.status : '', sync: L && L.sync ? L.sync.status : '' },
    score: H.totals.error * 5 + H.totals.warn,
  };
}

function buildFleet(boxes, opts = {}) {
  const now = opts.now || Date.now(), B = boxes.filter(b => b.files.some(f => /^(ltm|net|sys|gtm) /m.test(f.text))).map(b => readBox(b, { now }));
  const F = { boxes: B, findings: [], pairs: [], vips: [], certs: [], versions: [] }, add = (sev, title, detail, boxes2 = []) => F.findings.push({ sev, title, detail, boxes: boxes2 });
  // Host names must be unique; two exports of one box would make every check below wrong.
  const hostCount = new Map(); for (const b of B) hostCount.set(b.host, (hostCount.get(b.host) || 0) + 1);
  for (const [h, n] of hostCount) if (n > 1) add('warn', `${n} boxes are called ${h}`, 'Two exports of the same box, or two boxes with one host name. The comparisons below treat them as different boxes.', B.filter(b => b.host === h).map(b => b.name));
  // HA pairs: boxes that list each other as devices, or share a sync-failover device group name and peers.
  const seenPair = new Set();
  for (const a of B) for (const b of B) {
    if (a === b || !a.U.me || !b.U.me) continue;
    const k = [a.name, b.name].sort().join('|'); if (seenPair.has(k)) continue;
    if (a.U.devices.has(b.U.me.name) && b.U.devices.has(a.U.me.name)) {
      seenPair.add(k);
      const R = HA.checkPair(a.config, b.config), e = R.findings.filter(f => f.sev === 'error').length, w = R.findings.filter(f => f.sev === 'warn').length;
      F.pairs.push({ a: a.name, b: b.name, hosts: R.names, errors: e, warnings: w, top: R.findings.filter(f => f.sev !== 'info').slice(0, 4).map(f => f.title) });
      if (e) add('error', `HA pair ${R.names.join(' and ')}: ${fplural(e, 'problem')}`, R.findings.filter(f => f.sev === 'error').slice(0, 3).map(f => f.title).join('; ') + (e > 3 ? '…' : ''), [a.name, b.name]);
    }
  }
  const paired = (x, y) => seenPair.has([x, y].sort().join('|'));
  // A virtual server address on boxes that are not one HA pair: both answer ARP for it.
  const byVip = new Map();
  for (const b of B) for (const v of b.vss) if (v.maskLen === v.ipv.bits && v.ip !== '0.0.0.0') { const k = `${v.rd || 0}|${v.ip}:${v.port}`; (byVip.get(k) || byVip.set(k, []).get(k)).push({ box: b.name, host: b.host, vs: v.name }); }
  for (const [k, l] of byVip) {
    const names = [...new Set(l.map(x => x.box))];
    if (names.length < 2) continue;
    const unrelated = names.some((x, i) => names.slice(i + 1).some(y => !paired(x, y)));
    F.vips.push({ addr: k.split('|')[1], rd: +k.split('|')[0], users: l, unrelated });
    if (unrelated) add('warn', `${k.split('|')[1]} is a virtual server on ${fplural(names.length, 'box', 'boxes')} that are not one HA pair`, `${l.map(x => `${x.host}: ${fbare(x.vs)}`).join(', ')}. If they share a network, both answer ARP for the address and clients reach either at random.`, names);
  }
  // Certificates by common name across boxes, soonest expiry first.
  const byCn = new Map();
  for (const b of B) for (const c of b.certs) { const k = c.cn.toLowerCase(); (byCn.get(k) || byCn.set(k, []).get(k)).push({ box: b.name, host: b.host, name: c.name, days: c.days, exp: c.exp, used: c.vss.length }); }
  for (const [cn, l] of byCn) if (new Set(l.map(x => x.box)).size > 1) {
    const exps = [...new Set(l.map(x => Math.round(x.exp / 86400000)))];
    F.certs.push({ cn, users: l.sort((x, y) => x.days - y.days), soonest: Math.min(...l.map(x => x.days)), differ: exps.length > 1 });
  }
  F.certs.sort((x, y) => x.soonest - y.soonest);
  for (const c of F.certs) if (c.differ && c.users.some(u => u.used)) add('info', `Certificate ${c.cn} has different expiry dates on different boxes`, c.users.map(u => `${u.host}: ${new Date(u.exp).toISOString().slice(0, 10)}`).join(', ') + '. One was renewed and the others were not.', [...new Set(c.users.map(u => u.box))]);
  // Versions
  const byVer = new Map(); for (const b of B) (byVer.get(b.version || 'unknown') || byVer.set(b.version || 'unknown', []).get(b.version || 'unknown')).push(b.host);
  F.versions = [...byVer].map(([v, hosts]) => ({ version: v, hosts })).sort((x, y) => verKey(y.version).localeCompare(verKey(x.version)));
  if (F.versions.filter(v => v.version !== 'unknown').length > 1) { const newest = F.versions[0].version; for (const v of F.versions.slice(1)) if (v.version !== 'unknown') add('info', `${fplural(v.hosts.length, 'box', 'boxes')} on ${v.version}, older than ${newest}`, v.hosts.join(', '), B.filter(b => v.hosts.includes(b.host)).map(b => b.name)); }
  for (const p of F.pairs) { const a = B.find(b => b.name === p.a), b = B.find(x => x.name === p.b); if (a.version && b.version && a.version !== b.version) add('warn', `HA pair ${p.hosts.join(' and ')} runs ${a.version} and ${b.version}`, 'Units of a pair should run one version except during an upgrade.', [p.a, p.b]); }
  // Building blocks that should be the same wherever they are used.
  F.differ = differences(B);
  const byGroup = new Map(); for (const d of F.differ) (byGroup.get(d.group) || byGroup.set(d.group, []).get(d.group)).push(d);
  for (const [g, l] of byGroup) {
    const loud = /^(iRules|Policies|Data groups)$/.test(g);
    add(loud ? 'warn' : 'info', `${fplural(l.length, singular(g), g.toLowerCase())} ${l.length === 1 ? 'differs' : 'differ'} between boxes`, `${l.slice(0, 6).map(d => `${fbare(d.name)} (${d.variants.length} versions on ${d.boxes} boxes)`).join(', ')}${l.length > 6 ? ', …' : ''}. Same name, different contents: traffic is handled differently depending on the box.`, [...new Set(l.flatMap(d => d.variants.flatMap(v => v.boxes)))]);
  }
  F.findings.sort((x, y) => FRANK[x.sev] - FRANK[y.sev]);
  F.totals = { boxes: B.length, errors: B.reduce((n, b) => n + b.H.totals.error, 0), warnings: B.reduce((n, b) => n + b.H.totals.warn, 0) };
  return F;
}

// Objects that should match on every box that has them: iRules, profiles, monitors and so on.
// Addresses (virtual servers, pools, nodes, self IPs) differ from box to box on purpose.
const SHARED_KIND = /^(ltm rule|ltm profile |ltm monitor |ltm persistence |ltm data-group internal|ltm policy$|ltm cipher |ltm html-rule |sys icall )/;
const singular = g => ({ iRules: 'iRule', Policies: 'policy', 'Data groups': 'data group', Monitors: 'monitor', Profiles: 'profile', 'Persistence profiles': 'persistence profile' })[g] || 'object';
function differences(B) {
  const by = new Map();
  for (const b of B) for (const [k, o] of b.objs.map) if (SHARED_KIND.test(o.kind)) (by.get(k) || by.set(k, []).get(k)).push({ b, o });
  const out = [];
  for (const [key, l] of by) {
    if (l.length < 2) continue;
    const v = new Map(); for (const x of l) (v.get(x.o.body) || v.set(x.o.body, []).get(x.o.body)).push(x);
    if (v.size < 2) continue;
    // The version most boxes have is the reference (on a tie, the one on the box with the fewest
    // problems); every other version is shown as a diff against it.
    const best = x => Math.min(...x.map(y => y.b.score));
    const vs = [...v.values()].sort((a, c) => c.length - a.length || best(a) - best(c) || a[0].b.host.localeCompare(c[0].b.host)), base = vs[0][0].o;
    out.push({ key, kind: base.kind, name: base.name, group: DIFF.kindLabel(base.kind), boxes: l.length,
      variants: vs.map((x, i) => { const ops = i ? DIFF.lineDiff(base.lines, x[0].o.lines) : null; return { hosts: x.map(y => y.b.host), boxes: x.map(y => y.b.name), lines: x[0].o.lines, hunks: ops ? DIFF.hunks(ops) : [], adds: ops ? ops.filter(o => o.t === '+').length : 0, dels: ops ? ops.filter(o => o.t === '-').length : 0 }; }) });
  }
  const rank = g => ['iRules', 'Policies', 'Data groups', 'Profiles', 'Persistence profiles', 'Monitors'].indexOf(g) >>> 0;
  return out.sort((a, b) => rank(a.group) - rank(b.group) || a.key.localeCompare(b.key));
}

// Certificate renewals for the whole fleet: each box's plan, and each certificate once with every
// box that uses it. One unit of an HA pair is enough: the change syncs to the other.
function fleetRenewals(F, opts = {}) {
  const days = opts.days ?? 60, now = opts.now || Date.now(), skip = new Map();
  for (const p of F.pairs) skip.set(p.b, p.a);
  const plans = F.boxes.map(b => ({ b, P: SSL.renewalPlan(b.S, { days, now, host: b.host }), via: skip.get(b.name) || '' }));
  const byCn = new Map();
  for (const { b, P, via } of plans) for (const it of P.items) {
    const k = it.cert.cn.toLowerCase(), e = byCn.get(k) || byCn.set(k, { cn: it.cert.cn, soonest: Infinity, uses: [] }).get(k);
    e.soonest = Math.min(e.soonest, it.cert.days);
    e.uses.push({ host: b.host, box: b.name, cert: it.cert.name, days: it.cert.days, exp: it.cert.exp, profiles: it.uses.map(u => fbare(u.profile)), vss: it.cert.vss.map(v => fbare(v.slice(3))), pairedWith: via ? F.boxes.find(x => x.name === via).host : '' });
  }
  const items = [...byCn.values()].sort((a, b) => a.soonest - b.soonest);
  const run = plans.filter(x => x.P.items.length && !x.via);
  const rule = '#'.repeat(78), when = new Date(now).toISOString().slice(0, 10);
  const runbook = !items.length ? '' : `Certificate renewals for ${fplural(F.boxes.length, 'BIG-IP')}, made by the F5 toolkit on ${when}.
Certificates that expire within ${days} days and are used by a profile.
`
    + `Each box has three scripts: run step 1, send the requests to your CA, then run step 2 when the certificates come back. Step 3 undoes step 2.
`
    + `Read every line before you run it.
`
    + run.map(({ b, P }) => { const peer = F.pairs.find(p => p.a === b.name); return `
${rule}
# ${b.host} (${b.name})${peer ? `
# HA pair with ${peer.hosts.find(h => h !== b.host)}: run on the active unit, then sync the device group.` : ''}
${rule}

${P.csrScript}
${P.swapScript}
${P.undoScript}`; }).join('');
  return { days, items, runbook, boxes: run.length };
}
function renewalsCsv(R) {
  const rows = [['certificate', 'host', 'box', 'name', 'expires', 'days left', 'profiles', 'virtual servers', 'renewed with']];
  for (const c of R.items) for (const u of c.uses) rows.push([c.cn, u.host, u.box, fbare(u.cert), new Date(u.exp).toISOString().slice(0, 10), u.days, u.profiles.join(' '), u.vss.join(' '), u.pairedWith]);
  return rows.map(r => r.map(fcell).join(',')).join('\r\n') + '\r\n';
}

// What a saved fleet keeps: host names, versions, finding titles and certificate dates. Not the configs.
const fsig = f => `${f.sev}|${f.title.replace(/-?\d+ days?/g, 'N days').replace(/\d{4}-\d{2}-\d{2}/g, 'DATE')}`;
function fleetSummary(F, at = Date.now()) {
  return { v: 1, at, boxes: F.boxes.map(b => ({ host: b.host, name: b.name, version: b.version, errors: b.H.totals.error, warnings: b.H.totals.warn,
    findings: b.H.all.filter(f => f.sev !== 'info').map(f => ({ s: fsig(f), sev: f.sev, t: f.title })), certs: b.certs.map(c => ({ cn: c.cn, name: c.name, exp: c.exp })) })),
    fleet: F.findings.filter(f => f.sev !== 'info').map(f => ({ s: fsig(f), sev: f.sev, t: f.title })) };
}
function compareFleet(prev, F) {
  const cur = fleetSummary(F), was = new Map(prev.boxes.map(b => [b.host, b])), out = { at: prev.at, added: [], removed: [], boxes: [] };
  const delta = (a, b) => { const sa = new Set(a.map(x => x.s)), sb = new Set(b.map(x => x.s)); return { fresh: b.filter(x => !sa.has(x.s)), fixed: a.filter(x => !sb.has(x.s)) }; };
  for (const b of cur.boxes) {
    const p = was.get(b.host); if (!p) { out.added.push(b.host); continue; }
    const d = delta(p.findings, b.findings), pc = new Map(p.certs.map(c => [c.name, c]));
    const renewed = b.certs.filter(c => pc.has(c.name) && c.exp > pc.get(c.name).exp + 86400000).map(c => ({ cn: c.cn, from: pc.get(c.name).exp, to: c.exp }));
    const replaced = p.certs.filter(c => !b.certs.some(x => x.name === c.name) && b.certs.some(x => x.cn === c.cn && x.exp > c.exp)).map(c => ({ cn: c.cn, from: c.exp, to: Math.max(...b.certs.filter(x => x.cn === c.cn).map(x => x.exp)) }));
    out.boxes.push({ host: b.host, versionFrom: p.version, versionTo: b.version, errors: [p.errors, b.errors], warnings: [p.warnings, b.warnings], fresh: d.fresh, fixed: d.fixed, renewed: [...renewed, ...replaced] });
  }
  for (const p of prev.boxes) if (!cur.boxes.some(b => b.host === p.host)) out.removed.push(p.host);
  const d = delta(prev.fleet, cur.fleet); out.fleetFresh = d.fresh; out.fleetFixed = d.fixed;
  out.changed = out.added.length + out.removed.length + out.fleetFresh.length + out.fleetFixed.length + out.boxes.reduce((n, b) => n + b.fresh.length + b.fixed.length + b.renewed.length + (b.versionFrom !== b.versionTo), 0);
  return out;
}

const fcell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
function fleetCsv(F) {
  const rows = [['host', 'box', 'version', 'errors', 'warnings', 'notes', 'virtual servers', 'next certificate', 'expires', 'days left', 'HA group', 'peers', 'failover', 'sync']];
  for (const b of F.boxes) rows.push([b.host, b.name, b.version, b.H.totals.error, b.H.totals.warn, b.H.totals.info, b.vss.length, b.nextCert ? b.nextCert.cn : '', b.nextCert ? new Date(b.nextCert.exp).toISOString().slice(0, 10) : '', b.nextCert ? b.nextCert.days : '', b.ha.group, b.ha.peers.join(' '), b.ha.failover, b.ha.sync]);
  return rows.map(r => r.map(fcell).join(',')).join('\r\n') + '\r\n';
}
// Tickets for the whole fleet: each box's findings, in one file with one header.
function fleetTickets(F, format) {
  return F.boxes.map((b, i) => { const t = HEALTH.ticketsCsv(b.H, { format, host: b.host, source: b.name }); return i ? t.slice(t.indexOf('\r\n') + 2) : t; }).join('');
}
function fleetMarkdown(F) {
  const sev = { error: 'Error', warn: 'Warning', info: 'Note' };
  return `# Fleet: ${fplural(F.boxes.length, 'BIG-IP')}\n\n| Host | Version | Errors | Warnings | Next certificate | HA |\n|---|---|---|---|---|---|\n`
    + F.boxes.map(b => `| ${b.host} | ${b.version} | ${b.H.totals.error} | ${b.H.totals.warn} | ${b.nextCert ? `${b.nextCert.cn} (${b.nextCert.days} days)` : ''} | ${b.ha.group ? `${b.ha.group} with ${b.ha.peers.join(', ')}` : 'standalone'} |`).join('\n')
    + `\n\n## Across the fleet\n\n${F.findings.map(f => `- **${sev[f.sev]}**: ${f.title}${f.detail ? `\n  ${f.detail}` : ''}`).join('\n') || 'Nothing found.'}\n`;
}
