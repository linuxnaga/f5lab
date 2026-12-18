/* ---------- 3. Interface ---------- */
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
let F = null, boxes = [], view = 'map', query = '', sample = '', days = 60, R = null, cmp = null;
const sevOn = { error: true, warn: true, info: true };
const hit = (...x) => !query || x.some(s => String(s || '').toLowerCase().includes(query.toLowerCase()));
const day = t => new Date(t).toISOString().slice(0, 10);
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No boxes yet</h2><p>Drop the UCS or qkview files of your BIG-IPs on the Start page and choose "Fleet view", open plain configs here, or pick the sample.</p><p>Nothing you load leaves this page.</p></div>`;
const open = b => `<button class="link" data-open="${esc(b.name)}">Open</button>`;
function boxList() { $('boxes').innerHTML = boxes.map((b, i) => `<li><span title="${esc(b.name)}">${esc(b.name)}</span><small class="dim">${b.files.length} file${b.files.length === 1 ? '' : 's'}</small><button class="link" data-rm="${i}" aria-label="Remove ${esc(b.name)}">Remove</button></li>`).join('') || '<li class="dim">None yet.</li>'; }
function boxesView() {
  const P = $('map'); if (!F || !F.boxes.length) { P.innerHTML = empty(); return; }
  const soon = F.boxes.filter(b => b.nextCert && b.nextCert.days < 30).length, l = [...F.boxes].sort((a, b) => b.score - a.score).filter(b => hit(b.host, b.name, b.version, b.ha.group));
  const max = Math.max(1, ...F.boxes.map(b => b.score));
  P.innerHTML = `<div class="kpis"><div class="kpi"><b>${F.totals.boxes}</b><span>BIG-IPs</span></div><div class="kpi"><b style="color:var(--err)">${F.totals.errors}</b><span>errors</span></div><div class="kpi"><b style="color:var(--warn)">${F.totals.warnings}</b><span>warnings</span></div><div class="kpi"><b>${soon}</b><span>certificates due in 30 days</span></div><div class="kpi"><b>${F.pairs.length}</b><span>HA pairs</span></div><div class="kpi"><b>${F.versions.length}</b><span>versions</span></div></div>`
    + `<div class="tbl"><table><tr><th>Host</th><th>Version</th><th>Health</th><th>Next certificate</th><th>HA</th><th>Virtual servers</th><th></th></tr>${l.map(b => `<tr><td class="mono">${esc(b.host)}<br><span class="dim">${esc(b.name)}</span></td><td class="n">${esc(b.version || '?')}</td><td><span class="bar0" style="width:${Math.round(60 * b.score / max)}px;background:${b.H.totals.error ? 'var(--err)' : b.H.totals.warn ? 'var(--warn)' : '#3ecf8e'}"></span>${b.H.totals.error} E · ${b.H.totals.warn} W</td><td class="n">${b.nextCert ? `${esc(b.nextCert.cn)}<br><span style="color:${b.nextCert.days < 0 ? 'var(--err)' : b.nextCert.days < 30 ? 'var(--warn)' : 'inherit'}">${day(b.nextCert.exp)} (${b.nextCert.days < 0 ? `${-b.nextCert.days} days ago` : `${b.nextCert.days} days`})</span>` : '<span class="dim">none</span>'}</td><td class="n">${b.ha.group ? `${esc(b.ha.group)} with ${esc(b.ha.peers.join(', '))}` : '<span class="dim">standalone</span>'}${b.ha.failover ? `<br>${esc(b.ha.failover)}${b.ha.sync ? `, ${esc(b.ha.sync)}` : ''}` : ''}</td><td class="n">${b.vss.length}</td><td>${open(b)}</td></tr>`).join('')}</table></div>`
    + '<p class="dim">Health is the health report run on each box. "Open" loads that box into the toolkit, starting with its health report.</p>';
}
function acrossView() {
  const P = $('tbl'); if (!F || !F.boxes.length) { P.innerHTML = empty(); return; }
  const list = l => l.length ? `<ul class="iss">${l.map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}</li>`).join('')}</ul>` : '<p class="dim">Nothing found.</p>';
  P.innerHTML = `<h3 style="margin-top:0">Findings across the fleet</h3>${list(F.findings.filter(f => hit(f.title, f.detail)))}`
    + differView()
    + renewView()
    + `<h3>HA pairs</h3>${F.pairs.length ? `<div class="tbl"><table><tr><th>Pair</th><th>Problems</th><th>First ones</th></tr>${F.pairs.map(p => `<tr><td class="mono">${esc(p.hosts.join(' + '))}</td><td>${p.errors} E · ${p.warnings} W</td><td>${esc(p.top.join('; ')) || '<span class="dim">none</span>'}</td></tr>`).join('')}</table></div><p class="dim">The HA pair check tab has the details: open both boxes there.</p>` : '<p class="dim">No two boxes list each other as devices.</p>'}`
    + `<h3>Virtual server addresses on more than one box</h3>${F.vips.length ? `<div class="tbl"><table><tr><th>Address</th><th>On</th><th></th></tr>${F.vips.map(v => `<tr><td class="n">${esc(v.addr)}${v.rd ? `%${v.rd}` : ''}</td><td class="n">${esc(v.users.map(u => `${u.host} (${fbare(u.vs)})`).join(', '))}</td><td>${v.unrelated ? '<span class="sev warn">not one pair</span>' : '<span class="dim">HA pair</span>'}</td></tr>`).join('')}</table></div>` : '<p class="dim">None.</p>'}`
    + `<h3>Certificates on more than one box</h3>${F.certs.length ? `<div class="tbl"><table><tr><th>Name</th><th>Where, soonest first</th></tr>${F.certs.map(c => `<tr><td class="n">${esc(c.cn)}</td><td class="n">${c.users.map(u => `${esc(u.host)}: ${day(u.exp)} (${u.days} days)${u.used ? '' : ' <span class="dim">unused</span>'}`).join('<br>')}</td></tr>`).join('')}</table></div>` : '<p class="dim">None.</p>'}`
    + `<h3>Versions</h3><div class="tbl"><table><tr><th>Version</th><th>Boxes</th></tr>${F.versions.map(v => `<tr><td class="n">${esc(v.version)}</td><td class="n">${esc(v.hosts.join(', '))}</td></tr>`).join('')}</table></div>`;
}
function differView() {
  const l = F.differ.filter(d => hit(d.name, d.group, ...d.variants.flatMap(v => v.hosts)));
  if (!F.differ.length) return '<h3>Settings that differ between boxes</h3><p class="dim">iRules, profiles, monitors, persistence profiles, data groups and policies with the same name have the same contents on every box.</p>';
  const pre = (lines, v) => v.hunks.map(h => h.ops.map(o => o.t === '+' ? `<span class="a">+ ${esc(v.lines[o.b])}</span>` : o.t === '-' ? `<span class="d">- ${esc(lines[o.a])}</span>` : `<span class="g">  ${esc(lines[o.a])}</span>`).join('\n')).join('\n<span class="g">  …</span>\n');
  return `<h3>Settings that differ between boxes</h3><p class="dim">Objects with the same name and different contents. The reference is the version most boxes have (on a tie, the one on the box with the fewest problems); the others are shown as changes from it.</p>`
    + l.map(d => `<details class="dv"><summary><b>${esc(fbare(d.name))}</b> <span class="dim">${esc(d.kind)}</span> · ${d.variants.length} versions on ${d.boxes} boxes</summary>`
      + `<pre><span class="g">Reference, on ${esc(d.variants[0].hosts.join(', '))}</span></pre>`
      + d.variants.slice(1).map(v => `<pre><span class="g">On ${esc(v.hosts.join(', '))}: ${v.adds} added, ${v.dels} removed</span>\n${pre(d.variants[0].lines, v)}</pre>`).join('') + '</details>').join('');
}
function renewView() {
  R = fleetRenewals(F, { days });
  const head = `<h3>Certificate renewals</h3><p class="dim">Certificates used by a profile that expire within <input id="rdays" class="rnum" type="number" min="0" max="3650" value="${days}" aria-label="Days"> days. Each is listed once with every box that has it. The export menu has each box's scripts (new key and request, install and swap, undo); for an HA pair, one unit's.</p>`;
  if (!R.items.length) return head + '<p class="dim">None.</p>';
  return head + `<div class="tbl"><table><tr><th>Certificate</th><th>Where</th><th>Profiles</th><th>Virtual servers</th></tr>${R.items.map(c => `<tr><td class="n">${esc(c.cn)}</td><td class="n">${c.uses.map(u => `${esc(u.host)}: <span style="color:${u.days < 0 ? 'var(--err)' : u.days < 30 ? 'var(--warn)' : 'inherit'}">${u.days < 0 ? `expired ${-u.days} days ago` : `${u.days} days`}</span>${u.pairedWith ? ` <span class="dim">(renewed with ${esc(u.pairedWith)})</span>` : ''}`).join('<br>')}</td><td class="n">${esc([...new Set(c.uses.flatMap(u => u.profiles))].join(', '))}</td><td class="n">${esc([...new Set(c.uses.flatMap(u => u.vss))].join(', ')) || '<span class="dim">none</span>'}</td></tr>`).join('')}</table></div>`;
}
const SKEY = 'f5tk.fleet.saved';
const savedList = () => { try { const l = JSON.parse(localStorage.getItem(SKEY) || '[]'); return Array.isArray(l) ? l.filter(x => x && x.v === 1 && Array.isArray(x.boxes)) : []; } catch { return []; } };
const storeSaved = l => { try { if (l.length) localStorage.setItem(SKEY, JSON.stringify(l)); else localStorage.removeItem(SKEY); return true; } catch { return false; } };
const when = t => { const d = new Date(t), p = n => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`; };   // local time
function savedView() {
  const l = savedList();
  $('saved').innerHTML = l.map((s, i) => `<li><span title="${esc(s.boxes.map(b => b.host).join(', '))}">${esc(when(s.at))} · ${s.boxes.length} boxes</span><button class="link" data-cmp="${i}">Compare</button><button class="link" data-del="${i}" aria-label="Delete the fleet saved ${esc(when(s.at))}">Delete</button></li>`).join('') || '<li class="dim">Nothing saved.</li>';
}
function changesView() {
  const P = $('ch'); if (!F || !F.boxes.length) { P.innerHTML = empty(); return; }
  if (!cmp) { P.innerHTML = `<p class="dim">Save the fleet (in the side panel), load it again another day, and choose "Compare" to see what changed: boxes added or gone, upgrades, new and fixed findings, certificates renewed.</p>`; return; }
  const C = compareFleet(cmp, F), li = (l, cls) => l.map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.t)}</span>${cls ? `<span class="atag">${cls}</span>` : ''}</div></li>`).join('');
  const box = b => { const parts = [];
    if (b.versionFrom !== b.versionTo) parts.push(`<p>Version ${esc(b.versionFrom || '?')} → ${esc(b.versionTo || '?')}</p>`);
    if (b.renewed.length) parts.push(`<p>Renewed: ${b.renewed.map(r => `${esc(r.cn)} (${day(r.from)} → ${day(r.to)})`).join(', ')}</p>`);
    if (b.fresh.length) parts.push(`<ul class="iss">${li(b.fresh, 'new')}</ul>`);
    if (b.fixed.length) parts.push(`<ul class="iss">${li(b.fixed, 'fixed')}</ul>`);
    return parts.length && hit(b.host, ...b.fresh.map(f => f.t), ...b.fixed.map(f => f.t)) ? `<h3>${esc(b.host)} <span class="dim">${b.errors[0]} → ${b.errors[1]} errors, ${b.warnings[0]} → ${b.warnings[1]} warnings</span></h3>${parts.join('')}` : ''; };
  P.innerHTML = `<p>Compared with the fleet saved ${esc(when(C.at))}. ${C.changed ? fplural(C.changed, 'change') + '.' : 'Nothing changed.'} <button class="link" id="unc">Stop comparing</button></p>`
    + (C.added.length ? `<p>New boxes: ${esc(C.added.join(', '))}</p>` : '') + (C.removed.length ? `<p>Not loaded now: ${esc(C.removed.join(', '))}</p>` : '')
    + (C.fleetFresh.length || C.fleetFixed.length ? `<h3>Across the fleet</h3><ul class="iss">${li(C.fleetFresh, 'new')}${li(C.fleetFixed, 'fixed')}</ul>` : '')
    + C.boxes.map(box).join('');
}
function findingsView() {
  const P = $('fi'); if (!F || !F.boxes.length) { P.innerHTML = empty(); return; }
  const all = F.boxes.flatMap(b => b.H.all.map(f => ({ ...f, host: b.host })));
  const c = s => all.filter(f => f.sev === s).length, chip = (s, t) => `<button data-sev="${s}" aria-pressed="${sevOn[s]}"><span class="sev ${s}">${t}</span> ${c(s)}</button>`;
  const l = all.filter(f => sevOn[f.sev] && hit(f.title, f.detail, f.host));
  P.innerHTML = `<div class="chips">${chip('error', 'Errors')}${chip('warn', 'Warnings')}${chip('info', 'Notes')}</div>` + (l.length ? `<ul class="iss">${l.slice(0, 2000).map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="atag">${esc(f.host)}</span><span class="t">${esc(f.title)}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}${explainHtml(f.title)}</li>`).join('')}</ul>${l.length > 2000 ? `<p class="dim">Showing 2000 of ${l.length}. Filter, or export the tickets for all of them.</p>` : ''}` : '<p class="dim">Nothing matches these filters.</p>');
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; $('vFi').hidden = view !== 'fi'; $('vCh').hidden = view !== 'ch';
  const c = F && cmp ? compareFleet(cmp, F).changed : 0; $('nCh').textContent = cmp ? c : ''; $('nCh').className = 'cnt' + (c ? ' w' : ' z');
  const n = F ? F.findings.filter(f => f.sev !== 'info').length : 0; $('nFi').textContent = n; $('nFi').className = 'cnt' + (n ? ' w' : ' z');
  ({ map: boxesView, tbl: acrossView, fi: findingsView, ch: changesView })[view]();
}
function load() {
  F = boxes.length ? buildFleet(boxes) : null; boxList();
  $('stat').innerHTML = F ? `<p>${fplural(F.boxes.length, 'BIG-IP')}, ${F.totals.errors} errors.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => {
  if (e.target.id === 'unc') { cmp = null; render(); return; }
  const t = e.target.closest('[data-rm],[data-open],[data-sev],[data-cmp],[data-del]'); if (!t) return;
  if (t.dataset.rm) { boxes.splice(+t.dataset.rm, 1); load(); }
  else if (t.dataset.cmp) { const s = savedList()[+t.dataset.cmp]; if (!s) return; if (!F || !F.boxes.length) { toast('Load the fleet first, then compare.'); return; } cmp = s; view = 'ch'; render(); }
  else if (t.dataset.del) { const l = savedList(), [gone] = l.splice(+t.dataset.del, 1); storeSaved(l); if (cmp && gone && cmp.at === gone.at) cmp = null; savedView(); render(); }
  else if (t.dataset.sev) { sevOn[t.dataset.sev] = !sevOn[t.dataset.sev]; findingsView(); }
  else { const b = F.boxes.find(x => x.name === t.dataset.open); if (!b) return; if (!BUS.embedded) { toast('Open the toolkit to load a box into its tabs.'); return; } BUS.deliver('health', { text: b.config, name: b.host, pair: [{ name: b.host, text: b.config }, ...(b.state ? [{ name: `tmsh show (${b.host})`, text: b.state }] : [])] }); }
});
document.addEventListener('change', e => { if (e.target.id !== 'rdays') return; const n = Math.round(+e.target.value); if (!(n >= 0 && n <= 3650)) return; days = n; acrossView(); $('rdays').focus(); });
$('saveF').onclick = () => {
  if (!F || !F.boxes.length) { toast('Load some boxes first.'); return; }
  const l = [fleetSummary(F), ...savedList()].slice(0, 10);
  toast(storeSaved(l) ? 'Saved in this browser. Load the fleet again another day and choose Compare.' : 'This browser does not allow saving here.'); savedView();
};
savedView();
$('q').oninput = e => { query = e.target.value.trim(); render(); };
$('clear').onclick = () => { boxes = []; sample = ''; for (const x of $('samples').children) x.setAttribute('aria-pressed', false); load(); };
async function files(fs) {
  if (sample) { boxes = []; sample = ''; for (const x of $('samples').children) x.setAttribute('aria-pressed', false); }
  const read = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop the archives on the Start page and choose "Fleet view".` : `${f.name} is an archive. Extract the configs first.`); continue; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); continue; }
    read.push({ name: f.name, text: t.replace(/\r\n?/g, '\n').replace(/^\uFEFF/, '') });
  }
  for (const g of groupBoxes(read)) { const ex = boxes.find(b => b.name === g.name); if (ex) ex.files.push(...g.files); else boxes.push(g); }
  load();
}
$('file').onchange = e => { files([...e.target.files]); e.target.value = ''; };
PAGE.onDrop(fs => files(fs));
const base = () => `fleet-${new Date().toISOString().slice(0, 10)}`, ready = () => { if (F && F.boxes.length) return true; toast('Load some boxes first.'); PAGE.closeMenu(); return false; };
$('xMd').onclick = () => ready() && save(base() + '.md', fleetMarkdown(F), 'text/markdown');
$('xCsv').onclick = () => ready() && save(base() + '.csv', fleetCsv(F), 'text/csv');
$('xJira').onclick = () => ready() && save(base() + '-jira-tickets.csv', fleetTickets(F, 'jira'), 'text/csv');
$('xSnow').onclick = () => ready() && save(base() + '-servicenow-incidents.csv', fleetTickets(F, 'servicenow'), 'text/csv');
const renewals = () => { const X = fleetRenewals(F, { days }); if (!X.items.length) { toast(`No certificate used by a profile expires within ${days} days.`); PAGE.closeMenu(); return null; } return X; };
$('xRenew').onclick = () => { if (!ready()) return; const X = renewals(); if (X) save(base() + '-certificate-renewals.txt', X.runbook, 'text/plain'); };
$('xRenewCsv').onclick = () => { if (!ready()) return; const X = renewals(); if (X) save(base() + '-certificate-renewals.csv', renewalsCsv(X), 'text/csv'); };

$('samples').innerHTML = FLEET_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = FLEET_SAMPLES.find(x => x.name === b.dataset.s); boxes = s.boxes.map(x => ({ name: x.name, files: x.files.map(f => ({ ...f })) })); sample = s.name; for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); load(); if (innerWidth <= 1000) PAGE.showCfg(false); };
$('samples').children[0].click();

// Toolkit: the Start page sends every file of every archive dropped.
BUS.attach({ tool: 'fleet', kind: 'fleet', input: $('src'), getText: () => '', samples: [], accepts: () => false,
  load: (t, n) => files([new File([t], n || 'config.conf')]),
  loadPair: fs => { boxes = groupBoxes(fs.map(f => ({ name: f.name, text: f.text }))); sample = ''; for (const x of $('samples').children) x.setAttribute('aria-pressed', false); view = 'map'; load(); },
  pairNote: fs => `${groupBoxes(fs).length} boxes loaded.` });
