/* ---------- 5. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
let F = null, view = 'map', query = '', name = '', hl = '', flowQ = { src: '', dst: '', proto: 'tcp', dport: '', target: '' };
const sevOn = { error: true, warn: true, info: true };
const src = $('src');
const hit = (...x) => !query || x.some(s => String(s || '').toLowerCase().includes(query.toLowerCase()));
const worst = ids => { const l = F.findings.filter(f => f.ids.some(i => ids.includes(i))); return l.some(f => f.sev === 'error') ? 'error' : l.some(f => f.sev === 'warn') ? 'warn' : l.length ? 'info' : ''; };
const table = (heads, rows) => rows.length ? `<div class="tbl"><table><tr>${heads.map(h => `<th>${h}</th>`).join('')}</tr>${rows.join('')}</table></div>` : '<p class="dim">None.</p>';
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No firewall config</h2><p>Paste bigip.conf, or the output of tmsh list security firewall, or pick a sample.</p><p>Nothing you load leaves this page.</p></div>`;


const sideText = (s, raw) => { if (s.anyAddr && s.anyPort && !s.vlans.length) return '<span class="dim">any</span>'; const a = [...raw.addresses, ...raw.addrLists.map(n => '@' + bare(n)), ...raw.geo.map(g => 'geo ' + g), ...raw.fqdns], p = [...raw.ports, ...raw.portLists.map(n => '@' + bare(n))];
  return `${a.length ? esc(a.join(', ')) : '<span class="dim">any</span>'}${p.length ? ` : ${esc(p.join(', '))}` : ''}${raw.vlans.length ? ` <span class="dim">on ${esc(raw.vlans.map(bare).join(', '))}</span>` : ''}`; };
function rulesTable(p) {
  return `<div class="tbl" style="margin:0;border:0"><table class="rules"><tr><th>#</th><th>Rule</th><th>Action</th><th>Protocol</th><th>Source</th><th>Destination</th><th>Log</th></tr>${p.flat.map((r, i) => {
    const fs = F.findings.filter(f => f.ids.includes(`rule:${p.name}#${i}`)), dead = fs.some(f => /never matches|redundant/.test(f.title)), sev = fs.some(f => f.sev === 'error') ? 'err' : '';
    if (!hit(r.name, r.via, r.action, r.description, ...r.src.addresses, ...r.dst.addresses, ...r.dst.ports)) return '';
    return `<tr class="${active(r) ? '' : 'off'} ${dead ? 'dead' : ''} ${fs.some(f => f.sev !== 'info' || dead) ? 'flag ' + sev : ''}" title="${esc(fs.map(f => f.title).join('\n'))}"><td class="m">${i + 1}</td><td class="m">${r.via ? `<span class="dim">${esc(r.via.split(' → ').slice(0, -1).join(' → '))} → </span>` : ''}${esc(r.name)}${r.status !== 'enabled' ? ` <span class="dim">(${esc(r.status)})</span>` : r.schedule ? ` <span class="dim">(scheduled)</span>` : ''}${r.listStatus === 'disabled' ? ' <span class="dim">(list disabled)</span>' : ''}</td><td><span class="act ${esc(r.action)}">${esc(r.action || '?')}</span></td><td class="m">${esc(r.proto)}</td><td class="m">${sideText(r.S, r.src)}</td><td class="m">${sideText(r.D, r.dst)}</td><td>${r.log ? 'yes' : '<span class="dim">no</span>'}</td></tr>`;
  }).join('') || '<tr><td colspan="7" class="dim">No rules.</td></tr>'}</table></div>`;
}
function map() {
  const P = $('map'); if (!F || !F.policies.size) { P.innerHTML = F && F.fwCount ? '<p class="dim">No policies, only lists. See the Lists tab.</p>' : empty(); return; }
  const order = ['management', 'global', 'route-domain', 'self', 'virtual'], ctxOf = p => F.contexts.filter(c => c.policy === p.name).sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind));
  const pols = [...F.policies.values()].sort((a, b) => { const r = x => { const c = ctxOf(x); return c.length ? order.indexOf(c[0].kind) : 9; }; return r(a) - r(b); });
  P.innerHTML = `<p class="dim" style="margin-top:0">BIG-IP checks a packet against the global policy, then its route domain's, then the virtual server's or self IP's. <b>accept</b> lets the next context check it, <b>accept-decisively</b> skips the rest, <b>drop</b> and <b>reject</b> stop it. Staged policies only log.${F.defaultAction ? ` Default action (firewall mode): <b>${esc(F.defaultAction)}</b>.` : ''}</p>`
    + pols.map(p => { const c = ctxOf(p), dot = worst([p.id]);
      return `<section class="pol ${hl === p.id ? 'hl' : ''}" id="${esc(p.id)}"><header><span class="dot ${dot}"></span><h3>${esc(p.inline ? 'Management port rules' : bare(p.name))}</h3><span class="where">${c.length ? c.map(x => `${x.stage === 'staged' ? '<span class="stg">staged</span>' : '<span class="enf">enforced</span>'} ${esc(x.label)}`).join(' · ') : 'not used anywhere'}</span></header>${rulesTable(p)}</section>`; }).join('');
  if (hl) { const el = document.getElementById(hl); if (el) el.scrollIntoView({ block: 'center' }); }
}
function tables() {
  const P = $('tbl'); if (!F || !F.fwCount) { P.innerHTML = empty(); return; }
  const used = (kind, n) => [...F.policies.values(), ...F.ruleLists.values()].filter(p => p.rules.some(r => kind === 'rl' ? r.ruleList === n : [r.src, r.dst].some(s => (kind === 'al' ? s.addrLists : s.portLists).includes(n)))).map(p => bare(p.name));
  P.innerHTML = `<h3 style="margin-top:0">Address lists</h3>` + table(['List', 'Addresses', 'Includes', 'Used by'], [...F.addrLists.values()].filter(l => hit(l.name, ...l.addresses)).map(l => `<tr id="${esc(l.id)}"><td class="mono">${esc(bare(l.name))}</td><td class="n">${esc([...l.addresses, ...l.geo.map(g => 'geo ' + g), ...l.fqdns].join(', '))}</td><td class="n">${esc(l.lists.map(bare).join(', '))}</td><td>${esc(used('al', l.name).join(', ')) || '<span class="dim">nothing</span>'}</td></tr>`))
    + `<h3>Port lists</h3>` + table(['List', 'Ports', 'Includes', 'Used by'], [...F.portLists.values()].filter(l => hit(l.name, ...l.ports)).map(l => `<tr id="${esc(l.id)}"><td class="mono">${esc(bare(l.name))}</td><td class="n">${esc(l.ports.join(', '))}</td><td class="n">${esc(l.lists.map(bare).join(', '))}</td><td>${esc(used('pl', l.name).join(', ')) || '<span class="dim">nothing</span>'}</td></tr>`))
    + `<h3>Rule lists</h3>` + ([...F.ruleLists.values()].filter(l => hit(l.name)).map(l => `<section class="pol" id="${esc(l.id)}"><header><h3>${esc(bare(l.name))}</h3><span class="where">used by ${esc(used('rl', l.name).join(', ')) || 'nothing'}</span></header>${rulesTable(l)}</section>`).join('') || '<p class="dim">None.</p>')
    + `<h3>Where policies apply</h3>` + table(['Context', 'Policy', 'Mode'], F.contexts.map(c => `<tr><td>${esc(c.label)}</td><td>${F.policies.has(c.policy) ? `<button class="link" data-show="${esc(F.policies.get(c.policy).id)}">${esc(bare(c.policy))}</button>` : esc(bare(c.policy))}</td><td>${c.stage === 'staged' ? '<span class="stg">staged</span>' : '<span class="enf">enforced</span>'}</td></tr>`));
}
function flow() {
  const P = $('flow'); if (!F || !F.fwCount) { P.innerHTML = empty(); return; }
  const q = flowQ, r = q.src && q.dst ? flowTest(F, q) : null;
  const targets = [['', 'Find it from the destination'], ...F.vss.map(v => [v.name, 'Virtual server ' + bare(v.name)]), ...(F.mgmt ? [['management', 'Management port']] : [])];
  P.innerHTML = `<form class="flowf" id="flowf" autocomplete="off">
    <label>Source IP<input type="text" name="src" value="${esc(q.src)}" placeholder="203.0.113.10" spellcheck="false"></label>
    <label>Destination IP<input type="text" name="dst" value="${esc(q.dst)}" placeholder="10.1.10.100" spellcheck="false"></label>
    <label>Protocol<select name="proto">${['tcp', 'udp', 'icmp'].map(p => `<option ${p === q.proto ? 'selected' : ''}>${p}</option>`).join('')}</select></label>
    <label>Destination port<input type="text" name="dport" value="${esc(q.dport)}" inputmode="numeric" placeholder="443"></label>
    <label>To<select name="target">${targets.map(([v, t]) => `<option value="${esc(v)}" ${v === q.target ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select></label>
  </form>` + (!r ? '<p class="dim">Enter a source and destination to follow a packet through every policy that applies to it.</p>' : r.error ? `<p class="lookr bad">${esc(r.error)}</p>`
    : `<div class="verdict ${/^allowed/.test(r.verdict) ? 'allowed' : /block|drop|reject/.test(r.verdict) ? 'blocked' : ''}">${esc(r.verdict[0].toUpperCase() + r.verdict.slice(1))}</div><ol class="steps">${r.steps.map(s => `<li class="${s.s}">${esc(s.t)}</li>`).join('')}</ol><p class="dim" style="margin-top:12px">This follows the rules in the config. It cannot check geolocation, FQDN lists, schedules, iRules or what other modules (port lockdown, LTM) do with the packet.</p>`);
}
function findings() {
  const P = $('fi'); if (!F) { P.innerHTML = empty(); return; }
  const c = s => F.findings.filter(f => f.sev === s).length, chip = (s, t) => `<button data-sev="${s}" aria-pressed="${sevOn[s]}"><span class="sev ${s}">${t}</span> ${c(s)}</button>`;
  const l = F.findings.filter(f => sevOn[f.sev] && hit(f.title, f.detail));
  P.innerHTML = `<div class="chips">${chip('error', 'Errors')}${chip('warn', 'Warnings')}${chip('info', 'Notes')}</div>` + (l.length ? `<ul class="iss">${l.map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}${f.ids[0] ? `<div class="row"><button class="link" data-show="${esc(f.ids[0])}">Show</button></div>` : ''}</li>`).join('')}</ul>` : `<p class="dim">${F.findings.length ? 'Nothing matches these filters.' : 'No findings.'}</p>`);
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  for (const [v, id] of [['map', 'vMap'], ['tbl', 'vTbl'], ['flow', 'vFlow'], ['fi', 'vFi']]) $(id).hidden = view !== v;
  const e = F ? F.findings.filter(f => f.sev === 'error').length : 0, w = F ? F.findings.filter(f => f.sev === 'warn').length : 0;
  $('nFi').textContent = e || w || 0; $('nFi').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
  ({ map, tbl: tables, flow, fi: findings })[view]();
}
function load() {
  F = buildFw(src.value); hl = '';
  if (!flowQ.dst && F.vss.length) { const v = F.vss[0]; flowQ = { src: '203.0.113.10', dst: v.ip, proto: /udp/.test(v.proto) ? 'udp' : 'tcp', dport: /^\d+$/.test(v.port) ? v.port : '', target: '' }; }
  $('stat').innerHTML = src.value.trim() ? `<p>${plural(F.policies.size, 'policy', 'policies')}, ${plural(F.ruleLists.size, 'rule list')}, ${plural(F.addrLists.size, 'address list')}, ${plural(F.portLists.size, 'port list')}, used in ${plural(F.contexts.length, 'place')}.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; hl = ''; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-show],[data-sev]'); if (!t) return;
  if (t.dataset.show) { hl = t.dataset.show; view = /^(al|pl|rl):/.test(hl) ? 'tbl' : 'map'; query = ''; $('q').value = ''; render(); if (view === 'tbl') { const el = document.getElementById(hl); if (el) { el.scrollIntoView({ block: 'center' }); el.style.outline = '2px solid #fff'; } } }
  else if (t.dataset.sev) { sevOn[t.dataset.sev] = !sevOn[t.dataset.sev]; findings(); }
});
let fk; document.addEventListener('input', e => { const f = e.target.closest('#flowf'); if (!f) return; clearTimeout(fk); fk = setTimeout(() => { const el = e.target, nm = el.name, pos = el.selectionStart; flowQ = Object.fromEntries(new FormData(f)); flow(); const again = $('flowf').elements[nm]; if (again && again.setSelectionRange && pos !== null) { again.focus(); again.setSelectionRange(pos, pos); } }, 300); });
document.addEventListener('change', e => { const f = e.target.closest('#flowf'); if (f && e.target.tagName === 'SELECT') { flowQ = Object.fromEntries(new FormData(f)); flow(); } });
document.addEventListener('submit', e => { if (e.target.id === 'flowf') { e.preventDefault(); flowQ = Object.fromEntries(new FormData(e.target)); flow(); } });
$('q').oninput = e => { query = e.target.value.trim(); hl = ''; render(); };
addEventListener('keydown', e => { if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') $('exp').open = false; });
let deb; src.addEventListener('input', () => { clearTimeout(deb); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); name = ''; deb = setTimeout(load, 400); });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
const setText = (t, label) => { src.value = t; src.scrollTop = 0; name = label || ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); load(); };
$('clear').onclick = () => { setText(''); src.focus(); };
async function files(fs) {
  const out = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it.` : `${f.name} is an archive. Extract bigip.conf first.`); return; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; }
    out.push(t);
  }
  if (out.length) { setText(out.join('\n').replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''), fs.map(f => f.name).join(', ')); BUS.loaded(src.value, name); }
}
$('file').onchange = e => { files([...e.target.files]); e.target.value = ''; };
let depth = 0; const hasF = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
addEventListener('dragenter', e => { if (hasF(e)) { e.preventDefault(); depth++; $('drop').hidden = false; } });
addEventListener('dragover', e => { if (hasF(e)) e.preventDefault(); });
addEventListener('dragleave', e => { if (hasF(e) && --depth <= 0) { depth = 0; $('drop').hidden = true; } });
addEventListener('drop', e => { if (!hasF(e)) return; e.preventDefault(); depth = 0; $('drop').hidden = true; files([...e.dataTransfer.files]); });
let tt; const toast = m => { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(tt); tt = setTimeout(() => $('toast').hidden = true, 3500); };
let dl = null; if (window.claude && claude.use) claude.use('downloads').then(d => dl = d, () => {});
async function save(filename, data, type) {
  $('exp').open = false; const blob = new Blob([data], { type });
  if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
$('xMd').onclick = () => F && F.fwCount ? save((name.split(',')[0] || 'bigip').replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_') + '-firewall.md', fwMarkdown(F), 'text/markdown') : (toast('Load a config first.'), $('exp').open = false);
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = FW_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; setText(FW_SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
setText(FW_SAMPLES[0].text, FW_SAMPLES[0].name);

// Toolkit: a config from another tab or the Start page.
BUS.attach({ tool: 'afm', kind: 'config', input: src, getText: () => src.value, samples: FW_SAMPLES.map(s => s.text), accepts: t => /^security firewall /m.test(t) || /fw-(enforced|staged)-policy/.test(t), load: (t, n) => setText(t, n),
  focus: f => { const id = String(f.id || ''); if (/^(pol|al|pl|rl):/.test(id) && document.getElementById(id) !== undefined) { hl = id; view = /^pol:/.test(id) ? 'map' : 'tbl'; render(); const el = document.getElementById(id); if (el) { el.scrollIntoView({ block: 'center' }); if (view === 'tbl') el.style.outline = '2px solid #fff'; } } else { view = 'fi'; render(); } } });
