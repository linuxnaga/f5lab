/* ---------- 5. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
let N = null, view = 'map', query = '', name = '', hl = '', lastLook = '', lastRd = '0';
const sevOn = { error: true, warn: true, info: true };
const src = $('src');
const hit = (...x) => !query || x.some(s => String(s || '').toLowerCase().includes(query.toLowerCase()));
const worst = ids => { const l = N.findings.filter(f => f.ids.some(i => ids.includes(i))); return l.some(f => f.sev === 'error') ? 'error' : l.some(f => f.sev === 'warn') ? 'warn' : l.length ? 'info' : ''; };
const table = (heads, rows) => rows.length ? `<div class="tbl"><table><tr>${heads.map(h => `<th>${h}</th>`).join('')}</tr>${rows.join('')}</table></div>` : '<p class="dim">None.</p>';
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No network config</h2><p>Paste bigip_base.conf, or the output of tmsh list net, or pick a sample.</p><p>Nothing you load leaves this page.</p></div>`;

function lookBox() {
  const rds = [...new Set([0, ...[...N.rds.values()].map(r => r.num)])].sort((a, b) => a - b);
  const r = lastLook ? lookup(N, lastLook, +lastRd) : null;
  return `<form class="look" id="lookf" autocomplete="off"><label>Where does traffic to this address go?<input id="lookIp" type="text" value="${esc(lastLook)}" placeholder="e.g. 10.1.30.20 or 8.8.8.8" spellcheck="false"></label>${rds.length > 1 ? `<label>Route domain<select id="lookRd">${rds.map(x => `<option ${String(x) === lastRd ? 'selected' : ''}>${x}</option>`).join('')}</select></label>` : ''}</form>`
    + (r ? `<div class="lookr ${r.error || r.kind === 'none' || /does not work/.test(r.text || '') ? 'bad' : 'good'}">${esc(r.error || r.text)}${r.vlan ? ` <button class="link" data-show="${esc('vlan:' + r.vlan)}">Show VLAN ${esc(bare(r.vlan))}</button>` : ''}</div>` : '');
}
function map() {
  const P = $('map'); if (!N || !N.netCount) { P.innerHTML = empty(); return; }
  const trunkOf = new Map(); for (const t of N.trunks.values()) for (const m of t.members) trunkOf.set(m, t.name);
  const users = new Map(); for (const v of N.vlans.values()) for (const i of v.ifs) (users.get(i.name) || users.set(i.name, []).get(i.name)).push(`${bare(v.name)}${i.tagged ? ` (${v.tag || 'tagged'})` : ' (untagged)'}`);
  const phys = [...new Set([...N.ifaces.keys(), ...N.trunks.keys(), ...users.keys()])].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const chip = n => { const t = N.trunks.get(n), f = N.ifaces.get(n), u = users.get(n) || [];
    return `<div class="chip ${f && f.disabled ? 'off' : ''} ${trunkOf.has(n) && u.length ? 'bad' : ''}"><b>${esc(n)}</b><span class="dim">${t ? `trunk of ${esc(t.members.join(', '))}${t.lacp ? ', LACP' : ''}` : trunkOf.has(n) ? `in trunk ${esc(trunkOf.get(n))}` : f && f.media ? esc(f.media) : 'interface'}${f && f.disabled ? ', disabled' : ''}</span>${u.length ? `<span>${esc(u.join(', '))}</span>` : '<span class="dim">no VLAN</span>'}</div>`; };
  const vlans = [...N.vlans.values()].filter(v => hit(v.name, v.tag, ...N.selfs.filter(s => s.vlan === v.name).map(s => s.address)));
  const card = v => {
    const selfs = N.selfs.filter(s => s.vlan === v.name), nets = new Map();
    for (const s of selfs) { const k = s.a ? netText(s.a) : s.address; (nets.get(k) || nets.set(k, []).get(k)).push(s); }
    const routes = N.routes.filter(r => r.via === v.name), vs = N.vsOn.get(v.name) || [], dot = worst([v.id, ...selfs.map(s => s.id), ...routes.map(r => r.id)]);
    return `<div class="vcard ${hl === v.id ? 'hl' : ''}" id="${esc(v.id)}"><h3><span class="dot ${dot}"></span>${esc(bare(v.name))}${v.tunnel ? ' <span class="tag">tunnel</span>' : ''}</h3>`
      + `<div class="sub">${v.tag ? `tag ${esc(v.tag)} · ` : ''}route domain ${N.rdOf(v.name)}${v.mtu ? ` · MTU ${esc(v.mtu)}` : ''}${v.ifs.length ? ` · on ${esc(v.ifs.map(i => i.name + (i.tagged ? ' (tagged)' : '')).join(', '))}` : ''}</div>`
      + ([...nets].map(([k, l]) => `<div class="sn"><span class="net">${esc(k)}</span>${l.map(s => `<span class="ip">${esc(s.a ? s.a.text : s.address)}${s.a && s.a.rd !== null ? `%${s.a.rd}` : ''} ${s.floating ? `<span class="fl">floating ${esc(bare(s.tg))}</span>` : '<span class="lo">this unit</span>'} <span class="dim">lockdown: ${esc(s.allow)}</span></span>`).join('')}</div>`).join('') || '<div class="sub">No self IP.</div>')
      + (routes.length ? `<div>${routes.map(r => `<div class="rt">→ ${esc(r.a ? netText(r.a) : r.network)} via ${esc(r.g ? r.g.text : r.gw)} <span class="dim">(${esc(bare(r.name))})</span></div>`).join('')}</div>` : '')
      + (vs.length ? `<div class="sub">${plural(vs.length, 'virtual server')} listen here: ${esc(vs.slice(0, 6).map(bare).join(', '))}${vs.length > 6 ? ' and more' : ''}</div>` : '') + '</div>';
  };
  const lost = N.routes.filter(r => r.g && !r.via);
  P.innerHTML = lookBox() + `<h3 style="margin-top:0">Interfaces and trunks</h3><div class="phys">${phys.map(chip).join('') || '<span class="dim">None listed.</span>'}</div>`
    + `<h3>VLANs (${vlans.length})</h3><div class="vgrid">${vlans.map(card).join('')}</div>`
    + (lost.length ? `<h3>Routes whose gateway is on no VLAN</h3><div class="vgrid"><div class="vcard" style="border-left-color:var(--err)">${lost.map(r => `<div class="rt" style="color:var(--err)">→ ${esc(r.a ? netText(r.a) : r.network)} via ${esc(r.gw)} <span class="dim">(${esc(bare(r.name))})</span></div>`).join('')}</div></div>` : '')
    + (N.mgmt ? `<p class="dim" style="margin-top:14px">Management port: ${esc(N.mgmt.address)}${N.mgmtRoutes.length ? `, routes ${esc(N.mgmtRoutes.map(r => `${r.network} via ${r.gw}`).join(', '))}` : ''}.</p>` : '');
  if (hl) { const el = document.getElementById(hl); if (el) el.scrollIntoView({ block: 'center' }); }
}
function tables() {
  const P = $('tbl'); if (!N || !N.netCount) { P.innerHTML = empty(); return; }
  P.innerHTML = `<h3 style="margin-top:0">Self IPs</h3>` + table(['Self IP', 'Address', 'VLAN', 'Route domain', 'Traffic group', 'Port lockdown'], N.selfs.filter(s => hit(s.name, s.address, s.vlan)).map(s => `<tr><td class="mono">${esc(bare(s.name))}</td><td class="n">${esc(s.address)}</td><td><button class="link" data-show="${esc('vlan:' + s.vlan)}">${esc(bare(s.vlan))}</button></td><td class="n">${s.rd}</td><td>${s.floating ? `<span class="fl">${esc(bare(s.tg))}</span>` : '<span class="lo">local only</span>'}</td><td class="n">${esc(s.allow)}</td></tr>`))
    + `<h3>Routes</h3>` + table(['Route', 'Network', 'Next hop', 'Via VLAN', 'Route domain'], N.routes.filter(r => hit(r.name, r.network, r.gw)).map(r => `<tr><td class="mono">${esc(bare(r.name))}</td><td class="n">${esc(r.a ? netText(r.a) : r.network)}</td><td class="n">${esc(r.gw || (r.pool ? 'pool ' + bare(r.pool) : r.iface ? 'interface ' + r.iface : r.blackhole ? 'blackhole' : ''))}</td><td>${r.via ? `<button class="link" data-show="${esc('vlan:' + r.via)}">${esc(bare(r.via))}</button>` : r.g ? '<span style="color:var(--err)">none</span>' : ''}</td><td class="n">${r.rd}</td></tr>`))
    + `<h3>VLANs</h3>` + table(['VLAN', 'Tag', 'Interfaces', 'Route domain', 'Self IPs', 'Virtual servers'], [...N.vlans.values()].filter(v => hit(v.name, v.tag)).map(v => `<tr><td><button class="link" data-show="${esc(v.id)}">${esc(bare(v.name))}</button></td><td class="n">${esc(v.tag)}</td><td class="n">${esc(v.ifs.map(i => i.name + (i.tagged ? ' (t)' : '')).join(', '))}</td><td class="n">${N.rdOf(v.name)}</td><td class="n">${N.selfs.filter(s => s.vlan === v.name).length}</td><td class="n">${(N.vsOn.get(v.name) || []).length || ''}</td></tr>`))
    + `<h3>Route domains</h3>` + table(['Route domain', 'ID', 'VLANs', 'Parent', 'Strict'], [...N.rds.values()].map(r => `<tr><td class="mono">${esc(bare(r.name))}</td><td class="n">${r.num}</td><td class="n">${esc(r.vlans.map(bare).join(', '))}</td><td class="n">${esc(bare(r.parent))}</td><td>${r.strict ? 'yes' : 'no'}</td></tr>`))
    + `<h3>Trunks</h3>` + table(['Trunk', 'Interfaces', 'LACP'], [...N.trunks.values()].map(t => `<tr><td class="mono">${esc(t.name)}</td><td class="n">${esc(t.members.join(', '))}</td><td>${t.lacp ? 'on' : 'off'}</td></tr>`));
}
function findings() {
  const P = $('fi'); if (!N) { P.innerHTML = empty(); return; }
  const c = s => N.findings.filter(f => f.sev === s).length, chip = (s, t) => `<button data-sev="${s}" aria-pressed="${sevOn[s]}"><span class="sev ${s}">${t}</span> ${c(s)}</button>`;
  const l = N.findings.filter(f => sevOn[f.sev] && hit(f.title, f.detail));
  P.innerHTML = `<div class="chips">${chip('error', 'Errors')}${chip('warn', 'Warnings')}${chip('info', 'Notes')}</div>` + (l.length ? `<ul class="iss">${l.map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}${(v => v ? `<div class="row"><button class="link" data-show="${esc(v)}">Show on the map</button></div>` : '')(f.ids.map(id => id.startsWith('vlan:') ? id : id.startsWith('self:') ? 'vlan:' + ((N.selfs.find(s => s.id === id) || {}).vlan || '') : id.startsWith('route:') ? 'vlan:' + ((N.routes.find(r => r.id === id) || {}).via || '') : '').find(x => x && x !== 'vlan:'))}</li>`).join('')}</ul>` : `<p class="dim">${N.findings.length ? 'Nothing matches these filters.' : 'No findings. The network config hangs together.'}</p>`);
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; $('vFi').hidden = view !== 'fi';
  const e = N ? N.findings.filter(f => f.sev === 'error').length : 0, w = N ? N.findings.filter(f => f.sev === 'warn').length : 0;
  $('nFi').textContent = e || w || 0; $('nFi').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
  ({ map, tbl: tables, fi: findings })[view]();
}
function load() {
  N = buildNet(src.value); hl = '';
  $('stat').innerHTML = src.value.trim() ? `<p>${plural(N.vlans.size, 'VLAN')}, ${plural(N.selfs.length, 'self IP')}, ${plural(N.routes.length, 'route')}, ${plural(N.trunks.size, 'trunk')}${N.ltm ? ', with virtual servers from bigip.conf' : ''}.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; hl = ''; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-show],[data-sev]'); if (!t) return;
  if (t.dataset.show) { hl = t.dataset.show; view = 'map'; query = ''; $('q').value = ''; render(); }
  else if (t.dataset.sev) { sevOn[t.dataset.sev] = !sevOn[t.dataset.sev]; findings(); }
});
let lk; document.addEventListener('input', e => { if (e.target.id === 'lookIp') { clearTimeout(lk); lk = setTimeout(() => { lastLook = e.target.value.trim(); const pos = e.target.selectionStart; map(); const i = $('lookIp'); i.focus(); i.setSelectionRange(pos, pos); }, 300); } });
document.addEventListener('change', e => { if (e.target.id === 'lookRd') { lastRd = e.target.value; map(); } });
document.addEventListener('submit', e => { if (e.target.id === 'lookf') { e.preventDefault(); lastLook = $('lookIp').value.trim(); map(); } });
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
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it.` : `${f.name} is an archive. Extract bigip_base.conf first.`); return; }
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
$('xMd').onclick = () => N && N.netCount ? save((name.split(',')[0] || 'bigip').replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_') + '-network.md', netMarkdown(N), 'text/markdown') : (toast('Load a config first.'), $('exp').open = false);
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = NET_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; setText(NET_SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
setText(NET_SAMPLES[0].text, NET_SAMPLES[0].name);

// Toolkit: a config from another tab or the Start page.
BUS.attach({ tool: 'net', kind: 'config', input: src, getText: () => src.value, samples: NET_SAMPLES.map(s => s.text), accepts: t => /^net (vlan|self|route)\s/m.test(t), load: (t, n) => setText(t, n),
  focus: f => { const id = toVlan(f.id || ''); if (id && N.vlans.has(id.slice(5))) { hl = id; view = 'map'; render(); } else if (f.id) { view = 'fi'; render(); } } });
function toVlan(id) { return id.startsWith('vlan:') ? id : id.startsWith('self:') ? 'vlan:' + ((N.selfs.find(s => s.id === id) || {}).vlan || '') : id.startsWith('route:') ? 'vlan:' + ((N.routes.find(r => r.id === id) || {}).via || '') : ''; }
