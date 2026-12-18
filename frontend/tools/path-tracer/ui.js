/* ---------- 3. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' }, KIND = { client: 'Client', fw: 'Firewall', vs: 'BIG-IP', member: 'Server side', back: 'Reply', end: 'Result' };
let P = null, rows = null, view = 'map', query = '', name = '', q = { src: '198.51.100.7', dst: '', port: '', proto: 'tcp', host: '', path: '', vlan: '' };
const src = $('src');
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No config</h2><p>Paste bigip.conf and bigip_base.conf together, or pick a sample.</p><p>Nothing you load leaves this page.</p></div>`;
const issueList = l => `<ul class="iss">${l.map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}</li>`).join('')}</ul>`;

function form() {
  const vss = [...P.M.vss.values()].filter(v => !v.ghost && v.ipv), vlans = [...P.N.vlans.keys()];
  return `<form class="pform" id="pf" autocomplete="off">
    <label>Client address<input type="text" name="src" value="${esc(q.src)}" placeholder="198.51.100.7" spellcheck="false"></label>
    <label class="wide2">To<select name="pick"><option value="">An address and port…</option>${vss.map(v => `<option value="${esc(v.name)}" ${q.dst === v.ip && String(q.port) === String(v.port || '') ? 'selected' : ''}>${esc(bare(v.name))} (${esc(v.ip)}:${esc(v.portRaw || v.port)})</option>`).join('')}</select></label>
    <label>Destination<input type="text" name="dst" value="${esc(q.dst)}" placeholder="10.1.10.100" spellcheck="false"></label>
    <label>Port<input type="text" name="port" value="${esc(q.port)}" inputmode="numeric" placeholder="443"></label>
    <label>Protocol<select name="proto">${['tcp', 'udp'].map(p => `<option ${p === q.proto ? 'selected' : ''}>${p}</option>`).join('')}</select></label>
    ${vlans.length ? `<label>Arrives on<select name="vlan"><option value="">Work it out</option>${vlans.map(v => `<option value="${esc(v)}" ${v === q.vlan ? 'selected' : ''}>${esc(bare(v))}</option>`).join('')}</select></label>` : ''}
    <label>Host header<input type="text" name="host" value="${esc(q.host)}" placeholder="optional" spellcheck="false"></label>
    <label>Path<input type="text" name="path" value="${esc(q.path)}" placeholder="/" spellcheck="false"></label>
  </form>`;
}
function trace() {
  const E = $('map'); if (!P || !P.ok) { E.innerHTML = empty(); return; }
  const r = q.dst ? tracePath(P, q) : null;
  E.innerHTML = form() + (!r ? '<p class="dim">Pick a virtual server or enter an address to follow a connection from the client to the server and back.</p>' : r.error ? `<p class="lookr bad">${esc(r.error)}</p>` : (() => {
    const bad = r.issues.some(i => i.sev === 'error'), w = r.issues.some(i => i.sev === 'warn');
    const head = r.result === 'answer' ? (bad ? ['bad', 'Reaches a server, but fails on the way'] : w ? ['w', 'Works, with risks'] : ['ok', 'Works end to end']) : r.result === 'redirect' ? ['ok', 'BIG-IP answers with a redirect'] : r.result === 'forward' ? ['ok', 'Routed through'] : r.result === 'blocked' ? ['bad', 'Blocked by the firewall'] : ['bad', 'Does not reach a server'];
    return `<p class="verdict ${head[0]}">${head[1]}</p><ol class="hops">${r.hops.map((h, i) => `${i ? '<li class="arrow" aria-hidden="true"></li>' : ''}<li class="hop ${h.state}"><h3><span class="k">${KIND[h.kind] || ''}</span>${esc(h.title)}</h3>${h.lines.length ? `<ul>${h.lines.map(l => `<li>${esc(l)}</li>`).join('')}</ul>` : ''}</li>`).join('')}</ol>`
      + (r.issues.length ? `<h3>Problems on this path</h3>${issueList(r.issues)}` : '')
      + '<p class="dim" style="margin-top:12px">iRules are not run, and the server\'s own routes are not in the config: the reply checks say what they need to be.</p>';
  })());
}
function all() {
  const E = $('fi'); if (!P || !P.ok) { E.innerHTML = empty(); return; }
  rows = rows || allPaths(P);
  const l = rows.filter(x => !query || `${x.vs.name} ${x.vs.ip} ${x.r.issues.map(i => i.title).join(' ')}`.toLowerCase().includes(query.toLowerCase()));
  E.innerHTML = `<p class="dim" style="margin-top:0">Each virtual server traced from a client on the far side of the default route. Firewall policies are not judged here, because they depend on the client address: trace one to check them.</p>`
    + (l.length ? `<div class="tbl"><table><tr><th>Virtual server</th><th>Address</th><th>Source address</th><th>Path</th></tr>${l.map(x => `<tr><td><button class="link" data-trace="${esc(x.vs.name)}"><span class="dot ${x.worst}"></span> ${esc(bare(x.vs.name))}</button></td><td class="n">${esc(x.vs.ip)}:${esc(x.vs.portRaw || x.vs.port)}</td><td>${esc(x.vs.snat.type === 'automap' ? 'SNAT automap' : x.vs.snat.type === 'snat' ? 'SNAT pool ' + bare(x.vs.snat.pool) : 'client address')}</td><td>${x.r.error ? esc(x.r.error) : x.r.issues.length ? x.r.issues.map(i => `<div><span class="sev ${i.sev}">${SEVL[i.sev]}</span> ${esc(i.title)}</div>`).join('') : x.r.result === 'answer' ? '<span class="dim">No problem found</span>' : esc(x.r.result)}</td></tr>`).join('')}</table></div>` : '<p class="dim">No virtual servers.</p>');
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vFi').hidden = view !== 'fi';
  rows = P && P.ok ? rows || allPaths(P) : null;
  const e = rows ? rows.filter(r => r.worst === 'error').length : 0, w = rows ? rows.filter(r => r.worst === 'warn').length : 0;
  $('nFi').textContent = e || w || 0; $('nFi').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
  ({ map: trace, fi: all })[view]();
}
function load() {
  P = buildPath(src.value, { state: $('state').value }); rows = null;
  if ($('state').value.trim()) $('stbox').open = true;
  const vss = [...P.M.vss.values()].filter(v => !v.ghost && v.ipv);
  if (!vss.some(v => v.ip === q.dst)) { const v = vss.find(x => x.pool) || vss[0]; if (v) { q.dst = v.ip; q.port = String(v.port || ''); q.proto = v.proto === 'udp' ? 'udp' : 'tcp'; } else { q.dst = ''; q.port = ''; } }
  $('stat').innerHTML = src.value.trim() ? `<p>${P.M.vss.size} virtual servers, ${P.N.vlans.size} VLANs, ${P.N.routes.length} routes${P.F ? `, ${P.F.policies.size} firewall policies` : ''}${P.S && P.S.count ? `, live state with ${P.down.size} down` : ''}.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => { const t = e.target.closest('[data-trace]'); if (!t) return; const v = P.M.vss.get('vs:' + t.dataset.trace); if (v) { q = { ...q, dst: v.ip, port: String(v.port || ''), proto: v.proto === 'udp' ? 'udp' : 'tcp' }; view = 'map'; render(); } });
const readForm = f => { const d = Object.fromEntries(new FormData(f)); delete d.pick; return { ...q, ...d }; };
let fk; document.addEventListener('input', e => { const f = e.target.closest('#pf'); if (!f || e.target.tagName === 'SELECT') return; clearTimeout(fk); fk = setTimeout(() => { const nm = e.target.name, pos = e.target.selectionStart; q = readForm(f); trace(); const a = $('pf').elements[nm]; if (a && a.setSelectionRange) { a.focus(); a.setSelectionRange(pos, pos); } }, 300); });
document.addEventListener('change', e => {
  const f = e.target.closest('#pf'); if (!f || e.target.tagName !== 'SELECT') return;
  if (e.target.name === 'pick') { const v = P.M.vss.get('vs:' + e.target.value); if (v) q = { ...readForm(f), dst: v.ip, port: String(v.port || ''), proto: v.proto === 'udp' ? 'udp' : 'tcp' }; }
  else q = readForm(f);
  trace();
});
document.addEventListener('submit', e => { if (e.target.id === 'pf') { e.preventDefault(); q = readForm(e.target); trace(); } });
$('q').oninput = e => { query = e.target.value.trim(); if (view === 'fi') all(); };
addEventListener('keydown', e => { if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') $('exp').open = false; });
$('state').addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(load, 400); });
let deb; src.addEventListener('input', () => { clearTimeout(deb); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); name = ''; deb = setTimeout(load, 400); });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
const setText = (t, label, st) => { if (st !== undefined) $('state').value = st; src.value = t; src.scrollTop = 0; name = label || ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); load(); };
$('clear').onclick = () => { setText('', '', ''); src.focus(); };
async function files(fs) {
  const out = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it.` : `${f.name} is an archive. Extract bigip.conf and bigip_base.conf first.`); return; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; }
    if (isState(t)) { $('state').value = t; $('stbox').open = true; continue; }
    out.push(t);
  }
  if (!out.length) { load(); return; }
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
$('xMd').onclick = () => { const r = P && q.dst ? tracePath(P, q) : null; if (!r || r.error) { toast('Trace a connection first.'); $('exp').open = false; return; } save(`path-${q.dst.replace(/[^\w.]+/g, '_')}-${q.port}.md`, pathMarkdown(P, q, r), 'text/markdown'); };
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = PATH_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; { const s = PATH_SAMPLES.find(x => x.name === b.dataset.s); setText(s.text, b.dataset.s, s.state || ''); } if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
setText(PATH_SAMPLES[0].text, PATH_SAMPLES[0].name);

// Toolkit: a config from another tab or the Start page; the LTM viewer can ask for a virtual server.
BUS.attach({ tool: 'path', kind: 'config', input: src, getText: () => src.value, samples: PATH_SAMPLES.map(s => s.text), accepts: t => /^ltm virtual /m.test(t), load: (t, n) => isState(t) ? setText(src.value, name, t) : setText(t, n),
  loadPair: fs => { const st = fs.filter(f => isState(f.text)), cfg = fs.filter(f => !isState(f.text)); setText(cfg.length ? cfg.map(f => f.text).join('\n') : src.value, cfg.map(f => f.name).join(', ') || name, st.map(f => f.text).join('\n')); },
  pairNote: fs => fs.some(f => isState(f.text)) ? 'Config and live state loaded.' : 'Config loaded.',
  focus: f => { const v = f.id && P && P.M.vss.get(f.id); if (v) { q = { ...q, dst: v.ip, port: String(v.port || ''), proto: v.proto === 'udp' ? 'udp' : 'tcp' }; view = 'map'; render(); } else BUS.bar(`${f.label || 'That virtual server'} is not in the config loaded here.`, [], 5000); } });
