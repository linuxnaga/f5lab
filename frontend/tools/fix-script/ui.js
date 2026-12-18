/* ---------- 3. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const RK = { safe: 'safe', traffic: 'changes traffic', review: 'check first' };
let R = null, view = 'map', query = '', name = '';
const src = $('src');
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No config</h2><p>Paste bigip.conf and bigip_base.conf, or pick a sample.</p><p>Nothing you load leaves this page, and nothing here runs on a BIG-IP.</p></div>`;
const meta = () => ({ host: R && R.M && (/^sys global-settings\s*\{[\s\S]*?^\s+hostname\s+(\S+)/m.exec(src.value) || [])[1] || 'bigip', name, ha: /^cm device-group /m.test(src.value) && /type sync-failover/.test(src.value) });
function list() {
  const P = $('map'); if (!R) { P.innerHTML = empty(); return; }
  if (!R.fixes.length) { P.innerHTML = '<p class="dim">Nothing here has a fix this page can write. The other tabs explain the findings that need a decision.</p>'; return; }
  const l = R.fixes.filter(f => !query || `${f.title} ${f.cmd.join(' ')}`.toLowerCase().includes(query.toLowerCase())), on = R.fixes.filter(f => f.on).length;
  P.innerHTML = `<p style="margin-top:0">${on} of ${R.fixes.length} fixes in the script. <button class="link" data-all="1">Tick all</button> · <button class="link" data-all="0">Untick all</button></p>
    <p class="dim">Only fixes the config itself spells out are here. Fixes marked <span class="rk review">check first</span> start unticked: something outside this config (another partition, an iApp, AS3) may still use the object.</p>`
    + ['LTM', 'SSL', 'Network', 'Firewall'].map(a => { const f = l.filter(x => x.area === a); return f.length ? `<h3>${a}</h3><ul class="fx2">${f.map(x => `<li><label class="top"><input type="checkbox" data-fix="${x.id}" ${x.on ? 'checked' : ''}><span><span class="t">${esc(x.title)}</span> <span class="rk ${x.risk}">${RK[x.risk]}</span><p>${esc(x.why || '')}</p></span></label><pre>${esc(x.cmd.join('\n'))}</pre><details class="undo"><summary>Undo</summary><pre>${esc(x.undo ? x.undo.join('\n') : 'The undo script puts back the object as it was:\n\n' + x.restore.join('\n'))}</pre></details></li>`).join('')}</ul>` : ''; }).join('');
}
const scriptView = (id, k) => { const P = $(id); if (!R) { P.innerHTML = empty(); return; } const S = scripts(R.fixes, meta()); P.innerHTML = `<div class="bar2" style="display:flex;gap:8px;margin-bottom:8px"><span class="dim" style="flex:1">${S.count ? `${S.count} fixes.` : 'No fix is ticked.'} Read it all before you run it on a BIG-IP.</span><button class="btn" data-copy="${k}">Copy</button><button class="btn" data-save="${k}">Download</button></div><pre class="script">${esc(S[k])}</pre>`; };
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; $('vFi').hidden = view !== 'fi';
  const n = R ? R.fixes.filter(f => f.on).length : 0; $('nFi').textContent = n; $('nFi').className = 'cnt' + (n ? ' w' : ' z');
  ({ map: list, tbl: () => scriptView('tbl', 'fix'), fi: () => scriptView('fi', 'undo') })[view]();
}
function load() {
  R = src.value.trim() ? buildFixes(src.value) : null;
  $('stat').innerHTML = R ? `<p>${R.fixes.length} fixes found.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
const fileName = k => `${meta().host.replace(/[^\w.-]+/g, '_')}-${k}-${new Date().toISOString().slice(0, 10)}.sh`;
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('change', e => { const id = e.target.dataset && e.target.dataset.fix; if (id) { R.fixes.find(f => f.id === id).on = e.target.checked; const n = R.fixes.filter(f => f.on).length; $('nFi').textContent = n; $('nFi').className = 'cnt' + (n ? ' w' : ' z'); } });
document.addEventListener('click', e => {
  const t = e.target.closest('[data-all],[data-copy],[data-save]'); if (!t || !R) return;
  if (t.dataset.all) { for (const f of R.fixes) f.on = t.dataset.all === '1'; render(); }
  else if (t.dataset.copy) { const s = scripts(R.fixes, meta())[t.dataset.copy]; (navigator.clipboard ? navigator.clipboard.writeText(s) : Promise.reject()).then(() => toast('Copied.'), () => toast('Copy did not work here. Use Download.')); }
  else if (t.dataset.save) save(fileName(t.dataset.save), scripts(R.fixes, meta())[t.dataset.save], 'text/x-shellscript');
});
$('q').oninput = e => { query = e.target.value.trim(); if (view === 'map') list(); };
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
$('xFix').onclick = () => R ? save(fileName('fix'), scripts(R.fixes, meta()).fix, 'text/x-shellscript') : (toast('Load a config first.'), $('exp').open = false);
$('xUndo').onclick = () => R ? save(fileName('undo'), scripts(R.fixes, meta()).undo, 'text/x-shellscript') : (toast('Load a config first.'), $('exp').open = false);
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = FIX_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; setText(FIX_SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
setText(FIX_SAMPLES[0].text, FIX_SAMPLES[0].name);

// Toolkit: a config from another tab or the Start page.
BUS.attach({ tool: 'fix', kind: 'config', input: src, getText: () => src.value, samples: FIX_SAMPLES.map(s => s.text), accepts: t => /^(ltm|net|security firewall) /m.test(t), load: (t, n) => setText(t, n) });
