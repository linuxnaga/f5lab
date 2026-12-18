/* ---------- 3. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
let U = null, view = 'map', query = '', name = '', target = '';
const sevOn = { error: true, warn: true, info: true };
const src = $('src');
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No config</h2><p>Paste bigip.conf, or pick the sample. Drop a UCS on the Start page to include the license.</p><p>Nothing you load leaves this page.</p></div>`;
const head = () => `<form class="uhead" id="tf" autocomplete="off"><label>Target version<input type="text" id="target" value="${esc(target)}" placeholder="e.g. 17.1.2" spellcheck="false"></label><div class="facts">${[['Running', U.version || 'unknown'], U.hostname && ['Host', U.hostname], U.modules.length && ['Modules', U.modules.join(', ')], ['HA pair', U.ha ? 'yes' : 'no']].filter(Boolean).map(([a, b]) => `<span>${a}: <b>${esc(b)}</b></span>`).join('')}</div></form>`;
function report() {
  const P = $('map'); if (!U || U.empty) { P.innerHTML = empty(); return; }
  const c = s => U.findings.filter(f => f.sev === s).length, chip = (s, t) => `<button data-sev="${s}" aria-pressed="${sevOn[s]}"><span class="sev ${s}">${t}</span> ${c(s)}</button>`;
  const l = U.findings.filter(f => sevOn[f.sev] && (!query || `${f.title} ${f.detail} ${f.where}`.toLowerCase().includes(query.toLowerCase())));
  P.innerHTML = head() + `<div class="chips">${chip('error', 'Errors')}${chip('warn', 'Warnings')}${chip('info', 'Notes')}</div>`
    + (l.length ? AREAS.map(([k, t]) => { const f = l.filter(x => x.area === k); return f.length ? `<h3>${t}</h3><ul class="iss">${f.map(x => `<li class="${x.sev}"><div class="row"><span class="sev ${x.sev}">${SEVL[x.sev]}</span><span class="t">${esc(x.title)}</span></div>${x.where ? `<p class="where2">${esc(x.where)}</p>` : ''}${x.detail ? `<p>${esc(x.detail)}</p>` : ''}${x.fix ? `<p class="fx">${esc(x.fix)}</p>` : ''}</li>`).join('')}</ul>` : ''; }).join('') : `<p class="dim">${U.findings.length ? 'Nothing matches these filters.' : 'Nothing found to fix before the upgrade. Read the checklist.'}</p>`)
    + '<p class="dim" style="margin-top:14px">This reads the config only. What each version removed or changed is in F5\'s release notes for the target version.</p>';
}
function steps() {
  const P = $('tbl'); if (!U || U.empty) { P.innerHTML = empty(); return; }
  P.innerHTML = head() + `<ol class="steps2">${U.steps.map(([a, b]) => `<li><b>${esc(a)}</b><p>${esc(b)}</p></li>`).join('')}</ol>`;
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl';
  const e = U ? U.counts.error || 0 : 0, w = U ? U.counts.warn || 0 : 0;
  $('nFi').textContent = e || w || 0; $('nFi').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
  ({ map: report, tbl: steps })[view]();
}
function load() {
  U = readiness(src.value, { target });
  $('stat').innerHTML = src.value.trim() ? `<p>${U.version ? `Version ${esc(U.version)}. ` : ''}${U.counts.error || 0} errors, ${U.counts.warn || 0} warnings.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => { const t = e.target.closest('[data-sev]'); if (t) { sevOn[t.dataset.sev] = !sevOn[t.dataset.sev]; report(); } });
let tk; document.addEventListener('input', e => { if (e.target.id !== 'target') return; clearTimeout(tk); tk = setTimeout(() => { target = e.target.value.trim(); const pos = e.target.selectionStart; load(); const i = $('target'); i.focus(); i.setSelectionRange(pos, pos); }, 400); });
document.addEventListener('submit', e => { if (e.target.id === 'tf') { e.preventDefault(); target = $('target').value.trim(); load(); } });
$('q').oninput = e => { query = e.target.value.trim(); render(); };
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
$('xMd').onclick = () => U && !U.empty ? save(`${(U.hostname || 'bigip').replace(/[^\w.-]+/g, '_')}-upgrade${target ? '-' + target : ''}.md`, upgradeMarkdown(U, { target }), 'text/markdown') : (toast('Load a config first.'), $('exp').open = false);
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = UPG_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = UPG_SAMPLES.find(x => x.name === b.dataset.s); target = s.target || target; setText(s.text, b.dataset.s); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
target = UPG_SAMPLES[0].target; setText(UPG_SAMPLES[0].text, UPG_SAMPLES[0].name);

// Toolkit: a config from another tab, or every file of a UCS from the Start page (with bigip.license).
BUS.attach({ tool: 'upgrade', kind: 'config', input: src, getText: () => src.value, samples: UPG_SAMPLES.map(s => s.text), accepts: t => /^#TMSH-VERSION:/m.test(t), load: (t, n) => setText(t, n),
  loadPair: fs => setText(fs.map(f => f.text).join('\n'), [...new Set(fs.map(f => f.name.replace(/ \(from .*\)$/, '')))].join(', ')), pairNote: fs => `${fs.length} files from the archive` });
