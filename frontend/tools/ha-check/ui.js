/* ---------- 3. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
let R = null, view = 'map', query = '';
const sevOn = { error: true, warn: true, info: true }, names = { A: '', B: '' };
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>Two units needed</h2><p>Paste each unit's bigip_base.conf and bigip.conf in its own box, or pick a sample. Drop two UCS files on the Start page to send both here.</p><p>Nothing you load leaves this page.</p></div>`;
function findings() {
  const P = $('map'); if (!R || R.empty) { P.innerHTML = empty(); return; }
  const c = s => R.findings.filter(f => f.sev === s).length, chip = (s, t) => `<button data-sev="${s}" aria-pressed="${sevOn[s]}"><span class="sev ${s}">${t}</span> ${c(s)}</button>`;
  const l = R.findings.filter(f => sevOn[f.sev] && (!query || `${f.title} ${f.detail}`.toLowerCase().includes(query.toLowerCase())));
  P.innerHTML = `<p style="margin-top:0"><b>${esc(R.names[0])}</b> and <b>${esc(R.names[1])}</b></p><div class="chips">${chip('error', 'Errors')}${chip('warn', 'Warnings')}${chip('info', 'Notes')}</div>`
    + (l.length ? AREAS.map(([k, t]) => { const f = l.filter(x => x.area === k); return f.length ? `<h3>${t}</h3><ul class="iss">${f.map(x => `<li class="${x.sev}"><div class="row"><span class="sev ${x.sev}">${SEVL[x.sev]}</span><span class="t">${esc(x.title)}</span></div>${x.detail ? `<p>${esc(x.detail)}</p>` : ''}${x.fix ? `<p class="fx">${esc(x.fix)}</p>` : ''}</li>`).join('')}</ul>` : ''; }).join('') : `<p class="dim">${R.findings.length ? 'Nothing matches these filters.' : 'No findings.'}</p>`);
}
function side() {
  const P = $('tbl'); if (!R || R.empty) { P.innerHTML = empty(); return; }
  const rule = { same: 'must match', differ: 'must differ', info: '' };
  P.innerHTML = `<div class="tbl side"><table><tr><th></th><th>${esc(R.names[0])}</th><th>${esc(R.names[1])}</th><th></th></tr>${R.rows.filter(r => !query || `${r.what} ${r.a} ${r.b}`.toLowerCase().includes(query.toLowerCase())).map(r => `<tr><td>${esc(r.what)}</td><td class="n">${esc(r.a) || '<span class="dim">none</span>'}</td><td class="n">${esc(r.b) || '<span class="dim">none</span>'}</td><td class="${r.ok ? 'ok2' : 'bad'}">${r.ok ? rule[r.must] && '✓ ' + rule[r.must] : '✗ ' + rule[r.must]}</td></tr>`).join('')}</table></div>`;
}
function sync() {
  const P = $('fi'); if (!R || R.empty) { P.innerHTML = empty(); return; }
  const S = R.sync, f = l => l.filter(k => !query || k.toLowerCase().includes(query.toLowerCase())), li = l => l.length ? `<ul class="mono" style="font-size:12.5px">${l.slice(0, 500).map(k => `<li>${esc(k)}</li>`).join('')}</ul>${l.length > 500 ? `<p class="dim">And ${l.length - 500} more.</p>` : ''}` : '<p class="dim">None.</p>';
  P.innerHTML = `<p class="dim" style="margin-top:0">Objects config sync copies between the units (LTM, GTM, APM, ASM, AFM, iApps, files, traffic groups). ${S.same} are the same on both.</p>`
    + `<h3>Changed</h3>${li(f(S.diff))}<h3>Only on ${esc(R.names[0])}</h3>${li(f(S.onlyA))}<h3>Only on ${esc(R.names[1])}</h3>${li(f(S.onlyB))}<p class="dim">Open both configs in Config diff to see what changed in each object.</p>`;
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; $('vFi').hidden = view !== 'fi';
  const e = R && !R.empty ? R.findings.filter(f => f.sev === 'error').length : 0, w = R && !R.empty ? R.findings.filter(f => f.sev === 'warn').length : 0;
  $('nFi').textContent = e || w || 0; $('nFi').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
  ({ map: findings, tbl: side, fi: sync })[view]();
}
function load() {
  R = checkPair($('srcA').value, $('srcB').value);
  for (const u of ['A', 'B']) $('name' + u).textContent = names[u];
  $('stat').innerHTML = R.empty ? '<p class="dim">Nothing you load leaves this page.</p>' : `<p>${R.findings.filter(f => f.sev === 'error').length} errors, ${R.findings.filter(f => f.sev === 'warn').length} warnings.</p><p class="dim">Nothing you load leaves this page.</p>`;
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => { const t = e.target.closest('[data-sev]'); if (t) { sevOn[t.dataset.sev] = !sevOn[t.dataset.sev]; findings(); } });
$('q').oninput = e => { query = e.target.value.trim(); render(); };
addEventListener('keydown', e => { if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') $('exp').open = false; });
let deb; for (const u of ['A', 'B']) $('src' + u).addEventListener('input', () => { clearTimeout(deb); names[u] = ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', false); deb = setTimeout(load, 400); });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
const setBoth = (a, b, na = '', nb = '', label = '') => { $('srcA').value = a; $('srcB').value = b; names.A = na; names.B = nb; for (const x of $('samples').children) x.setAttribute('aria-pressed', x.dataset.s === label); load(); };
$('clear').onclick = () => setBoth('', '');
async function files(u, fs) {
  const out = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop both units' UCS files on the Start page.` : `${f.name} is an archive. Extract bigip.conf and bigip_base.conf first.`); return; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; }
    out.push(t);
  }
  if (out.length) { $('src' + u).value = out.join('\n').replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''); names[u] = fs.map(f => f.name).join(', '); load(); }
}
for (const u of ['A', 'B']) {
  $('file' + u).onchange = e => { files(u, [...e.target.files]); e.target.value = ''; };
  const box = $('src' + u);
  box.addEventListener('dragover', e => { if ([...e.dataTransfer.types].includes('Files')) e.preventDefault(); });
  box.addEventListener('drop', e => { if (![...e.dataTransfer.types].includes('Files')) return; e.preventDefault(); e.stopPropagation(); $('drop').hidden = true; depth = 0; files(u, [...e.dataTransfer.files]); });
}
let depth = 0; const hasF = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
addEventListener('dragenter', e => { if (hasF(e)) { e.preventDefault(); depth++; $('drop').hidden = false; } });
addEventListener('dragover', e => { if (hasF(e)) e.preventDefault(); });
addEventListener('dragleave', e => { if (hasF(e) && --depth <= 0) { depth = 0; $('drop').hidden = true; } });
addEventListener('drop', e => { if (!hasF(e)) return; e.preventDefault(); depth = 0; $('drop').hidden = true; files(!$('srcA').value.trim() ? 'A' : 'B', [...e.dataTransfer.files]); });
let tt; const toast = m => { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(tt); tt = setTimeout(() => $('toast').hidden = true, 3500); };
let dl = null; if (window.claude && claude.use) claude.use('downloads').then(d => dl = d, () => {});
async function save(filename, data, type) {
  $('exp').open = false; const blob = new Blob([data], { type });
  if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
$('xMd').onclick = () => R && !R.empty ? save(`ha-${R.names.map(n => n.replace(/[^\w.-]+/g, '_')).join('-')}.md`, haMarkdown(R), 'text/markdown') : (toast('Load both units first.'), $('exp').open = false);
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = HA_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = HA_SAMPLES.find(x => x.name === b.dataset.s); setBoth(s.a, s.b, 'Sample unit 1', 'Sample unit 2', s.name); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
setBoth(HA_SAMPLES[0].a, HA_SAMPLES[0].b, 'Sample unit 1', 'Sample unit 2', HA_SAMPLES[0].name);

// Toolkit: the Start page sends two units as a pair (two UCS files, or two sets of configs).
BUS.attach({ tool: 'ha', kind: 'config', input: $('srcA'), getText: () => $('srcA').value, samples: HA_SAMPLES.map(s => s.a), accepts: () => false,
  load: (t, n) => { $('srcA').value = t; names.A = n || ''; load(); },
  loadPair: fs => setBoth(fs[0].text, fs[1] ? fs[1].text : '', fs[0].name, fs[1] ? fs[1].name : ''),
  pairNote: fs => `Checking ${fs[0].name} and ${fs[1] ? fs[1].name : 'nothing'} as an HA pair.` });
