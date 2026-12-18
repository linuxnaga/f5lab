/* ---------- 3. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = hesc;
let D = null, name = '';
const src = $('src');
const fields = () => ({ customer: $('fCustomer').value.trim(), author: $('fAuthor').value.trim(), purpose: $('fPurpose').value, notes: $('fNotes').value.trim(), allNotes: $('fAllNotes').checked, source: name });
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No config</h2><p>Paste bigip.conf and bigip_base.conf, or pick a sample. Drop a UCS or qkview on the Start page to include certificates and live state.</p><p>Nothing you load leaves this page.</p></div>`;
function render() {
  $('map').innerHTML = D && !D.empty ? handoverHtml(D, fields()) : empty();
  const e = D && !D.empty ? D.totals.error : 0; $('nFi').textContent = e; $('nFi').className = 'cnt' + (e ? '' : ' z');
  for (const b of $('views').children) b.setAttribute('aria-selected', 'true');
}
function load() {
  D = buildHandover(src.value, { state: $('state').value, target: $('fTarget').value.trim() });
  if ($('state').value.trim()) $('stbox').open = true;
  $('stat').innerHTML = D.empty ? '<p class="dim">Nothing you load leaves this page.</p>' : `<p>${D.apps.length} virtual servers, ${D.totals.error} errors, ${D.totals.warn} warnings.</p><p class="dim">Nothing you load leaves this page.</p>`;
  render();
}
let fd; for (const id of ['fCustomer', 'fAuthor', 'fNotes']) $(id).addEventListener('input', () => { clearTimeout(fd); fd = setTimeout(render, 250); });
for (const id of ['fPurpose', 'fAllNotes']) $(id).addEventListener('change', render);
let td; $('fTarget').addEventListener('input', () => { clearTimeout(td); td = setTimeout(load, 400); });
let deb; for (const el of [src, $('state')]) el.addEventListener('input', () => { clearTimeout(deb); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); if (el === src) name = ''; deb = setTimeout(load, 500); });
$('q').oninput = e => { const q = e.target.value.trim().toLowerCase(); for (const li of $('map').querySelectorAll('.finds li, tbody tr')) li.hidden = !!q && !li.textContent.toLowerCase().includes(q); };
addEventListener('keydown', e => { if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') $('exp').open = false; });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
const setAll = (t, st, label, f) => { src.value = t; $('state').value = st || ''; name = label || ''; if (f) { $('fCustomer').value = f.customer || ''; $('fAuthor').value = f.author || ''; $('fPurpose').value = f.purpose || 'handover'; $('fNotes').value = f.notes || ''; } for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); load(); };
$('clear').onclick = () => { setAll('', '', '', { purpose: $('fPurpose').value }); src.focus(); };
async function files(fs) {
  const cfg = [], st = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it.` : `${f.name} is an archive. Extract the configs first.`); return; }
    const t = (await f.text()).replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; }
    (isState(t) ? st : cfg).push({ name: f.name, text: t });
  }
  setAll(cfg.length ? cfg.map(x => x.text).join('\n') : src.value, st.length ? st.map(x => x.text).join('\n') : $('state').value, cfg.map(x => x.name).join(', ') || name);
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
const base = () => [fields().customer, D.meta.host || 'bigip', ymd(D.meta.date)].filter(Boolean).join('-').replace(/[^\w.-]+/g, '_');
const ready = () => { if (D && !D.empty) return true; toast('Load a config first.'); $('exp').open = false; return false; };
$('xPrint').onclick = () => { $('exp').open = false; if (ready()) print(); };
$('xHtml').onclick = () => ready() && save(base() + '.html', handoverFile(D, fields()), 'text/html');
$('xMd').onclick = () => ready() && save(base() + '.md', handoverMarkdown(D, fields()), 'text/markdown');
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = REPORT_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = REPORT_SAMPLES.find(x => x.name === b.dataset.s); setAll(s.text, s.state, s.name, s.fields); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
{ const s = REPORT_SAMPLES[0]; setAll(s.text, s.state, s.name, s.fields); }

// Toolkit: a config from another tab, or everything from the Start page (configs and live state).
BUS.attach({ tool: 'report', kind: 'config', input: src, getText: () => src.value, samples: REPORT_SAMPLES.map(s => s.text), accepts: t => /^(ltm|net) /m.test(t),
  load: (t, n) => isState(t) ? setAll(src.value, t, name) : setAll(t, $('state').value, n),
  loadPair: fs => { const st = fs.filter(f => isState(f.text)), cfg = fs.filter(f => !isState(f.text) && !/^\s*[{<]/.test(f.text)); setAll(cfg.map(f => f.text).join('\n'), st.map(f => f.text).join('\n'), [...new Set(cfg.map(f => f.name.replace(/ \(from .*\)$/, '')))].join(', ')); },
  pairNote: fs => `Report from ${fs.length} files.` });
