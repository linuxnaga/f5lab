/* ---------- 4. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
const src = $('src');
let files = [], R = null, checks = null, same = null, view = 'map', query = '', pick = 0, sample = '';
const opts = { ips: true, domains: true, emails: true, macs: true, secrets: true, names: true, descriptions: true };
const sessionKey = crypto.getRandomValues(new Uint8Array(32));        // forgotten when the page closes
const inputs = () => [...files, ...(src.value.trim() ? [{ name: files.length ? 'pasted text' : (sample || 'pasted text'), text: src.value }] : [])];
const outName = n => n === 'pasted text' ? 'sanitized.txt' : n.replace(/( \(from .*\))$/, '').replace(/(\.[^./]+)?$/, m => '.sanitized' + (m || '.txt'));

function run() {
  const ins = inputs();
  if (!ins.length) { R = null; checks = null; same = null; render(); stat(); return; }
  const phrase = $('key').value;
  R = sanitize(ins, { ...opts, key: phrase ? phrase : sessionKey });
  checks = residue(R.files, R.S);
  same = ins.map((f, i) => ({ name: f.name, ...sameResults(f.text, R.files[i].text) }));
  if (pick >= R.files.length) pick = 0;
  render(); stat();
}
function stat() {
  const c = R && R.S.counts;
  $('stat').innerHTML = c ? `<p>${[['ip', 'address'], ['domain', 'domain'], ['email', 'email'], ['mac', 'MAC'], ['secret', 'secret'], ['name', 'name'], ['description', 'description']].filter(([k]) => c[k]).map(([k, w]) => plural(c[k], w, w === 'address' ? 'addresses' : undefined)).join(', ') || 'Nothing'} replaced.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  $('files').innerHTML = files.map((f, i) => `<div class="fl2"><span title="${esc(f.name)}">${esc(f.name)}</span><button class="link" data-rm="${i}" aria-label="Remove ${esc(f.name)}">Remove</button></div>`).join('');
}
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>Nothing to sanitize</h2><p>Paste a config or open files, or pick the sample.</p><p>Nothing you load leaves this page.</p></div>`;
function out() {
  const P = $('map'); if (!R) { P.innerHTML = empty(); return; }
  const f = R.files[pick], c = R.S.counts, warn = checks.filter(x => x.sev === 'warn').length, diff = same.some(s => s.diffs.length);
  P.innerHTML = `<div class="bar2">${R.files.length > 1 ? `<label>File <select id="pick">${R.files.map((x, i) => `<option value="${i}" ${i === pick ? 'selected' : ''}>${esc(x.name)}</option>`).join('')}</select></label>` : `<b class="mono">${esc(outName(f.name))}</b>`}
    <span class="sp" style="flex:1"></span><button class="btn" id="copy">Copy</button><button class="btn" id="dl">Download</button></div>
    ${warn || diff ? `<div class="warnbox">${warn ? `${plural(warn, 'value')} from the original may still be in the output. ` : ''}${diff ? 'The checks give different results on the sanitized config. ' : ''}<button class="link" data-v2="fi">See the check</button></div>` : ''}
    <div class="stats">${Object.entries(c).filter(([, v]) => v).map(([k, v]) => `<span>${esc(k === 'ip' ? 'addresses' : k + 's')}: ${v}</span>`).join('')}</div>
    <textarea class="out" id="outText" readonly spellcheck="false" wrap="off" aria-label="Sanitized text">${esc(f.text)}</textarea>
    <p class="dim">Read it before you share it. Free text in iRules, monitors and comments can hold things no pattern catches.</p>`;
}
function table() {
  const P = $('tbl'); if (!R) { P.innerHTML = empty(); return; }
  const KIND = { ip: 'Address', domain: 'Domain', label: 'Host label', email: 'Email', mac: 'MAC', name: 'Name' };
  const rows = Object.entries(R.S.maps).flatMap(([k, m]) => [...m].filter(([a]) => !String(a).startsWith('@')).map(([a, b]) => [k, a, b])).filter(([k, a, b]) => !query || `${a} ${b}`.toLowerCase().includes(query.toLowerCase()));
  P.innerHTML = `<div class="warnbox">This list turns the sanitized text back into the original. Keep it to yourself.</div>`
    + (rows.length ? `<div class="tbl"><table><tr><th>Kind</th><th>Original</th><th>Replacement</th></tr>${rows.slice(0, 3000).map(([k, a, b]) => `<tr><td>${KIND[k] || k}</td><td class="n">${esc(a)}</td><td class="n">${esc(b)}</td></tr>`).join('')}</table></div>${rows.length > 3000 ? `<p class="dim">Showing 3000 of ${rows.length}. The CSV export has them all.</p>` : ''}` : '<p class="dim">Nothing was replaced.</p>')
    + `<p class="dim">Secrets are not listed: they are removed, not replaced.</p>`;
}
function check() {
  const P = $('fi'); if (!R) { P.innerHTML = empty(); return; }
  const fmt = r => `LTM ${r.ltm.error}/${r.ltm.warn}/${r.ltm.info}${r.net.error + r.net.warn + r.net.info ? `, network ${r.net.error}/${r.net.warn}/${r.net.info}` : ''}`;
  const l = checks.filter(x => !query || `${x.title} ${x.text}`.toLowerCase().includes(query.toLowerCase()));
  P.innerHTML = `<h3 style="margin-top:0">Do the tools see the same problems?</h3><ul class="iss">${same.map(s => `<li class="${s.diffs.length ? 'warn' : 'info'}"><div class="row"><span class="sev ${s.diffs.length ? 'warn' : 'info'}">${s.diffs.length ? 'Different' : 'Same'}</span><span class="t">${esc(s.name)}</span></div><p>${s.diffs.length ? esc(s.diffs.join(' ')) : `Before and after: ${esc(fmt(s.before))} (errors/warnings/notes).${s.before.parse ? '' : ' Every line still reads.'}`}</p></li>`).join('')}</ul>`
    + `<h3>Is anything left?</h3>` + (l.length ? `<ul class="iss">${l.map(x => `<li class="${x.sev}"><div class="row"><span class="sev ${x.sev}">${SEVL[x.sev]}</span><span class="t">${esc(x.title)}</span></div><p class="mono">${esc(x.file)}, line ${x.line}: ${esc(x.text)}</p></li>`).join('')}</ul>` : '<p class="dim">No original value was found in the output, and nothing looks like a leftover key.</p>');
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; $('vFi').hidden = view !== 'fi';
  const w = checks ? checks.filter(x => x.sev === 'warn').length + same.filter(s => s.diffs.length).length : 0;
  $('nFi').textContent = w; $('nFi').className = 'cnt' + (w ? ' w' : ' z');
  ({ map: out, tbl: table, fi: check })[view]();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('button'); if (!t) return;
  if (t.dataset.v2) { view = t.dataset.v2; render(); }
  else if (t.dataset.rm) { files.splice(+t.dataset.rm, 1); run(); }
  else if (t.id === 'copy') { const a = $('outText'); a.select(); (navigator.clipboard ? navigator.clipboard.writeText(a.value) : Promise.reject()).then(() => toast('Copied.'), () => { document.execCommand('copy'); toast('Copied.'); }); }
  else if (t.id === 'dl') save(outName(R.files[pick].name), R.files[pick].text, 'text/plain');
});
document.addEventListener('change', e => { if (e.target.id === 'pick') { pick = +e.target.value; out(); } else if (e.target.dataset.o) { opts[e.target.dataset.o] = e.target.checked; run(); } });
let kd; $('key').oninput = () => { clearTimeout(kd); kd = setTimeout(run, 400); };
$('q').oninput = e => { query = e.target.value.trim(); render(); };
addEventListener('keydown', e => { if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') $('exp').open = false; });
let deb; src.addEventListener('input', () => { clearTimeout(deb); sample = ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', false); deb = setTimeout(run, 400); });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
$('clear').onclick = () => { files = []; src.value = ''; sample = ''; run(); src.focus(); };
async function addFiles(fs) {
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it and can send every file here.` : `${f.name} is an archive. Extract the files first.`); continue; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); continue; }
    files.push({ name: f.name, text: t.replace(/\r\n?/g, '\n').replace(/^\uFEFF/, '') });
  }
  if (files.length && sample) { src.value = ''; sample = ''; }
  run();
}
$('file').onchange = e => { addFiles([...e.target.files]); e.target.value = ''; };
let depth = 0; const hasF = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
addEventListener('dragenter', e => { if (hasF(e)) { e.preventDefault(); depth++; $('drop').hidden = false; } });
addEventListener('dragover', e => { if (hasF(e)) e.preventDefault(); });
addEventListener('dragleave', e => { if (hasF(e) && --depth <= 0) { depth = 0; $('drop').hidden = true; } });
addEventListener('drop', e => { if (!hasF(e)) return; e.preventDefault(); depth = 0; $('drop').hidden = true; addFiles([...e.dataTransfer.files]); });
let tt; const toast = m => { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(tt); tt = setTimeout(() => $('toast').hidden = true, 3500); };
let dl = null; if (window.claude && claude.use) claude.use('downloads').then(d => dl = d, () => {});
async function save(filename, data, type) {
  $('exp').open = false; const blob = new Blob([data], { type });
  if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
$('xAll').onclick = () => { if (!R) { toast('Sanitize something first.'); $('exp').open = false; return; } R.files.forEach((f, i) => setTimeout(() => save(outName(f.name), f.text, 'text/plain'), i * 300)); };
$('xMap').onclick = () => R ? save('replacements-KEEP-PRIVATE.csv', mappingCsv(R.S), 'text/csv') : (toast('Sanitize something first.'), $('exp').open = false);
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = SAN_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; files = []; src.value = SAN_SAMPLES.find(s => s.name === b.dataset.s).text; sample = b.dataset.s; for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); run(); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
$('samples').children[0].click();

// Toolkit: the Start page can send one file or every file from an archive.
BUS.attach({ tool: 'sanitize', kind: 'config', input: src, getText: () => src.value, samples: SAN_SAMPLES.map(s => s.text), accepts: () => false,
  load: (t, n) => { files = [{ name: n || 'config', text: t }]; src.value = ''; sample = ''; view = 'map'; run(); },
  loadPair: fs => { files = fs.map(f => ({ name: f.name, text: f.text })); src.value = ''; sample = ''; view = 'map'; pick = 0; run(); },
  pairNote: fs => `${plural(fs.length, 'file')} to sanitize` });
