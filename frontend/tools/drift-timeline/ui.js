/* ---------- 4. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' }, ST = { changed: 'changed', added: 'added', removed: 'removed', renamed: 'renamed', same: '·', absent: '' };
let snaps = [], R = null, view = 'map', query = '', pick = '', sample = '';
const hit = (...x) => !query || x.some(s => String(s || '').toLowerCase().includes(query.toLowerCase()));
const local = t => Number.isFinite(t) ? new Date(t).toISOString().slice(0, 16) : '';
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>Two snapshots or more</h2><p>Open configs saved on different days, drop several UCS files on the Start page, or pick the sample.</p><p>Nothing you load leaves this page.</p></div>`;
function list() {
  $('snaps').innerHTML = (R ? R.snaps : snaps).map((s, i) => `<li><span class="nm" title="${esc(s.name)}">${i + 1}. ${esc(s.name)}</span><div class="row2"><input type="datetime-local" data-date="${esc(s.name)}" value="${local(s.t)}" aria-label="Date of ${esc(s.name)}"><button class="link" data-rm="${esc(s.name)}" aria-label="Remove ${esc(s.name)}">Remove</button></div><span class="dim">${s.from === 'config' ? 'Date from the newest timestamp in the config' : s.from === 'name' ? 'Date from the file name' : s.from === 'set' ? 'Date set here' : 'No date found: set one'}</span></li>`).join('') || '<li class="dim">No snapshots yet.</li>';
}
function timeline() {
  const P = $('map'); if (!R || !R.steps.length) { P.innerHTML = empty(); return; }
  const it = l => l.filter(x => hit(x.key, x.status)).map(x => `<li><span class="st ${x.status}">${x.status}</span> ${esc(x.kind)} <button class="link" data-obj="${esc(x.key)}">${esc(short(x.name))}</button>${x.from ? ` <span class="dim">from ${esc(short(x.from))}</span>` : ''}</li>`).join('');
  P.innerHTML = `<ol class="tl">${R.snaps.map((s, i) => { const st = R.steps[i - 1], c = R.issueCounts[i];
    return `<li><h3>${esc(s.name)}</h3><span class="dim">${esc(day(s.t))} · ${c.error} errors, ${c.warn} warnings, ${c.info} notes</span>${st ? `<div class="step"><b>${st.counts.changed} changed, ${st.counts.added} added, ${st.counts.removed} removed${st.counts.renamed ? `, ${st.counts.renamed} renamed` : ''}</b>${st.items.length ? `<ul>${it(st.items) || '<li class="dim">Nothing matches the filter.</li>'}</ul>` : '<p class="dim">No change.</p>'}${st.introduced.length ? `<p style="margin:6px 0 0"><b>Issues this step added</b></p><ul>${st.introduced.map(x => `<li><span class="sev ${x.sev}">${SEVL[x.sev]}</span> ${esc(x.title)}</li>`).join('')}</ul>` : ''}${st.fixed.length ? `<p style="margin:6px 0 0"><b>Issues this step fixed</b></p><ul>${st.fixed.map(x => `<li>${esc(x.title)}</li>`).join('')}</ul>` : ''}</div>` : ''}</li>`; }).join('')}</ol>`;
}
function objects() {
  const P = $('tbl'); if (!R || !R.steps.length) { P.innerHTML = empty(); return; }
  const l = R.objects.filter(o => hit(o.key)), o = R.objects.find(x => x.key === pick);
  P.innerHTML = (o ? detail(o) : '') + `<p class="dim" style="margin-top:0">${R.objects.length} objects changed at least once. Click one to see each version.</p>`
    + (l.length ? `<div class="tbl grid"><table><tr><th>Object</th>${R.snaps.map((s, i) => `<th title="${esc(s.name)}">${i + 1}</th>`).join('')}<th>Changes</th></tr>${l.slice(0, 1500).map(x => `<tr><td><button class="link" data-obj="${esc(x.key)}">${esc(x.kind)} ${esc(short(x.name))}</button></td>${x.states.map(s => `<td class="c ${s}">${ST[s]}</td>`).join('')}<td class="n">${x.changes}</td></tr>`).join('')}</table></div>` : '<p class="dim">Nothing matches the filter.</p>');
}
function detail(o) {
  const v = objectVersions(o), line = (cls, t) => `<div class="${cls}">${cls === 'p' ? '+' : cls === 'm' ? '-' : ' '} ${esc(t)}</div>`;
  return `<div class="step" style="margin-bottom:14px"><h3 style="margin:0">${esc(o.kind)} ${esc(o.name)} <button class="link" data-obj="">Close</button></h3>${v.map(x => `<p style="margin:10px 0 0"><span class="st ${x.state}">${x.state}</span> in ${esc(R.snaps[x.at].name)}${x.prevAt >= 0 && x.state === 'changed' ? ` <span class="dim">(since ${esc(R.snaps[x.prevAt].name)})</span>` : ''}</p>${x.state === 'removed' ? '' : x.hunks.map(h => `<div class="hunk">${h.ops.map(op => op.t === '+' ? line('p', x.after[op.b]) : op.t === '-' ? line('m', x.before[op.a]) : line('', x.after[op.b])).join('')}</div>`).join('')}`).join('')}</div>`;
}
function issues() {
  const P = $('fi'); if (!R || !R.steps.length) { P.innerHTML = empty(); return; }
  const max = Math.max(1, ...R.issueCounts.map(c => c.error + c.warn + c.info));
  P.innerHTML = `<p class="dim" style="margin-top:0">Findings of the LTM and GTM checks in each snapshot.</p><div class="bars">${R.snaps.map((s, i) => { const c = R.issueCounts[i]; return `<div class="bar"><span class="mono" title="${esc(s.name)}">${i + 1}. ${esc(day(s.t))}</span><span class="track" role="img" aria-label="${c.error} errors, ${c.warn} warnings, ${c.info} notes"><span class="e" style="width:${100 * c.error / max}%"></span><span class="w" style="width:${100 * c.warn / max}%"></span><span class="i" style="width:${100 * c.info / max}%"></span></span><span class="dim">${c.error} E · ${c.warn} W · ${c.info} N</span></div>`; }).join('')}</div>`
    + `<h3>Where each issue started</h3>` + (R.steps.some(st => st.introduced.length) ? `<ul class="iss">${R.steps.flatMap(st => st.introduced.filter(x => hit(x.title)).map(x => `<li class="${x.sev}"><div class="row"><span class="sev ${x.sev}">${SEVL[x.sev]}</span><span class="t">${esc(x.title)}</span></div><p>First in ${esc(R.snaps[st.to].name)}${(() => { const f = R.steps.find(s2 => s2.to > st.to && s2.fixed.some(y => y.title === x.title)); return f ? `, fixed in ${esc(R.snaps[f.to].name)}` : ', still there in the last snapshot'; })()}.</p></li>`)).join('')}</ul>` : '<p class="dim">No step added an issue.</p>');
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; $('vFi').hidden = view !== 'fi';
  const n = R ? R.steps.reduce((a, s) => a + s.introduced.filter(x => x.sev !== 'info').length, 0) : 0;
  $('nFi').textContent = n; $('nFi').className = 'cnt' + (n ? ' w' : ' z');
  ({ map: timeline, tbl: objects, fi: issues })[view]();
}
function load() {
  R = snaps.length ? buildDrift(snaps) : null; list();
  $('stat').innerHTML = R && R.steps.length ? `<p>${R.snaps.length} snapshots, ${R.objects.length} objects changed.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
const add = (name, text) => { let n = name || `Snapshot ${snaps.length + 1}`; while (snaps.some(s => s.name === n)) n += ' (2)'; snaps.push({ name: n, text }); };
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-obj],[data-rm]'); if (!t) return;
  if (t.dataset.rm) { snaps = snaps.filter(s => s.name !== t.dataset.rm); load(); }
  else { pick = t.dataset.obj; view = 'tbl'; render(); if (pick) $('tbl').scrollIntoView({ block: 'start' }); }
});
document.addEventListener('change', e => { const n = e.target.dataset && e.target.dataset.date; if (n === undefined) return; const s = snaps.find(x => x.name === n), v = Date.parse(e.target.value + ':00Z'); if (s) { s.t = Number.isFinite(v) ? v : undefined; s.from = 'set'; load(); } });
$('add').onclick = () => { if (!$('src').value.trim()) return toast('Paste a config first.'); add('', $('src').value); $('src').value = ''; load(); };
$('q').oninput = e => { query = e.target.value.trim(); render(); };
addEventListener('keydown', e => { if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') $('exp').open = false; });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
$('clear').onclick = () => { snaps = []; pick = ''; sample = ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', false); load(); };
async function files(fs) {
  if (sample) { snaps = []; sample = ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', false); }
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop the UCS files on the Start page, which unpacks them and sends them here.` : `${f.name} is an archive. Extract bigip.conf first.`); continue; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); continue; }
    add(f.name, t.replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''));
  }
  load();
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
$('xMd').onclick = () => R && R.steps.length ? save('drift.md', driftMarkdown(R), 'text/markdown') : (toast('Load two snapshots first.'), $('exp').open = false);
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = DRIFT_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = DRIFT_SAMPLES.find(x => x.name === b.dataset.s); snaps = s.snaps.map(x => ({ ...x })); sample = s.name; pick = ''; for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); load(); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
$('samples').children[0].click();

// Toolkit: the Start page sends several configs or UCS files as a list.
BUS.attach({ tool: 'drift', kind: 'config', input: $('src'), getText: () => '', samples: [], accepts: () => false,
  load: (t, n) => { if (sample) { snaps = []; sample = ''; } add(n, t); load(); },
  loadPair: fs => { snaps = []; sample = ''; pick = ''; for (const f of fs) add(f.name, f.text); view = 'map'; load(); },
  pairNote: fs => `${fs.length} snapshots loaded.` });
