/* ---------- 3. Interface ---------- */
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
let X = null, C = null, view = 'map', query = '', name = '', boxText = '', boxName = '';
const sevOn = { error: true, warn: true, info: true };
const src = $('src');
const hit = (...x) => !query || x.some(s => String(s || '').toLowerCase().includes(query.toLowerCase()));
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No AS3 declaration</h2><p>Paste one, open a .json file, or pick the sample. The AS3 converter makes them from bigip.conf.</p><p>Nothing you load leaves this page.</p></div>`;
const bad = () => `<p class="lookr bad">${esc(X.error)}</p>`;
const desc = o => { const c = o.cls, v = o.o; if (/^Service_/.test(c)) return `${(v.virtualAddresses || []).map(a => Array.isArray(a) ? a[0] : typeof a === 'object' ? a.use || a.bigip : a).join(', ')}:${v.virtualPort ?? ({ Service_HTTP: 80, Service_HTTPS: 443 })[c] ?? 0}`; if (c === 'Pool') return `${(v.members || []).reduce((k, m) => k + (m.serverAddresses || []).length, 0)} members`; if (c === 'Monitor') return v.monitorType || ''; return ''; };
function objects() {
  const P = $('map'); if (!X) { P.innerHTML = empty(); return; } if (X.error) { P.innerHTML = bad(); return; }
  P.innerHTML = `<p class="dim" style="margin-top:0">${aplural(X.counts.tenants, 'tenant')}, ${aplural(X.counts.apps, 'application')}, ${aplural(X.counts.objects, 'object')}. Action: ${esc(X.R.action)}${X.R.schema ? `, schema ${esc(X.R.schema)}` : ''}.</p><ul class="tree">${X.R.tenants.map(t => `<li><h3>${esc(t.name)} <span class="dim" style="font-weight:400">tenant (partition /${esc(t.name)})</span></h3>${t.apps.map(a => { const l = a.objects.filter(o => hit(o.name, o.cls, desc(o))); return l.length || !query ? `<div class="app"><h4>${esc(a.name)}${a.template ? ` <span class="dim">template ${esc(a.template)}</span>` : ''}</h4><div class="objs">${l.map(o => `<span class="obj ${/^Service_/.test(o.cls) ? 'svc' : ''} ${X.R.unsupported.has(o.cls) ? 'odd' : ''}">${esc(o.name)} <small>${esc(o.cls)}${desc(o) ? ' · ' + esc(desc(o)) : ''}</small></span>`).join('') || '<span class="dim">Nothing matches.</span>'}</div></div>` : ''; }).join('')}</li>`).join('')}</ul>`;
}
function findings() {
  const P = $('fi'); if (!X) { P.innerHTML = empty(); return; } if (X.error) { P.innerHTML = bad(); return; }
  const c = s => X.findings.filter(f => f.sev === s).length, chip = (s, t) => `<button data-sev="${s}" aria-pressed="${sevOn[s]}"><span class="sev ${s}">${t}</span> ${c(s)}</button>`;
  const l = X.findings.filter(f => sevOn[f.sev] && hit(f.title, f.detail));
  P.innerHTML = `<div class="chips">${chip('error', 'Errors')}${chip('warn', 'Warnings')}${chip('info', 'Notes')}</div>` + (l.length ? `<ul class="iss">${l.map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}${explainHtml(f.title)}${f.where === 'LTM checks' ? '<p class="dim">From the LTM checks, on what AS3 would create.</p>' : ''}</li>`).join('')}</ul>` : `<p class="dim">${X.findings.length ? 'Nothing matches these filters.' : 'No findings.'}</p>`);
}
function tmsh() {
  const P = $('tbl'); if (!X) { P.innerHTML = empty(); return; } if (X.error) { P.innerHTML = bad(); return; }
  P.innerHTML = `<div class="bar2" style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px"><span class="dim" style="flex:1">What AS3 would create, as tmsh. Open it in another tab to check it like a bigip.conf.</span>${[['ltm', 'LTM viewer'], ['health', 'Health report'], ['path', 'Path tracer']].map(([k, l]) => `<button class="btn" data-open="${k}">Open in ${l}</button>`).join('')}</div><pre class="code">${esc(X.tmsh)}</pre>`;
}
const STATUS = { change: 'set back', remove: 'removed', create: 'created', same: 'unchanged' };
function compareView() {
  const P = $('cmp'); if (!X) { P.innerHTML = empty(); return; } if (X.error) { P.innerHTML = bad(); return; }
  const pos = $('box') ? $('box').selectionStart : null;
  P.innerHTML = `<div class="boxin"><label for="box" class="dim">The BIG-IP's config: bigip.conf, or tmsh list ltm for the tenants${boxName ? ` (${esc(boxName)})` : ''}</label><textarea id="box" spellcheck="false" wrap="off" placeholder="Paste the running config of the BIG-IP this declaration goes to.">${esc(boxText)}</textarea><div><label class="btn" for="boxFile">Open its bigip.conf</label><input id="boxFile" type="file" accept=".conf,.txt,text/plain" multiple style="position:absolute;opacity:0;width:1px;height:1px"></div></div>`
    + (!boxText.trim() ? '<p class="dim">The next deployment creates what is missing, removes what is in these tenants but not declared (AS3 owns a tenant whole), and sets back whatever differs, including changes made by hand.</p>'
      : C.error ? `<p class="lookr bad">${esc(C.error)}</p>`
      : `<p>${C.counts.create} created, <b>${C.counts.change} set back</b>, <b>${C.counts.remove} removed</b>, ${C.counts.same} unchanged.${C.present.length < C.tenants.length ? ` Not on this BIG-IP yet: ${esc(C.tenants.filter(t => !C.present.includes(t)).join(', '))}.` : ''}</p>`
      + `<div class="tbl"><table><tr><th>What happens</th><th>Object</th><th>Differences</th></tr>${C.rows.filter(r => r.status !== 'same' && hit(r.name, r.kind)).map(r => `<tr><td><span class="st ${r.status}">${STATUS[r.status]}</span></td><td class="n">${esc(r.kind)} ${esc(r.name)}</td><td>${r.fields.map(f => `<p class="fd"><b>${esc(f.field)}</b>: on the BIG-IP <code>${esc(f.box || '(none)')}</code>, declared <code>${esc(f.as3 || '(none)')}</code></p>`).join('') || (r.status === 'remove' ? '<span class="dim">Not in the declaration</span>' : r.status === 'create' ? '<span class="dim">Not on the BIG-IP</span>' : '')}</td></tr>`).join('') || '<tr><td colspan="3" class="dim">Nothing changes: the BIG-IP matches the declaration.</td></tr>'}</table></div>`
      + '<p class="dim">Objects are compared by what they do (addresses, pools, profiles, members, monitor timings, iRule code). Built-in profiles AS3 picks are compared by type. Nodes and virtual addresses AS3 manages are not listed.</p>');
  if (pos !== null && $('box')) { $('box').focus(); $('box').setSelectionRange(pos, pos); }
}
const compareNow = () => { C = X && !X.error && boxText.trim() ? compareAs3(X, boxText) : null; const n = C && !C.error ? C.counts.change + C.counts.remove : 0; $('nCmp').textContent = n; $('nCmp').className = 'cnt' + (n ? ' w' : ' z'); };
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; $('vFi').hidden = view !== 'fi'; $('vCmp').hidden = view !== 'cmp';
  const e = X && !X.error ? X.findings.filter(f => f.sev === 'error').length : 0, w = X && !X.error ? X.findings.filter(f => f.sev === 'warn').length : 0;
  $('nFi').textContent = e || w || 0; $('nFi').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
  ({ map: objects, fi: findings, tbl: tmsh, cmp: compareView })[view]();
}
function load() {
  X = src.value.trim() ? checkAs3(src.value) : null; compareNow();
  $('stat').innerHTML = X && !X.error ? `<p>${aplural(X.counts.services, 'service')}, ${X.findings.filter(f => f.sev === 'error').length} errors.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-sev],[data-open]'); if (!t) return;
  if (t.dataset.sev) { sevOn[t.dataset.sev] = !sevOn[t.dataset.sev]; findings(); }
  else if (X && !X.error) { if (!BUS.embedded) { toast('Open the toolkit to send this to another tab, or download it as tmsh.'); return; } BUS.share('config', X.tmsh, `${name || 'AS3 declaration'} (as tmsh)`); BUS.open(t.dataset.open); }
});
$('q').oninput = e => { query = e.target.value.trim(); render(); };
let bd; document.addEventListener('input', e => { if (e.target.id !== 'box') return; clearTimeout(bd); bd = setTimeout(() => { boxText = e.target.value; boxName = ''; compareNow(); compareView(); }, 400); });
document.addEventListener('change', async e => { if (e.target.id !== 'boxFile') return; const fs = [...e.target.files]; boxText = (await Promise.all(fs.map(f => f.text()))).join('\n'); boxName = fs.map(f => f.name).join(', '); compareNow(); compareView(); });
let deb; src.addEventListener('input', () => { clearTimeout(deb); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); name = ''; deb = setTimeout(load, 400); });
const setText = (t, label) => { src.value = t; src.scrollTop = 0; name = label || ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); load(); };
$('clear').onclick = () => { setText(''); src.focus(); };
async function files(fs) {
  const f = fs[0]; if (!f) return;
  if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(`${f.name} is an archive. AS3 declarations are JSON files.`); return; }
  const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; }
  setText(t.replace(/^\uFEFF/, ''), f.name);
}
$('file').onchange = e => { files([...e.target.files]); e.target.value = ''; };
PAGE.onDrop(fs => files(fs));
const base = () => (name || 'as3').replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_');
$('xMd').onclick = () => X && !X.error ? save(base() + '-as3.md', as3Markdown(X), 'text/markdown') : (toast('Load a declaration first.'), PAGE.closeMenu());
$('xCmp').onclick = () => C && !C.error ? save(base() + '-compare.md', compareMarkdown(C, boxName), 'text/markdown') : (toast('Add the BIG-IP config in Compare first.'), PAGE.closeMenu());
$('xTmsh').onclick = () => X && !X.error ? save(base() + '-as-tmsh.conf', X.tmsh, 'text/plain') : (toast('Load a declaration first.'), PAGE.closeMenu());

$('samples').innerHTML = AS3_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; setText(AS3_SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (innerWidth <= 1000) PAGE.showCfg(false); };
setText(AS3_SAMPLES[0].text, AS3_SAMPLES[0].name);

// Toolkit: an AS3 file from the Start page.
BUS.attach({ tool: 'as3view', kind: 'as3', input: src, getText: () => src.value, samples: AS3_SAMPLES.map(s => s.text), accepts: () => false, load: (t, n) => setText(t, n),
  // From the Start page: a declaration and a BIG-IP config together go straight to Compare.
  loadPair: fs => { const d = fs.find(f => /^\s*\{/.test(f.text)), b = fs.filter(f => f !== d); if (d) setText(d.text, d.name); boxText = b.map(f => f.text).join('\n'); boxName = b.map(f => f.name).join(', '); compareNow(); view = boxText ? 'cmp' : 'map'; render(); },
  pairNote: () => 'The declaration and the BIG-IP config are compared.' });
