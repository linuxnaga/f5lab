/* ---------- 4. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
let P = null, F = [], view = 'ov', query = '', name = '', entTab = 'urls', vioFilter = 'all';
const picked = new Set();
const src = $('src');
const yn = v => v === true ? '<span class="yn y">yes</span>' : v === false ? '<span class="yn n">no</span>' : '<span class="yn u" title="Not set in this file; the template decides">—</span>';
const q = () => query.toLowerCase();
const hit = (...xs) => !query || xs.some(x => String(x || '').toLowerCase().includes(q()));
const table = (heads, rows) => rows.length ? `<div class="tbl"><table><tr>${heads.map(h => `<th>${h}</th>`).join('')}</tr>${rows.join('')}</table></div>` : '<p class="dim">None in this file.</p>';

function overview() {
  const E = $('ov');
  if (!P || P.empty) { E.innerHTML = '<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No policy loaded</h2><p>Paste a WAF policy exported as JSON or XML in the Policy panel, open the file, or pick a sample.</p><p>Nothing you load leaves this page.</p></div>'; return; }
  if (P.error) { E.innerHTML = `<p style="color:var(--err)">${esc(P.error)}</p>`; return; }
  const m = /^blocking$/i.test(P.mode) ? 'blocking' : /^transparent$/i.test(P.mode) ? 'transparent' : 'unset';
  const fixable = F.filter(f => f.id && FIXES[f.id]), ids = [...new Set(fixable.map(f => f.id))];
  const card = (n, t) => `<div class="card"><b>${n}</b><span>${t}</span></div>`;
  const shown = F.filter(f => hit(f.title, f.detail));
  E.innerHTML = `<div class="hd"><h2 class="big" style="margin:0">${esc(P.name)}</h2><span class="mode ${m}">${m === 'unset' ? 'mode from template' : m}</span><span class="tag">${P.src === 'json' ? 'JSON policy' : 'XML export (best effort)'}</span></div>`
    + (P.description ? `<p class="dim">${esc(P.description)}</p>` : '')
    + rows([['Template', esc(P.template || 'not set')], ['Language', esc(P.lang)], ['Learning mode', esc(P.learning)], ['Signature staging', P.sigStaging === undefined ? '<span class="dim">from the template</span>' : P.sigStaging ? 'on' : 'off'], ['Trust X-Forwarded-For', P.trustXff === undefined ? '' : P.trustXff ? 'yes' : 'no'], ['Server technologies', esc(P.serverTech.join(', '))]])
    + `<div class="cards">${card(P.violations.length, 'violation settings')}${card(P.sets.length, 'signature sets')}${card(P.sigs.length, 'signature overrides')}${card(P.urls.length, 'URLs')}${card(P.params.length, 'parameters')}${card(P.filetypes.length, 'file types')}${card(P.ips.length, 'IP exceptions')}</div>`
    + `<h3>Hardening checklist</h3>`
    + (shown.length ? `<ul class="iss">${shown.map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}<div class="row">${f.tab !== 'ov' ? `<button class="link" data-v="${f.tab}">Open ${{ vio: 'Violations', ent: 'Entities', sig: 'Signatures' }[f.tab]}</button>` : ''}</div></li>`).join('')}</ul>` : `<p class="dim">${F.length ? 'No findings match the filter.' : 'Nothing to report. The policy blocks and the usual gaps are closed.'}</p>`)
    + (P.src === 'json' && ids.length ? `<h3>Make a hardened copy</h3><p class="dim" style="margin-bottom:8px">Pick the fixes to apply. The download is the same policy JSON with only these settings changed; import it as a new policy and test it before you enforce it.</p><ul class="iss">${ids.map(id => `<li class="info"><label class="fx2"><input type="checkbox" data-fix="${id}" ${picked.has(id) ? 'checked' : ''}>${esc(FIXES[id].label)}</label></li>`).join('')}</ul><p style="margin-top:10px"><button id="dlFix" ${picked.size ? '' : 'disabled'}>Download hardened policy (${picked.size})</button></p>` : '')
    + (P.src === 'xml' ? '<p class="dim" style="margin-top:14px;font-size:13px">XML exports differ between BIG-IP versions, so this view reads the common element names and skips the rest. For the full picture, and to download a hardened copy, export the policy as JSON (BIG-IP 15.1 and later).</p>' : '');
}
function rows(pairs) { const r = pairs.filter(p => p[1] !== '' && p[1] !== undefined); return r.length ? `<dl>${r.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>` : ''; }

function violations() {
  const E = $('vio'); if (!P || P.error || P.empty) { E.innerHTML = '<p class="dim">Load a policy first.</p>'; return; }
  const f = v => vioFilter === 'all' || (vioFilter === 'alarm' && v.alarm !== false && v.block === false) || (vioFilter === 'off' && v.alarm === false && v.block === false) || (vioFilter === 'block' && v.block === true);
  const l = P.violations.filter(v => f(v) && hit(v.name, v.desc || VIOL[v.name]));
  const chip = (k, t) => `<button data-vf="${k}" aria-pressed="${vioFilter === k}">${t}</button>`;
  E.innerHTML = `<p class="dim" style="margin-bottom:10px">Violations not listed here keep the template's settings. A blue edge marks the violations that should block in any enforced policy.</p><div class="seg">${chip('all', 'All')}${chip('block', 'Blocking')}${chip('alarm', 'Alarm only')}${chip('off', 'Off')}</div>`
    + table(['Violation', 'Alarm', 'Block', 'Learn'], l.map(v => `<tr class="${KEY_VIOL.includes(v.name) ? 'key' : ''} ${KEY_VIOL.includes(v.name) && v.block === false ? 'bad' : ''}"><td><b class="mono">${esc(v.name)}</b><br><span class="dim">${esc(v.desc || VIOL[v.name] || '')}</span></td><td>${yn(v.alarm)}</td><td>${yn(v.block)}</td><td>${yn(v.learn)}</td></tr>`))
    + `<h3>Evasion techniques</h3>${table(['Check', 'Enabled'], P.evasions.filter(e => hit(e.name)).map(e => `<tr class="${e.enabled === false ? 'bad' : ''}"><td>${esc(e.name)}</td><td>${yn(e.enabled)}</td></tr>`))}`
    + `<h3>HTTP protocol compliance</h3>${table(['Check', 'Enabled'], P.protocols.filter(e => hit(e.name)).map(e => `<tr><td>${esc(e.name)}</td><td>${yn(e.enabled)}</td></tr>`))}`;
}
function entities() {
  const E = $('ent'); if (!P || P.error || P.empty) { E.innerHTML = '<p class="dim">Load a policy first.</p>'; return; }
  const tabs = [['urls', 'URLs', P.urls.length], ['params', 'Parameters', P.params.length], ['filetypes', 'File types', P.filetypes.length], ['cookies', 'Cookies', P.cookies.length], ['headers', 'Headers', P.headers.length], ['methods', 'Methods', P.methods.length], ['ips', 'IP exceptions', P.ips.length]];
  const st = e => e.staging ? '<span class="tag" style="border-color:#6b5a2a;color:var(--warn)">staging</span>' : e.staging === false ? '<span class="dim">enforced</span>' : '<span class="dim">—</span>';
  let body = '';
  if (entTab === 'urls') body = table(['URL', 'Type', 'Protocol and method', 'Allowed', 'Staging', 'Signatures checked'], P.urls.filter(e => hit(e.name)).map(e => `<tr class="${e.sigCheck === false ? 'bad' : ''}"><td class="mono">${esc(e.name)}</td><td>${esc(e.type)}</td><td class="n">${esc([e.protocol, e.method].filter(Boolean).join(' '))}</td><td>${yn(e.allowed)}</td><td>${st(e)}</td><td>${yn(e.sigCheck)}${e.overrides ? ` <span class="dim">${plural(e.overrides, 'override')}</span>` : ''}</td></tr>`));
  if (entTab === 'params') body = table(['Parameter', 'Type', 'Value type', 'Staging', 'Signatures checked', 'Sensitive'], P.params.filter(e => hit(e.name)).map(e => `<tr class="${(SENSITIVE.test(e.name) && e.sensitive !== true && e.type !== 'wildcard') || e.sigCheck === false ? 'bad' : ''}"><td class="mono">${esc(e.name)}</td><td>${esc(e.type)}${e.level ? ` <span class="dim">${esc(e.level)}</span>` : ''}</td><td class="n">${esc([e.valueType, e.dataType].filter(Boolean).join(', '))}</td><td>${st(e)}</td><td>${yn(e.sigCheck)}${e.overrides ? ` <span class="dim">${plural(e.overrides, 'override')}</span>` : ''}</td><td>${yn(e.sensitive)}</td></tr>`));
  if (entTab === 'filetypes') body = table(['File type', 'Type', 'Allowed', 'Staging'], P.filetypes.filter(e => hit(e.name)).map(e => `<tr><td class="mono">${esc(e.name)}</td><td>${esc(e.type)}</td><td>${yn(e.allowed)}</td><td>${st(e)}</td></tr>`));
  if (entTab === 'cookies') body = table(['Cookie', 'Type', 'Enforcement', 'Staging'], P.cookies.filter(e => hit(e.name)).map(e => `<tr><td class="mono">${esc(e.name)}</td><td>${esc(e.type)}</td><td>${esc(e.enforcement)}</td><td>${st(e)}</td></tr>`));
  if (entTab === 'headers') body = table(['Header', 'Type', 'Signatures checked', 'Mandatory'], P.headers.filter(e => hit(e.name)).map(e => `<tr><td class="mono">${esc(e.name)}</td><td>${esc(e.type)}</td><td>${yn(e.sigCheck)}</td><td>${yn(e.mandatory)}</td></tr>`));
  if (entTab === 'methods') body = table(['Allowed method'], P.methods.filter(m => hit(m)).map(m => `<tr class="${/^(TRACE|TRACK|CONNECT|DEBUG)$/i.test(m) ? 'bad' : ''}"><td class="mono">${esc(m)}</td></tr>`));
  if (entTab === 'ips') body = table(['Address', 'Blocking', 'Never log', 'Ignore anomalies', 'Ignore IP reputation'], P.ips.filter(x => hit(x.ip)).map(x => { const len = ipMaskLen(x.mask || '255.255.255.255'); return `<tr class="${/never/i.test(x.block) && len <= 16 ? 'bad' : ''}"><td class="mono">${esc(x.ip)}/${len}</td><td>${esc(x.block)}</td><td>${yn(x.neverLog)}</td><td>${yn(x.ignoreAnomalies)}</td><td>${yn(x.ignoreIpReputation)}</td></tr>`; }));
  E.innerHTML = `<div class="seg">${tabs.map(([k, t, n]) => `<button data-et="${k}" aria-pressed="${entTab === k}">${t} <span class="dim">${n}</span></button>`).join('')}</div>${body}<p class="dim" style="margin-top:12px;font-size:13px">"—" means the file does not set it, so the template or BIG-IP default applies. Rows in red need a look.</p>`;
}
function signatures() {
  const E = $('sig'); if (!P || P.error || P.empty) { E.innerHTML = '<p class="dim">Load a policy first.</p>'; return; }
  E.innerHTML = rows([['Signature staging', P.sigStaging === undefined ? '<span class="dim">from the template</span>' : P.sigStaging ? '<span style="color:var(--warn)">on: new signatures only alarm</span>' : 'off'], ['Server technologies', esc(P.serverTech.join(', ') || 'none listed')], ['Threat campaigns listed', P.threatCampaigns || '']])
    + `<h3>Signature sets</h3>${table(['Set', 'Alarm', 'Block', 'Learn'], P.sets.filter(s => hit(s.name)).map(s => `<tr class="${s.block === false ? 'bad' : ''}"><td>${esc(s.name)}</td><td>${yn(s.alarm)}</td><td>${yn(s.block)}</td><td>${yn(s.learn)}</td></tr>`))}`
    + `<h3>Signature overrides</h3>${table(['Signature', 'Enabled', 'Staging'], P.sigs.filter(s => hit(s.id, s.name)).map(s => `<tr><td class="mono">${esc(s.id)}${s.name ? ` <span class="dim">${esc(s.name)}</span>` : ''}</td><td>${yn(s.enabled)}</td><td>${yn(s.staged)}</td></tr>`))}`;
}

function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  for (const [v, id] of [['ov', 'vOv'], ['vio', 'vVio'], ['ent', 'vEnt'], ['sig', 'vSig']]) $(id).hidden = view !== v;
  const n = F.filter(f => f.sev !== 'info').length;
  $('nOv').textContent = P && !P.error && !P.empty ? n : ''; $('nOv').className = 'cnt' + (F.some(f => f.sev === 'error') ? '' : n ? ' w' : ' z');
  ({ ov: overview, vio: violations, ent: entities, sig: signatures })[view]();
}
function load() {
  P = readPolicy(src.value); F = P.error || P.empty ? [] : checks(P);
  picked.clear(); for (const f of F) if (f.id && FIXES[f.id] && f.sev !== 'info') picked.add(f.id);
  $('stat').innerHTML = P.empty ? '<p class="dim">Nothing you load leaves this page.</p>' : P.error ? `<p style="color:var(--err)">${esc(P.error)}</p>` : `<p>${esc(P.name)}: ${P.src.toUpperCase()}, ${plural(F.filter(f => f.sev !== 'info').length, 'thing')} to fix.</p><p class="dim">Nothing you load leaves this page.</p>`;
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('#ov [data-v],[data-vf],[data-et],#dlFix'); if (!t) return;
  if (t.dataset.v) { view = t.dataset.v; render(); }
  else if (t.dataset.vf) { vioFilter = t.dataset.vf; violations(); }
  else if (t.dataset.et) { entTab = t.dataset.et; entities(); }
  else if (t.id === 'dlFix') downloadFixed();
});
document.addEventListener('change', e => { const b = e.target.closest('[data-fix]'); if (b) { b.checked ? picked.add(b.dataset.fix) : picked.delete(b.dataset.fix); const d = $('dlFix'); d.textContent = `Download hardened policy (${picked.size})`; d.disabled = !picked.size; } });
$('q').oninput = e => { query = e.target.value.trim(); render(); };
addEventListener('keydown', e => { if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') $('exp').open = false; });
let deb; src.addEventListener('input', () => { clearTimeout(deb); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); name = ''; deb = setTimeout(load, 400); });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
const setText = (t, label) => { src.value = t; src.scrollTop = 0; name = label || ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); load(); };
$('clear').onclick = () => { setText(''); src.focus(); };
async function files(fs) {
  const f = fs[0]; if (!f) return;
  if (/\.(tar|tgz|gz|zip|ucs|qkview)$/i.test(f.name)) { toast(`${f.name} is an archive. Export the policy as JSON or XML.`); return; }
  const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; }
  setText(t, f.name);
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
  $('exp').open = false;
  const blob = new Blob([data], { type });
  if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
const ready = () => P && !P.error && !P.empty ? true : (toast('Load a policy first.'), $('exp').open = false, false);
const base = () => (P && P.name || name || 'policy').replace(/^.*\//, '').replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_') || 'policy';
function downloadFixed() {
  if (!ready()) return;
  if (P.src !== 'json') { toast('A hardened copy needs the policy as JSON.'); $('exp').open = false; return; }
  if (!picked.size) { toast('Pick at least one fix in the Overview.'); view = 'ov'; render(); $('exp').open = false; return; }
  save(base() + '-hardened.json', JSON.stringify(harden(P, [...picked]), null, 2) + '\n', 'application/json');
}
$('xMd').onclick = () => ready() && save(base() + '-waf-check.md', report(P, F), 'text/markdown');
$('xFix').onclick = downloadFixed;
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = WAF_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; setText(WAF_SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
setText(WAF_SAMPLES[0].text, WAF_SAMPLES[0].name);

// Toolkit: open a policy dropped on the Start page.
BUS.attach({ tool: 'waf', getText: () => src.value, load: (t, n) => setText(t, n) });
