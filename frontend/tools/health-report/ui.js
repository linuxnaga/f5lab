/* ---------- 3. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
let H = null, policies = [], name = '', query = '', state = '';
const src = $('src');
const isPolicy = t => /^\s*[[{<]/.test(t);
const areaLabel = k => (AREAS.find(a => a[0] === k) || [k, k])[1];
const hit = f => !query || (f.title + ' ' + f.detail + ' ' + areaLabel(f.area)).toLowerCase().includes(query.toLowerCase());
const jump = f => BUS.embedded && f.jump ? `<button class="link noprint" data-j="${esc(JSON.stringify(f.jump))}">Open in ${esc(TOOL_NAME[f.jump.tool])}</button>` : '';
const li = f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="atag">${esc(areaLabel(f.area))}</span><span class="t">${esc(f.title)}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}${jump(f) ? `<div class="row">${jump(f)}</div>` : ''}</li>`;

function render() {
  const P = $('rep');
  if (!H || !AREAS.some(([k]) => H.areas[k].present)) {
    P.innerHTML = `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>One report for the whole box</h2><p>Paste or open bigip.conf, bigip_base.conf and bigip_gtm.conf, and any WAF policy exports. The LTM, DNS, SSL, iRule and WAF checks all run here. To read a UCS or qkview, drop it on the Start page.</p><p>Nothing you load leaves this page.</p></div>`;
    return;
  }
  const T = H.totals, top = H.all.filter(f => f.sev !== 'info' && hit(f)).slice(0, 15);
  const meta = [H.meta.hostname && `host ${H.meta.hostname}`, H.meta.version && `version ${H.meta.version}`, name && esc(name), `report date ${new Date(H.date).toISOString().slice(0, 10)}`].filter(Boolean);
  P.innerHTML = `<h2 class="big" style="margin:0">BIG-IP health report</h2><p class="dim">${meta.join(' · ')}</p>`
    + `<div class="tot"><span class="e"><b>${T.error}</b> ${T.error === 1 ? 'error' : 'errors'}</span><span class="w"><b>${T.warn}</b> ${T.warn === 1 ? 'warning' : 'warnings'}</span><span class="i"><b>${T.info}</b> ${T.info === 1 ? 'note' : 'notes'}</span></div>`
    + `<div class="cards">${AREAS.map(([k, l]) => { const A = H.areas[k]; return `<div class="card ${A.present ? '' : 'off'}"><h3>${esc(l)}</h3>${A.present ? `<div class="nums"><span class="e">${A.counts.error} E</span><span class="w">${A.counts.warn} W</span><span class="i">${A.counts.info} N</span></div><div class="inv">${A.inventory.map(([a, b]) => `${esc(a)}: ${esc(b)}`).join('<br>')}</div>${A.findings.length ? `<button class="link noprint" data-area="${k}">See all ${A.findings.length}</button>` : ''}` : `<div class="inv">Not in what was loaded.</div>`}</div>`; }).join('')}</div>`
    + `<h3>Fix first</h3>` + (top.length ? `<ul class="iss">${top.map(li).join('')}</ul>${H.all.filter(f => f.sev !== 'info' && hit(f)).length > top.length ? `<p class="dim" style="margin-top:8px">The first ${top.length} errors and warnings are listed here; every finding is in the sections below.</p>` : ''}` : `<p class="dim">${query ? 'No errors or warnings match the filter.' : 'No errors or warnings. The config hangs together.'}</p>`)
    + AREAS.filter(([k]) => H.areas[k].present).map(([k, l]) => { const A = H.areas[k], f = A.findings.filter(x => hit({ ...x, area: k })); return `<section class="area" id="area-${k}"><h3 style="font-size:15px;color:var(--ink)">${esc(l)} <span class="dim" style="font-weight:400">${A.counts.error} errors, ${A.counts.warn} warnings, ${A.counts.info} notes</span></h3>${f.length ? `<ul class="iss">${f.map(x => li({ ...x, area: k })).join('')}</ul>` : `<p class="dim">${A.findings.length ? 'Nothing matches the filter.' : 'Nothing to report.'}</p>`}</section>`; }).join('')
    + `<p class="dim" style="margin-top:20px;font-size:13px">${state ? 'Live state comes from the tmsh show output loaded with the config, as it was when it was taken. The rest are' : 'These are'} checks on the configuration${state ? '' : ', not live status: add tmsh show output (or a qkview from the Start page) to see what is up or down'}. Each finding comes from the tab named on it, which has the details.</p>`;
}
function pols() { $('pols').innerHTML = (state ? `<span class="tag">Live state: tmsh show output <button class="link" data-rmstate="1" aria-label="Remove the live state">✕</button></span>` : '') + (policies.length ? policies.map((p, i) => `<span class="tag">WAF: ${esc(p.name)} <button class="link" data-rm="${i}" aria-label="Remove ${esc(p.name)}">✕</button></span>`).join('') : '<span class="dim" style="font-size:12.5px">No WAF policies. Open JSON or XML exports to add them. tmsh show output adds live state.</span>'); }
function load() {
  H = healthReport(src.value, policies, { state });
  pols();
  $('stat').innerHTML = src.value.trim() || policies.length ? `<p>${src.value.split('\n').length} config lines, ${plural(policies.length, 'WAF policy', 'WAF policies')}.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
function setAll(config, pl, label, st = '') { state = st; src.value = config; src.scrollTop = 0; policies = pl; name = label || ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); load(); }
document.addEventListener('click', e => {
  const t = e.target.closest('[data-j],[data-area],[data-rm],[data-rmstate]'); if (!t) return;
  if (t.dataset.rmstate) { state = ''; load(); return; }
  if (t.dataset.j) { const j = JSON.parse(t.dataset.j); BUS.open(j.tool, j.focus ? { ...j.focus, text: j.tool === 'waf' ? undefined : src.value, name } : {}); }
  else if (t.dataset.area) { const el = $('area-' + t.dataset.area); if (el) el.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' }); }
  else if (t.dataset.rm) { policies.splice(+t.dataset.rm, 1); load(); }
});
$('q').oninput = e => { query = e.target.value.trim(); render(); };
$('print').onclick = () => print();
addEventListener('keydown', e => { if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') $('exp').open = false; });
let deb; src.addEventListener('input', () => { clearTimeout(deb); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); name = ''; deb = setTimeout(load, 500); });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
$('clear').onclick = () => { setAll('', [], ''); src.focus(); };
async function files(fs) {
  const cfg = [], pl = [], st = [];
  for (const f of fs) {
    if (/\.(ucs|qkview|tgz|tar|gz|zip)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it and offers this report.` : `${f.name} is an archive. Extract the configs first.`); return; }
    const t = (await f.text()).replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; }
    (isState(t) ? st : isPolicy(t) ? pl : cfg).push({ name: f.name, text: t });
  }
  // New configs replace the old ones; policies are added to the list.
  setAll(cfg.length ? cfg.map(x => x.text).join('\n') : src.value, [...policies, ...pl], [...cfg, ...pl, ...st].map(x => x.name).join(', '), st.length ? st.map(x => x.text).join('\n') : state);
  if (cfg.length) BUS.loaded(src.value, cfg.map(x => x.name).join(', '));
}
$('file').onchange = e => { files([...e.target.files]); e.target.value = ''; };
let depth = 0; const hasF = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
addEventListener('dragenter', e => { if (hasF(e)) { e.preventDefault(); depth++; $('drop').hidden = false; } });
addEventListener('dragover', e => { if (hasF(e)) e.preventDefault(); });
addEventListener('dragleave', e => { if (hasF(e) && --depth <= 0) { depth = 0; $('drop').hidden = true; } });
addEventListener('drop', e => { if (!hasF(e)) return; e.preventDefault(); depth = 0; $('drop').hidden = true; files([...e.dataTransfer.files]); });
let tt; const toast = m => { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(tt); tt = setTimeout(() => $('toast').hidden = true, 4000); };

let dl = null; if (window.claude && claude.use) claude.use('downloads').then(d => dl = d, () => {});
async function save(filename, data, type) {
  $('exp').open = false;
  const blob = new Blob([data], { type });
  if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
$('xMd').onclick = () => H && AREAS.some(([k]) => H.areas[k].present) ? save(((H.meta.hostname || name.split(',')[0] || 'bigip').replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_') || 'bigip') + '-health.md', healthMarkdown(H, name), 'text/markdown') : (toast('Load a config first.'), $('exp').open = false);
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = HEALTH_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = HEALTH_SAMPLES.find(x => x.name === b.dataset.s); setAll(s.config, s.policies.map(p => ({ ...p })), s.name, s.state || ''); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
setAll(HEALTH_SAMPLES[0].config, HEALTH_SAMPLES[0].policies.map(p => ({ ...p })), HEALTH_SAMPLES[0].name);

// Toolkit: a config loaded in another tab, or everything from the Start page (an archive, several files).
BUS.attach({ tool: 'health', kind: 'config', input: src, getText: () => src.value, samples: HEALTH_SAMPLES.map(s => s.config), accepts: t => /^(ltm|gtm|net) /m.test(t), load: (t, n) => isState(t) ? setAll(src.value, policies, name, t) : setAll(t, [], n),
  loadPair: fs => {
    const st = fs.filter(f => isState(f.text)), cfg = fs.filter(f => !isPolicy(f.text) && !isState(f.text)), pl = fs.filter(f => isPolicy(f.text));
    // "a (from x.ucs), b (from x.ucs)" -> "a, b (from x.ucs)"
    const names = [...new Set(fs.flatMap(f => f.name.split(/,\s*/)).map(n => n.replace(/ \(from [^)]*\)/, '')))], archives = [...new Set(fs.flatMap(f => [...f.name.matchAll(/\(from ([^)]*)\)/g)].map(m => m[1])))];
    setAll(cfg.map(f => f.text).join('\n'), pl, names.join(', ') + (archives.length ? ` (from ${archives.join(', ')})` : ''), st.map(f => f.text).join('\n'));
  },
  pairNote: fs => `Health report for ${plural(fs.length, 'file')}.` });
