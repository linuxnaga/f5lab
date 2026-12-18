/* ---------- 3. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const KIND = { review: 'Check', skip: 'Not converted', ref: 'Kept as reference', ok: 'Converted' };
let M = null, R = null, json = '', view = 'decl', name = '';
const kindOn = { review: true, skip: true, ref: true, ok: false };
const src = $('src');

function opts() { return { tenant: $('oTenant').value.trim() || 'Converted', perVs: $('oApps').value === 'vs', schema: $('oSchema').value.trim() || '3.50.0', unused: $('oUnused').checked }; }
function run() {
  M = LTM.buildModel(src.value);
  R = convertAs3(M, opts());
  json = JSON.stringify(R.decl, null, 2);
  render();
}
const hl = s => esc(s).replace(/(&quot;(?:\\.|[^&\\]|&(?!quot;))*?&quot;)(\s*:)?|\b(true|false|null)\b|(-?\b\d+(?:\.\d+)?\b)/g, (m, str, colon, b, n) => str ? (colon ? (/^&quot;class&quot;$/.test(str) ? `<span class="j-k">${str}</span>${colon}` : `<span class="j-k">${str}</span>${colon}`) : /^&quot;(Service_\w+|Pool|Monitor|TLS_Server|TLS_Client|Certificate|Persist|HTTP_Profile|iRule|Endpoint_Policy|Data_Group|SNAT_Pool|Tenant|Application|ADC|AS3)&quot;$/.test(str) ? `<span class="j-c">${str}</span>` : `<span class="j-s">${str}</span>`) : b ? `<span class="j-b">${b}</span>` : `<span class="j-n">${n}</span>`);
function decl() {
  const s = R.stats, has = M.ltmCount > 0;
  $('sum').innerHTML = !src.value.trim() ? '<span class="dim">Paste bigip.conf in the Config panel, or pick a sample.</span>'
    : !has ? '<span style="color:var(--warn)">No ltm objects found. This converter reads bigip.conf or tmsh list ltm output.</span>'
    : `<span>${plural(s.services, 'virtual server')} converted into ${plural(s.tenants.length, 'tenant')} (${s.tenants.map(esc).join(', ') || 'none'}).</span>${s.review ? `<button class="link" data-go="review">${plural(s.review, 'item')} to check</button>` : ''}${s.skip ? `<button class="link" data-go="skip" style="color:var(--err)">${s.skip} not converted</button>` : ''}${s.ref ? `<button class="link" data-go="ref">${s.ref} kept as references</button>` : ''}`;
  $('json').innerHTML = has ? hl(json) : '';
}
function report() {
  if (!R) return;
  const c = k => R.notes.filter(n => n.kind === k).length;
  const chip = k => `<button data-kind="${k}" aria-pressed="${kindOn[k]}"><span class="sev ${k}">${KIND[k]}</span> ${c(k)}</button>`;
  const shown = R.notes.filter(n => kindOn[n.kind]), order = { skip: 0, review: 1, ref: 2, ok: 3 };
  $('rep').innerHTML = !M.ltmCount ? '<p class="dim">Load a config to convert it.</p>' : `<div class="chips">${['review', 'skip', 'ref', 'ok'].map(chip).join('')}</div>`
    + (shown.length ? `<ul class="iss">${[...shown].sort((a, b) => order[a.kind] - order[b.kind]).map(n => { const o = n.id && M.all.get(n.id); return `<li class="${n.kind}"><div class="row"><span class="sev ${n.kind}">${KIND[n.kind]}</span><span class="t">${esc(n.title)}</span></div>${n.detail ? `<p>${esc(n.detail)}</p>` : ''}${o && o.obj ? `<div class="row"><button class="link" data-cfg="${esc(n.id)}">Show in config (line ${o.line})</button>${BUS.embedded ? `<button class="link" data-ltm="${esc(n.id)}">Show in LTM viewer</button>` : ''}</div>` : ''}</li>`; }).join('')}</ul>` : '<p class="dim">Nothing with these filters.</p>')
    + '<p class="dim" style="margin-top:16px;font-size:13px">Objects in /Common that AS3 output here does not describe are kept as {"bigip": path} references, so the declaration uses the copy already on the box. Objects in other partitions cannot be referenced that way, because AS3 takes over the partition as a tenant. Test the declaration on a lab BIG-IP before deploying, and remove the original virtual servers so the addresses do not clash.</p>';
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vDecl').hidden = view !== 'decl'; $('vRep').hidden = view !== 'rep';
  const n = R ? R.stats.review + R.stats.skip : 0;
  $('nRep').textContent = n; $('nRep').className = 'cnt' + (R && R.stats.skip ? '' : n ? ' w' : ' z');
  decl(); report();
  const W = M.warnings;
  $('stat').innerHTML = src.value.trim() ? `<p>${M.objects.length} objects read, ${plural([...M.vss.values()].filter(v => !v.ghost).length, 'virtual server')}.</p>${W.slice(0, 20).map(w => `<button data-l="${w.line}">Line ${w.line}: ${esc(w.msg)}</button>`).join('')}<p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
}
function reveal(a, b) {
  showCfg(true); src.focus({ preventScroll: true }); src.setSelectionRange(a, b);
  const lh = parseFloat(getComputedStyle(src).lineHeight) || 19.5; src.scrollTop = Math.max(0, src.value.slice(0, a).split('\n').length * lh - 60); src.scrollLeft = 0;
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-kind],[data-go],[data-cfg]'); if (!t) return;
  if (t.dataset.kind) { kindOn[t.dataset.kind] = !kindOn[t.dataset.kind]; report(); }
  else if (t.dataset.go) { for (const k of Object.keys(kindOn)) kindOn[k] = k === t.dataset.go; view = 'rep'; render(); }
  else if (t.dataset.cfg) { const o = M.all.get(t.dataset.cfg); reveal(o.obj.start, o.obj.end); }
});
$('stat').onclick = e => { const b = e.target.closest('[data-l]'); if (!b) return; const ls = src.value.split('\n'), n = +b.dataset.l - 1, a = ls.slice(0, n).join('\n').length + (n ? 1 : 0); reveal(a, a + ls[n].length); };
let odeb; $('opts').addEventListener('input', () => { clearTimeout(odeb); odeb = setTimeout(run, 250); }); $('opts').addEventListener('submit', e => e.preventDefault());
let deb; src.addEventListener('input', () => { clearTimeout(deb); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); name = ''; deb = setTimeout(run, 400); });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
const setText = (t, label) => { src.value = t; src.scrollTop = 0; name = label || ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); run(); };
$('clear').onclick = () => { setText(''); src.focus(); };

/* Files */
async function files(fs) {
  const out = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip)$/i.test(f.name)) { toast(/\.(ucs|tgz|qkview|tar)$/i.test(f.name) && BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it and opens each part in the right tool.` : `${f.name} is an archive. Extract the config from it first, or open it on the toolkit's Start page.`); return; }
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
let tt; const toast = m => { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(tt); tt = setTimeout(() => $('toast').hidden = true, 3200); };

/* Export */
let dl = null; if (window.claude && claude.use) claude.use('downloads').then(d => dl = d, () => {});
async function save(filename, data, type) {
  $('exp').open = false;
  const blob = new Blob([data], { type });
  if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
const ready = () => M && M.ltmCount ? true : (toast('Load a config first.'), $('exp').open = false, false);
const base = () => (name || 'bigip').replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_').replace(/^_+|_+$/g, '') || 'bigip';
$('xJson').onclick = () => ready() && save(base() + '-as3.json', json + '\n', 'application/json');
$('xMd').onclick = () => {
  if (!ready()) return;
  const sec = k => { const l = R.notes.filter(n => n.kind === k); return l.length ? `\n## ${KIND[k]} (${l.length})\n\n` + l.map(n => `- **${n.title}**${n.detail ? `\n  ${n.detail}` : ''}`).join('\n') + '\n' : ''; };
  save(base() + '-as3-report.md', `# AS3 conversion report\n\n${plural(R.stats.services, 'virtual server')} converted into ${R.stats.tenants.join(', ') || 'no tenants'}, schemaVersion ${opts().schema}.\n${sec('skip')}${sec('review')}${sec('ref')}${sec('ok')}`, 'text/markdown');
};
$('copy').onclick = async () => { if (!ready()) return; try { await navigator.clipboard.writeText(json); toast('Declaration copied.'); } catch { const r = document.createRange(); r.selectNodeContents($('json')); getSelection().removeAllRanges(); getSelection().addRange(r); toast('Copying is blocked here. The JSON is selected; press Ctrl+C or Cmd+C.'); } };
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });
addEventListener('keydown', e => { if (e.key === 'Escape') $('exp').open = false; });

$('samples').innerHTML = AS3_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; setText(AS3_SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1100);
setText(AS3_SAMPLES[0].text, AS3_SAMPLES[0].name);

// Toolkit: share configs, show report objects in the LTM viewer, and scroll to a service another tab asks for.
document.addEventListener('click', e => { const b = e.target.closest('[data-ltm]'); if (!b) return; const o = M.all.get(b.dataset.ltm); BUS.open('ltm', { id: o.id, text: src.value, name, label: bare(o.name) }); });
BUS.attach({ tool: 'as3', kind: 'config', input: src, getText: () => src.value, samples: AS3_SAMPLES.map(s => s.text), accepts: t => /^ltm /m.test(t), load: (t, n) => setText(t, n),
  focus: f => {
    view = 'decl'; render(); if (!f.vs) return;
    const n = f.vs.replace(/^.*\//, '').replace(/[^A-Za-z0-9_-]/g, '_'), lines = json.split('\n');
    const i = lines.findIndex((l, k) => l.trim() === `"${n}": {` && /"class": "Service_/.test(lines[k + 1] || ''));
    if (i < 0) { BUS.bar(`${f.label || f.vs} is not converted here. The Report says why.`, [], 5000); return; }
    const lh = parseFloat(getComputedStyle($('json')).lineHeight) || 20; $('jsonw').scrollTop = Math.max(0, i * lh - 40);
    BUS.bar(`Showing the AS3 service for ${f.label || f.vs}.`, [], 3500);
  } });
