/* ---------- 3. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
let R = { mode: 'empty', rules: [] }, view = 'rule', sel = 0, query = '', name = '', flash = 0;
const src = $('src');
const worst = r => r.findings.some(f => f.sev === 'error') ? 'error' : r.findings.some(f => f.sev === 'warn') ? 'warn' : r.findings.length ? 'info' : '';
const q = () => query.toLowerCase();

// Tcl colouring: comments, strings, variables, namespaced commands, keywords, braces.
const KW = /^(when|if|elseif|else|switch|set|return|foreach|while|for|expr|class|pool|node|log|drop|reject|discard|table|event|after|persist|snat|snatpool|virtual|unset|incr|append|lappend|string|regexp|regsub|catch|scan|split|join|list|lindex|llength|default|priority|timing)$/;
function hlLine(l) {
  if (/^\s*#/.test(l)) return `<span class="tc-c">${esc(l)}</span>`;
  let o = '', i = 0;
  for (const m of l.matchAll(/("(?:\\.|[^"\\])*")|(\$\{[^}]*\}|\$(?:::)?[\w:]+)|(\b[A-Z0-9]+::[\w]+)|(\b[a-z_]+\b)|([{}[\]])/g)) {
    o += esc(l.slice(i, m.index));
    const cls = m[1] ? 's' : m[2] ? 'v' : m[3] ? 'n' : m[4] ? (KW.test(m[4]) ? 'k' : '') : 'b';
    o += cls ? `<span class="tc-${cls}">${esc(m[0])}</span>` : esc(m[0]); i = m.index + m[0].length;
  }
  return o + esc(l.slice(i));
}

function rulesList() {
  const L = $('rules');
  if (R.rules.length < 2) { L.hidden = true; return; }
  L.hidden = false;
  const l = R.rules.map((r, i) => ({ r, i })).filter(({ r }) => !query || bare(r.name).toLowerCase().includes(q()) || r.raw.toLowerCase().includes(q()));
  L.innerHTML = `<ul class="ol">${l.map(({ r, i }) => `<li><button data-r="${i}" ${i === sel ? 'aria-current="true"' : ''}><span class="dot ${worst(r)}"></span><b>${esc(bare(r.name))}</b><small>${r.kind === 'gtm rule' ? 'GTM' : r.users ? plural(r.users.length, 'VS', 'VSs') : ''}</small></button></li>`).join('')}</ul>${l.length ? '' : '<p class="dim" style="padding:8px">No iRules match the filter.</p>'}`;
}
function detail() {
  const P = $('det'), r = R.rules[sel];
  if (!r) { P.innerHTML = `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No iRule loaded</h2><p>Paste an iRule, or a bigip.conf to check every iRule in it against the virtual servers that use it. Or pick a sample.</p><p>Nothing you load leaves this page.</p></div>`; return; }
  const byLine = new Map(); for (const f of r.findings) { const k = f.line; const cur = byLine.get(k); if (!cur || ['error', 'warn', 'info'].indexOf(f.sev) < ['error', 'warn', 'info'].indexOf(cur)) byLine.set(k, f.sev); }
  const evs = [...r.scan.events].sort((a, b) => ((EVENTS[a.ev] || [])[2] ?? 50) - ((EVENTS[b.ev] || [])[2] ?? 50) || (a.priority ?? 500) - (b.priority ?? 500));
  const lines = r.raw.split('\n');
  P.innerHTML = `<div class="row"><span class="tag">${r.kind === 'pasted' ? 'Pasted iRule' : r.kind === 'gtm rule' ? 'GTM iRule' : 'LTM iRule'}</span>${r.needs.map(n => `<span class="tag">needs ${esc(NEED_LABEL[n] || n)}</span>`).join('')}</div>`
    + `<p class="big" style="margin:8px 0 4px">${esc(bare(r.name))}</p>`
    + (r.users ? `<p>${r.users.length ? `Used by ${r.users.map(u => BUS.embedded ? `<button class="link" data-vs="${esc(u)}">${esc(bare(u))}</button>` : `<span class="mono">${esc(bare(u))}</span>`).join(', ')}` : '<span class="dim">No virtual server in this config uses it.</span>'}</p>` : '')
    + `<h3>Events, in the order BIG-IP runs them</h3><div class="evs">${evs.map((e, k) => `${k ? '<span class="ar">→</span>' : ''}<span class="ev" title="${esc((EVENTS[e.ev] || ['Unknown event'])[0])}">${esc(e.ev)}${e.priority !== null ? ` <span class="dim">p${e.priority}</span>` : ''}</span>`).join('') || '<span class="dim">none</span>'}</div>`
    + `<h3>Findings (${r.findings.length})</h3>` + (r.findings.length ? `<ul class="iss">${r.findings.map(f => `<li class="${f.sev} click" data-line="${f.line}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span><span class="dim mono">line ${f.line + r.offset}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}</li>`).join('')}</ul>` : '<p class="dim">Nothing to report.</p>')
    + `<h3>Code</h3><div class="code" id="code">${lines.map((l, i) => `<div class="r ${byLine.get(i + 1) || ''} ${flash === i + 1 ? 'flash' : ''}" id="L${i + 1}"><span class="no">${i + 1 + r.offset}</span><span class="t">${hlLine(l)}</span></div>`).join('')}</div>`
    + (r.used.length ? `<h3>Commands used</h3><div class="tbl"><table><tr><th>Command</th><th>Times</th><th>What it does</th></tr>${r.used.map(([c, n]) => `<tr><td class="mono">${esc(c)}</td><td class="n">${n}</td><td>${esc(COMMANDS[c] || '')}</td></tr>`).join('')}</table></div>` : '');
}
function allFindings() {
  const P = $('all');
  if (!R.rules.length) { P.innerHTML = '<p class="dim">Load iRules first.</p>'; return; }
  const c = s => R.rules.reduce((a, r) => a + r.findings.filter(f => f.sev === s).length, 0);
  P.innerHTML = `<p style="margin-bottom:12px">${plural(R.rules.length, 'iRule')}: ${plural(c('error'), 'error')}, ${plural(c('warn'), 'warning')}, ${plural(c('info'), 'note')}.</p>` + R.rules.map((r, i) => {
    const l = r.findings.filter(f => !query || (f.title + ' ' + f.detail + ' ' + r.name).toLowerCase().includes(q()));
    return l.length ? `<h3>${esc(bare(r.name))}</h3><ul class="iss">${l.map(f => `<li class="${f.sev} click" data-rl="${i}:${f.line}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span><span class="dim mono">line ${f.line + r.offset}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}</li>`).join('')}</ul>` : '';
  }).join('');
}
function reference() {
  const P = $('ref'), hit = (...x) => !query || x.some(s => String(s).toLowerCase().includes(q()));
  const ev = Object.entries(EVENTS).filter(([k, v]) => hit(k, v[0])).sort((a, b) => a[1][2] - b[1][2]);
  const cm = Object.entries(COMMANDS).filter(([k, v]) => hit(k, v)).sort((a, b) => a[0].localeCompare(b[0]));
  P.innerHTML = `<h3 style="margin-top:0">Events (${ev.length}), in the order they run on a connection</h3><div class="tbl"><table><tr><th>Event</th><th>When it runs</th><th>Needs</th></tr>${ev.map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td>${esc(v[0])}</td><td>${esc(v[1] ? NEED_LABEL[v[1]] || v[1] : '')}</td></tr>`).join('')}</table></div>`
    + `<h3>Commands (${cm.length})</h3><div class="tbl"><table><tr><th>Command</th><th>What it does</th></tr>${cm.map(([k, v]) => `<tr><td class="mono">${esc(k)}</td><td>${esc(v)}</td></tr>`).join('')}</table></div>`
    + '<p class="dim" style="margin-top:12px;font-size:13px">A short list for orientation. F5\'s iRules reference on clouddocs.f5.com has every event and command with the versions they work in.</p>';
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vRule').hidden = view !== 'rule'; $('vAll').hidden = view !== 'all'; $('vRef').hidden = view !== 'ref';
  const e = R.rules.reduce((a, r) => a + r.findings.filter(f => f.sev === 'error').length, 0), w = R.rules.reduce((a, r) => a + r.findings.filter(f => f.sev === 'warn').length, 0);
  $('nRule').textContent = R.rules.length; $('nAll').textContent = e || w || 0; $('nAll').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
  if (view === 'rule') { rulesList(); detail(); } else if (view === 'all') allFindings(); else reference();
}
function goLine(line) {
  flash = line; view = 'rule'; render();
  const el = $('L' + line); if (el) el.scrollIntoView({ block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
}
function load() {
  R = readRules(src.value, { name: name && !/^Pasted|^iRules in/.test(name) ? name : undefined });
  if (sel >= R.rules.length) sel = 0; flash = 0;
  const e = R.rules.reduce((a, r) => a + r.findings.filter(f => f.sev === 'error').length, 0);
  $('stat').innerHTML = R.mode === 'empty' ? '<p class="dim">Nothing you load leaves this page.</p>' : `<p>${R.mode === 'config' ? `${plural(R.rules.length, 'iRule')} found in the config${R.model ? ', checked against the virtual servers that use them' : ''}` : 'One iRule'}, ${plural(e, 'error')}.</p>${(R.warnings || []).slice(0, 5).map(w => `<p style="color:var(--warn)">Line ${w.line}: ${esc(w.msg)}</p>`).join('')}<p class="dim">Nothing you load leaves this page.</p>`;
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-r],[data-line],[data-rl],[data-vs]'); if (!t) return;
  if (t.dataset.r) { sel = +t.dataset.r; flash = 0; render(); $('det').scrollTop = 0; }
  else if (t.dataset.line) goLine(+t.dataset.line);
  else if (t.dataset.rl) { const [i, l] = t.dataset.rl.split(':').map(Number); sel = i; goLine(l); }
  else if (t.dataset.vs) BUS.open('ltm', { id: 'vs:' + t.dataset.vs, text: src.value, name, label: 'virtual server ' + bare(t.dataset.vs) });
});
$('q').oninput = e => { query = e.target.value.trim(); render(); };
addEventListener('keydown', e => { if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') $('exp').open = false; });
let deb; src.addEventListener('input', () => { clearTimeout(deb); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); name = ''; deb = setTimeout(load, 400); });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
const setText = (t, label) => { src.value = t; src.scrollTop = 0; name = label || ''; sel = 0; for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); load(); };
$('clear').onclick = () => { setText(''); src.focus(); };
async function files(fs) {
  const out = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip)$/i.test(f.name)) { toast(/\.(ucs|tgz|qkview|tar)$/i.test(f.name) && BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it and opens each part in the right tool.` : `${f.name} is an archive. Extract the config from it first, or open it on the toolkit's Start page.`); return; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; }
    out.push(t);
  }
  if (out.length) { setText(out.join('\n').replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''), fs.map(f => f.name).join(', ')); if (R.mode === 'config') BUS.loaded(src.value, name); }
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
$('xMd').onclick = () => R.rules.length ? save((name.split(',')[0] || 'irules').replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_') + '-irule-check.md', report(R), 'text/markdown') : (toast('Load an iRule first.'), $('exp').open = false);
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = IRULE_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; setText(IRULE_SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
setText(IRULE_SAMPLES[0].text, IRULE_SAMPLES[0].name);

// Toolkit: iRules from a config loaded in another tab, an iRule another tab asks for, and files from the Start page.
BUS.attach({ tool: 'irule', kind: 'config', input: src, getText: () => src.value, samples: IRULE_SAMPLES.map(s => s.text), accepts: t => /^(ltm|gtm) rule\s/m.test(t), load: (t, n) => setText(t, n),
  focus: f => { const i = R.rules.findIndex(r => r.name === f.rule); if (i < 0) { BUS.bar(`${f.label || 'That iRule'} is not in the config loaded here.`, [], 5000); return; } sel = i; flash = 0; view = 'rule'; render(); $('det').scrollTop = 0; } });
