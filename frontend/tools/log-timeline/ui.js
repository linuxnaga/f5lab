/* ---------- 3. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const KINDS = [['member', 'Pool members'], ['pool', 'Pools'], ['node', 'Nodes'], ['vs', 'Virtual servers'], ['vaddr', 'Virtual addresses'], ['gtm', 'GTM objects']];
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
let A = null, view = 'tl', win = null, query = '', sel = null, focusIds = null, focusLabel = '', limit = 500, name = '';
const sevOn = { err: true, warn: true, info: true };
let kindSel = '';
const src = $('src');
const span = () => win || [A.t0, Math.max(A.t1, A.t0 + 1000)];
const withDate = () => A && new Date(A.t0).toISOString().slice(0, 10) !== new Date(A.t1).toISOString().slice(0, 10);
const T = t => fmtTime(t, withDate());
const sevClass = s => s <= 3 ? 'err' : s === 4 ? 'warn' : 'info';

/* ---------- Histogram ---------- */
function hist() {
  const svg = $('hist'), W = Math.max(300, svg.clientWidth || 800), H = 118, P = 8, top = 6, h = 82;
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
  if (!A || !A.events.length) { svg.innerHTML = `<text class="ax" x="${P}" y="50">No events yet.</text>`; return; }
  const [a, b] = span(), { bins, size } = buckets(A.events, a, b), max = Math.max(1, ...bins.map(x => x.err + x.warn + x.info)), bw = (W - 2 * P) / bins.length;
  const x = t => P + (t - a) / (b - a) * (W - 2 * P);
  let s = '';
  bins.forEach((bn, i) => {
    let y = top + h; const parts = [['info', '#4a5361'], ['warn', '#f3c26b'], ['err', '#ff6b81']];
    for (const [k, c] of parts) { if (!bn[k]) continue; const hh = Math.max(1.5, bn[k] / max * h); y -= hh; s += `<rect x="${(P + i * bw + 0.5).toFixed(1)}" y="${y.toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${hh.toFixed(1)}" fill="${c}"/>`; }
    s += `<rect x="${(P + i * bw).toFixed(1)}" y="${top}" width="${bw.toFixed(1)}" height="${h}" fill="transparent"><title>${esc(`${T(bn.from)}: ${bn.err} errors, ${bn.warn} warnings, ${bn.info} other`)}</title></rect>`;
  });
  const n = Math.max(2, Math.min(8, Math.floor(W / 130))), step = (b - a) / n;
  for (let i = 0; i <= n; i++) { const t = a + i * step, xx = x(t); s += `<line x1="${xx}" x2="${xx}" y1="${top + h}" y2="${top + h + 4}" stroke="#4a5361"/><text class="ax" x="${xx}" y="${H - 6}" text-anchor="${i === 0 ? 'start' : i === n ? 'end' : 'middle'}">${esc(fmtTime(t, withDate() && (i === 0 || i === n)))}</text>`; }
  s += `<rect id="brush" x="0" y="${top}" width="0" height="${h}" fill="#8fa2ff33" stroke="#8fa2ff" hidden/>`;
  svg.innerHTML = s; svg.dataset.a = a; svg.dataset.b = b; svg.dataset.size = size;
}
let drag = null;
$('hist').addEventListener('pointerdown', e => { if (!A || !A.events.length) return; const r = $('hist').getBoundingClientRect(); drag = { x0: e.clientX - r.left, r }; $('hist').setPointerCapture(e.pointerId); });
$('hist').addEventListener('pointermove', e => {
  if (!drag) return; const x1 = e.clientX - drag.r.left, br = $('brush'), k = (+$('hist').viewBox.baseVal.width || drag.r.width) / drag.r.width;
  br.removeAttribute('hidden'); br.setAttribute('x', Math.min(drag.x0, x1) * k); br.setAttribute('width', Math.abs(x1 - drag.x0) * k);
});
$('hist').addEventListener('pointerup', e => {
  if (!drag) return; const r = drag.r, x1 = e.clientX - r.left, P = 8 * r.width / (+$('hist').viewBox.baseVal.width || r.width), [a, b] = span();
  const tAt = px => a + Math.min(1, Math.max(0, (px - P) / (r.width - 2 * P))) * (b - a);
  if (Math.abs(x1 - drag.x0) > 5) zoomTo(tAt(Math.min(drag.x0, x1)), tAt(Math.max(drag.x0, x1)));
  else { const size = +$('hist').dataset.size, t = tAt(x1), f = Math.floor(t / size) * size; zoomTo(f, f + size); }
  drag = null;
});
function zoomTo(a, b) { if (b - a < 2000) { const m = (a + b) / 2; a = m - 1000; b = m + 1000; } win = [Math.max(A.t0 - 60e3, a), Math.min(A.t1 + 60e3, b)]; limit = 500; render(); }

/* ---------- Lanes ---------- */
function lanes() {
  const L = $('lanes');
  if (!A || !A.events.length) { L.innerHTML = `<div class="empty" style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No log loaded</h2><p>Paste BIG-IP log lines in the Logs panel, open files (ltm, ltm.1, ltm.2.gz…), or pick a sample.</p><p>Nothing you load leaves this page.</p></div>`; return; }
  const [a, b] = span(), pct = t => ((Math.min(b, Math.max(a, t)) - a) / (b - a) * 100).toFixed(3), q = query.toLowerCase();
  const subj = A.subjects.filter(s => !q || s.label.toLowerCase().includes(q) || s.key.toLowerCase().includes(q));
  const marks = A.events.filter(e => (e.kind === 'config' || (e.kind === 'failover' && e.state)) && e.t >= a && e.t <= b);
  let html = `<div class="ln" style="cursor:default"><div class="lb"><small>Config changes and failovers</small></div><div class="mk">${marks.map(e => `<b class="${e.kind === 'config' ? 'cfg' : 'fo'}" style="left:${pct(e.t)}%" data-ev="${e.i}" title="${esc(`${T(e.t)} ${e.host}: ${e.kind === 'config' ? 'config change' + (e.user ? ' by ' + e.user : '') : e.state + (e.tg ? ' for ' + short(e.tg) : '')}`)}"></b>`).join('')}</div></div>`;
  for (const [k, title] of KINDS) {
    const l = subj.filter(s => s.kind === k).sort((x, y) => y.downMs - x.downMs || x.label.localeCompare(y.label));
    if (!l.length) continue;
    html += `<div class="lg">${esc(title)} (${l.length})</div>` + l.map(s => `<div class="ln" data-subj="${esc(s.key)}" ${sel === s.key ? 'aria-current="true"' : ''} role="button" tabindex="0"><div class="lb"><span class="dot ${s.end === 'down' ? 'error' : s.drops ? 'warn' : ''}"></span>${esc(s.label)}${s.drops ? `<small>${plural(s.drops, 'drop')}</small>` : ''}</div><div class="tr2">${s.seg.filter(g => g.to >= a && g.from <= b && g.state !== 'unknown').map(g => `<i class="${g.state}" style="left:${pct(g.from)}%;width:${Math.max(0.15, pct(g.to) - pct(g.from))}%" title="${esc(`${g.state} ${T(g.from)} to ${T(g.to)} (${durText(g.to - g.from)})${g.why ? '\n' + g.why : ''}`)}"></i>`).join('')}</div></div>`).join('');
  }
  if (!subj.length) html += `<p class="dim" style="padding:12px 16px">${A.subjects.length ? 'No names match the filter.' : 'No status changes in this log. See Findings and Events.'}</p>`;
  html += `<div class="ln" style="cursor:default;margin-top:12px"><div></div><div class="lgd"><span><i style="background:#1f6b45"></i>up</span><span><i style="background:#c2445a"></i>down</span><span><i style="background:repeating-linear-gradient(45deg,#4a5361 0 3px,#2a303a 3px 6px)"></i>disabled</span><span><i style="background:repeating-linear-gradient(90deg,#1a1f27 0 3px,#151920 3px 6px)"></i>not known</span><span><i style="background:#8fa2ff;width:3px"></i>config change</span><span><i style="background:#ff9aa8;width:3px"></i>failover</span></div></div>`;
  L.innerHTML = html;
}
function tbar() {
  const [a, b] = A && A.events.length ? span() : [0, 0];
  $('tbar').innerHTML = A && A.events.length ? `<span>${esc(T(a))} to ${esc(T(b))} <span class="dim">(${durText(b - a)}${win ? ', zoomed' : ''}, times as written in the log)</span></span>${win ? '<button id="unzoom">Show the whole log</button>' : '<span class="dim">Drag across the chart to zoom in.</span>'}<span class="sp"></span><span class="dim">${plural(A.hosts.length, 'host')}: ${esc(A.hosts.join(', '))}</span>` : '';
}

/* ---------- Findings ---------- */
function findings() {
  const P = $('fi');
  if (!A || !A.events.length) { P.innerHTML = '<p class="dim">Load a log to see findings.</p>'; return; }
  const q = query.toLowerCase(), l = A.findings.filter(f => !q || (f.title + ' ' + f.detail).toLowerCase().includes(q));
  P.innerHTML = `<p style="margin-bottom:14px">${plural(A.events.length, 'event')} from ${esc(A.hosts.join(', '))}, ${esc(T(A.t0))} to ${esc(T(A.t1))}.</p>`
    + (l.length ? `<ul class="iss">${l.map((f, i) => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span>${f.at ? `<span class="dim mono">${esc(T(f.at))}</span>` : ''}</div><p>${esc(f.detail)}</p><div class="row">${f.at ? `<button class="link" data-fz="${A.findings.indexOf(f)}">Show on the timeline</button>` : ''}${(f.related && f.related.length) || f.keys.length ? `<button class="link" data-fe="${A.findings.indexOf(f)}">Show the events</button>` : ''}${BUS.embedded && f.keys.length === 1 && jumpFor(f.keys[0]) ? `<button class="link" data-jump="${esc(f.keys[0])}">Open in ${jumpFor(f.keys[0]).tool === 'ltm' ? 'LTM' : 'GTM'} viewer</button>` : ''}</div></li>`).join('')}</ul>` : `<p class="dim">${A.findings.length ? 'No findings match the filter.' : 'Nothing stands out in this log.'}</p>`)
    + '<p class="dim" style="margin-top:16px;font-size:13px">Findings come from BIG-IP status messages (monitor up and down, pool availability, failover, GTM state changes), iRule Tcl errors, SSL handshake failures and repeated warnings. Logs show only changes, so a member\'s state before its first message is "not known" unless the message says how long it had been up.</p>';
}

/* ---------- Events ---------- */
function shownEvents() {
  if (!A) return [];
  const [a, b] = span(), q = query.toLowerCase();
  return A.events.filter(e => (!focusIds || focusIds.has(e.i)) && e.t >= a && e.t <= b && sevOn[sevClass(e.sev)] && (!kindSel || e.kind === kindSel) && (!q || e.text.toLowerCase().includes(q) || e.host.toLowerCase().includes(q) || e.proc.toLowerCase().includes(q)));
}
function events() {
  const P = $('ev');
  if (!A || !A.events.length) { P.innerHTML = '<p class="dim">Load a log to see its events.</p>'; return; }
  const l = shownEvents(), c = k => A.events.filter(e => sevClass(e.sev) === k).length;
  const chip = (k, t) => `<button data-sv="${k}" aria-pressed="${sevOn[k]}"><span class="sev ${k === 'err' ? 'error' : k === 'warn' ? 'warn' : 'info'}">${t}</span> ${c(k)}</button>`;
  const kinds = [['', 'All kinds'], ['member', 'Pool members'], ['node', 'Nodes'], ['pool', 'Pools'], ['vaddr', 'Virtual addresses'], ['gtm', 'GTM'], ['failover', 'Failover and HA'], ['config', 'Config changes'], ['irule', 'iRule errors'], ['ssl', 'SSL handshakes'], ['other', 'Other']];
  P.innerHTML = `<div class="filt">${chip('err', 'Errors')}${chip('warn', 'Warnings')}${chip('info', 'Other')}<select id="kind" aria-label="Kind">${kinds.map(([v, t]) => `<option value="${v}" ${kindSel === v ? 'selected' : ''}>${t}</option>`).join('')}</select>${focusIds ? `<span class="tag">${esc(focusLabel)} <button class="link" id="unfocus" aria-label="Clear this filter">✕</button></span>` : ''}${sel && BUS.embedded && jumpFor(sel) ? `<button class="link" data-jump="${esc(sel)}">Open in ${jumpFor(sel).tool === 'ltm' ? 'LTM' : 'GTM'} viewer</button>` : ''}${win ? '<span class="tag">zoomed time range <button class="link" id="unzoom2" aria-label="Show the whole log">✕</button></span>' : ''}<span class="dim">${plural(l.length, 'event')}</span></div>`
    + (l.length ? `<div class="tbl"><table id="evs"><tr><th>Time</th><th>Host</th><th>Level</th><th>Process</th><th>Message</th></tr>${l.slice(0, limit).map(e => `<tr class="${sel && e.key === sel ? 'hit' : ''}"><td class="tm">${esc(T(e.t))}</td><td class="tm">${esc(e.host)}</td><td class="sv"><span class="sev ${sevClass(e.sev) === 'err' ? 'error' : sevClass(e.sev) === 'warn' ? 'warn' : 'info'}">${esc(SEV_NAME[e.sev])}</span></td><td class="tm">${esc(e.proc)}</td><td class="msg">${e.id ? `<span class="dim">${esc(e.id)}</span> ` : ''}${esc(e.text)}</td></tr>`).join('')}</table></div>${l.length > limit ? `<p style="margin-top:10px"><button id="more">Show ${Math.min(500, l.length - limit)} more</button></p>` : ''}` : '<p class="dim">No events match these filters.</p>');
}

/* ---------- State ---------- */
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vTl').hidden = view !== 'tl'; $('vFi').hidden = view !== 'fi'; $('vEv').hidden = view !== 'ev';
  const nf = A ? A.findings.filter(f => f.sev !== 'info').length : 0;
  $('nFi').textContent = nf; $('nFi').className = 'cnt' + (A && A.findings.some(f => f.sev === 'error') ? '' : nf ? ' w' : ' z');
  $('nEv').textContent = A ? A.events.length : 0;
  if (view === 'tl') { tbar(); hist(); lanes(); } else if (view === 'fi') findings(); else events();
}
function load() {
  const L = parseLogs(src.value);
  A = analyse(L); win = null; sel = null; focusIds = null; limit = 500;
  $('stat').innerHTML = src.value.trim() ? `<p>${plural(A.events.length, 'event')} from ${plural(A.hosts.length, 'host')}${A.bad.length ? `, ${plural(A.bad.length + (A.bad.n || 0), 'line')} not understood` : ''}.</p>${A.bad.slice(0, 5).map(b => `<p class="dim mono" style="font-size:12px">Line ${b.line}: ${esc(b.text.slice(0, 120))}</p>`).join('')}<p class="dim">Lines without a year get the current year. Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-subj],[data-ev],[data-fz],[data-fe],[data-sv],#unzoom,#unzoom2,#unfocus,#more'); if (!t) return;
  if (t.dataset.subj) { const s = A.subjects.find(x => x.key === t.dataset.subj); sel = s.key; focusIds = new Set(s.events.map(x => x.i)); focusLabel = s.label; win = null; view = 'ev'; limit = 500; render(); }
  else if (t.dataset.ev) { const ev = A.events[+t.dataset.ev]; zoomTo(ev.t - 5 * 6e4, ev.t + 5 * 6e4); focusIds = null; view = 'ev'; render(); }
  else if (t.dataset.fz) { const f = A.findings[+t.dataset.fz], pad = Math.max(5 * 6e4, ((f.to || f.at) - f.at) * 0.6); zoomTo(f.at - pad, (f.to || f.at) + pad); view = 'tl'; render(); }
  else if (t.dataset.fe) { const f = A.findings[+t.dataset.fe]; const ids = new Set(f.related || []); for (const k of f.keys) for (const ev of A.events) if (ev.key === k) ids.add(ev.i); focusIds = ids; focusLabel = f.title.slice(0, 60); win = null; view = 'ev'; limit = 500; render(); }
  else if (t.dataset.sv) { sevOn[t.dataset.sv] = !sevOn[t.dataset.sv]; limit = 500; render(); }
  else if (t.id === 'unzoom' || t.id === 'unzoom2') { win = null; render(); }
  else if (t.id === 'unfocus') { focusIds = null; sel = null; render(); }
  else if (t.id === 'more') { limit += 500; render(); }
});
document.addEventListener('change', e => { if (e.target.id === 'kind') { kindSel = e.target.value; limit = 500; render(); } });
document.addEventListener('keydown', e => { const r = e.target.closest && e.target.closest('[data-subj]'); if (r && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); r.click(); } });
$('q').oninput = e => { query = e.target.value.trim(); limit = 500; render(); };
addEventListener('keydown', e => {
  if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') { $('exp').open = false; if (win) { win = null; render(); } }
});
let rz; addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => { if (view === 'tl') hist(); }, 150); });
let deb; src.addEventListener('input', () => { clearTimeout(deb); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); name = ''; deb = setTimeout(load, 400); });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); if (view === 'tl') setTimeout(hist, 0); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
const setText = (t, label) => { src.value = t; src.scrollTop = 0; name = label || ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); load(); };
$('clear').onclick = () => { setText(''); src.focus(); };

/* ---------- Files (rotated .gz logs are unpacked here) ---------- */
async function readOne(f) {
  if (/\.(tgz|tar|zip|qkview|ucs)$/i.test(f.name)) throw new Error(`${f.name} is an archive. ${BUS.embedded ? 'Drop it on the Start page, which unpacks it and opens the logs here.' : 'Extract the log files from it first, or open it on the toolkit\'s Start page.'}`);
  if (/\.gz$/i.test(f.name)) {
    if (typeof DecompressionStream === 'undefined') throw new Error('This browser cannot unpack .gz files. Unpack them first.');
    return await new Response(f.stream().pipeThrough(new DecompressionStream('gzip'))).text();
  }
  const t = await f.text(); if (t.slice(0, 4000).includes('\0')) throw new Error(`${f.name} is not a text file.`);
  return t;
}
async function files(fs) {
  // Oldest first: ltm.3.gz, ltm.2.gz, ltm.1, ltm. Events are sorted by time afterwards anyway.
  const order = f => { const m = /\.(\d+)(?:\.gz)?$/.exec(f.name); return m ? -+m[1] : 0; };
  const l = [...fs].sort((a, b) => order(a) - order(b) || a.name.localeCompare(b.name)), out = [];
  toast(`Reading ${plural(l.length, 'file')}…`);
  try { for (const f of l) out.push(await readOne(f)); } catch (err) { toast(err.message); return; }
  setText(out.join('\n').replace(/^\uFEFF/, ''), l.map(f => f.name).join(', ')); toast(`${plural(A.events.length, 'event')} read.`);
}
$('file').onchange = e => { files([...e.target.files]); e.target.value = ''; };
let depth = 0; const hasF = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
addEventListener('dragenter', e => { if (hasF(e)) { e.preventDefault(); depth++; $('drop').hidden = false; } });
addEventListener('dragover', e => { if (hasF(e)) e.preventDefault(); });
addEventListener('dragleave', e => { if (hasF(e) && --depth <= 0) { depth = 0; $('drop').hidden = true; } });
addEventListener('drop', e => { if (!hasF(e)) return; e.preventDefault(); depth = 0; $('drop').hidden = true; files([...e.dataTransfer.files]); });
let tt; const toast = m => { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(tt); tt = setTimeout(() => $('toast').hidden = true, 3200); };

/* ---------- Export ---------- */
let dl = null; if (window.claude && claude.use) claude.use('downloads').then(d => dl = d, () => {});
async function save(filename, data, type) {
  $('exp').open = false;
  const blob = new Blob([data], { type });
  if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
const ready = () => A && A.events.length ? true : (toast('Load a log first.'), $('exp').open = false, false);
const base = () => (name.split(',')[0] || 'bigip-log').replace(/\.gz$/, '').replace(/[^\w.-]+/g, '_').replace(/^_+|_+$/g, '') || 'bigip-log';
$('xMd').onclick = () => ready() && save(base() + '-findings.md', exportFindings(A), 'text/markdown');
$('xCsv').onclick = () => ready() && save(base() + '-events.csv', exportCsv(shownEvents()), 'text/csv');
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

$('samples').innerHTML = LOG_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; setText(LOG_SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
setText(LOG_SAMPLES[0].text, LOG_SAMPLES[0].name);

// Toolkit: open a pool, member, node or GTM object from the log in the LTM or GTM viewer.
function jumpFor(key) {
  let m;
  if ((m = /^member (\S+) /.exec(key)) || (m = /^pool (\S+)$/.exec(key))) return { tool: 'ltm', id: 'pool:' + m[1], label: 'pool ' + short(m[1]) };
  if ((m = /^node (\S+)$/.exec(key))) return { tool: 'ltm', id: 'node:' + m[1], label: 'node ' + short(m[1]) };
  if ((m = /^vs (\S+)$/.exec(key))) return { tool: 'ltm', id: 'vs:' + m[1], label: 'virtual server ' + short(m[1]) };
  if ((m = /^vaddr (\S+)$/.exec(key))) return { tool: 'ltm', id: 'vaddr:' + m[1], label: 'virtual address ' + short(m[1]) };
  if ((m = /^gtm server (\S+)$/.exec(key))) return { tool: 'gtm', id: 'server:' + m[1], label: 'server ' + short(m[1]) };
  if ((m = /^gtm pool (\S+)$/.exec(key))) return { tool: 'gtm', id: 'pool:a:' + m[1], label: 'pool ' + short(m[1]) };
  if ((m = /^gtm wide ip (\S+)$/.exec(key))) return { tool: 'gtm', id: 'wideip:a:' + m[1], label: 'wide IP ' + short(m[1]) };
  if ((m = /^gtm data ?center (\S+)$/.exec(key))) return { tool: 'gtm', id: 'dc:' + m[1], label: 'data center ' + short(m[1]) };
  return null;
}
document.addEventListener('click', e => { const b = e.target.closest('[data-jump]'); if (!b) return; const j = jumpFor(b.dataset.jump); BUS.open(j.tool, { id: j.id, label: j.label }); });
BUS.attach({ tool: 'logs', getText: () => src.value, load: (t, n) => setText(t, n) });
