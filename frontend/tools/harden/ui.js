/* ---------- 3. Interface ---------- */
let R = null, view = 'map', query = '', srcName = '';
const shown = { fail: true, review: true, unknown: true, pass: true }, off = new Set(), accepted = new Map();
const src = $('src'), hit = (...x) => !query || x.some(s => String(s || '').toLowerCase().includes(query.toLowerCase()));
const tone = { fail: 'high', review: 'medium', unknown: 'none', pass: 'low' }, badge = r => `<span class="lv ${tone[r]}">${RESULT[r]}</span>`;
const empty = () => '<div class="mt"><h2>How well is this BIG-IP locked down?</h2><p>Load bigip_base.conf with bigip.conf, or the output of the command below the config box. Settings that are not in the file are listed as such, never as passed.</p><p>Nothing you load leaves this page.</p></div>';
const NEED = { nets: ['nets', 'management networks'], ntp: ['ntp', 'NTP servers'], syslog: ['syslog', 'log servers'] };
function control(c) {
  const acc = accepted.has(c.id);
  return `<li class="${c.result === 'fail' && !acc ? 'error' : c.result === 'review' && !acc ? 'warn' : c.result === 'unknown' ? 'info' : 'good'}"><div class="row">${acc ? '<span class="lv">Accepted</span>' : badge(c.result)}<span class="t">${esc(c.title)}</span></div><p>${esc(c.found)}</p>`
    + (c.why && c.result !== 'pass' ? `<p class="dim">${esc(c.why)}</p>` : '') + (c.check ? `<p class="dim">Check: <code>${esc(c.check)}</code></p>` : '')
    + (c.need ? `<p class="dim">Fill in your <button class="link" data-need="${NEED[c.need][0]}">${NEED[c.need][1]}</button> to get the command.</p>` : '')
    + (c.cmd.length ? `<label class="inc"><input type="checkbox" data-inc="${c.id}" ${off.has(c.id) ? '' : 'checked'}> In the script <span class="dim">(${esc(HRISK[c.risk] || '')})</span></label><pre tabindex="0">${esc(c.cmd.join('\n'))}</pre>` : '')
    + (c.result === 'fail' || c.result === 'review' ? `<label class="acc">Accepted because <input type="text" data-acc="${c.id}" value="${esc(accepted.get(c.id) || '')}" placeholder="reason, for the report" aria-label="Why ${esc(c.title)} is accepted as it is"></label>` : '') + '</li>';
}
function listView() {
  const P = $('map'); if (!R || R.empty) { P.innerHTML = empty(); return; }
  const n = R.controls.length - R.count.unknown, l = R.controls.filter(c => shown[c.result] && hit(c.title, c.found, c.area));
  P.innerHTML = `<div class="big ${R.count.fail ? 'high' : R.count.review ? 'medium' : 'low'}"><b>${R.count.pass} of ${hplural(n, 'control')} passed</b><span>${R.count.fail} failed, ${R.count.review} to review${R.count.unknown ? `. ${hplural(R.count.unknown, 'control')} could not be checked: the settings are not in this file` : ''}.</span></div>`
    + `<div class="chips" style="margin-top:12px">${['fail', 'review', 'unknown', 'pass'].map(s => `<button data-show="${s}" aria-pressed="${shown[s]}">${RESULT[s]} ${R.count[s]}</button>`).join('')}</div>`
    + (R.count.unknown ? `<details class="dv"><summary>Get the missing settings</summary><p style="padding:8px 10px">Run this on the BIG-IP and load the file it writes, together with bigip.conf. It only reads.</p><pre tabindex="0">${esc(ASK)}</pre><p style="padding:8px 10px"><button data-copy="ask">Copy</button></p></details>` : '')
    + HAREAS.map(a => { const x = l.filter(c => c.area === a); return x.length ? `<h3>${a}</h3><ul class="iss">${x.map(control).join('')}</ul>` : ''; }).join('') + (l.length ? '' : '<p class="dim">Nothing matches.</p>')
    + '<p class="dim" style="margin-top:16px">These are common hardening practices, not an official benchmark.</p>';
}
function scriptView() {
  const P = $('tbl'); if (!R || R.empty) { P.innerHTML = empty(); return; }
  const S = hardenScripts(R, off);
  P.innerHTML = S.count ? `<p>Nothing is run from here. The script makes a UCS first, puts what could lock you out last, and leaves the last step, saving, to you.</p><div class="row" style="margin:10px 0"><h3 style="margin:0;flex:1">Hardening script (${hplural(S.count, 'setting')})</h3><button data-copy="fix">Copy</button><button data-save="fix">Save</button></div><pre class="scr" tabindex="0">${esc(S.fix)}</pre><div class="row" style="margin:16px 0 10px"><h3 style="margin:0;flex:1">Undo script</h3><button data-copy="undo">Copy</button><button data-save="undo">Save</button></div><pre class="scr" tabindex="0">${esc(S.undo)}</pre>` : '<p class="dim">No command is selected. Controls that need your networks or servers get one once you fill those in.</p>';
}
function render() { for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view); $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; ({ map: listView, tbl: scriptView })[view](); }
function compute() {
  const o = {}, bad = [];
  for (const [k, cidr] of [['nets', true], ['ntp', false], ['syslog', false]]) { const r = readList($(k).value, { cidr }); o[k] = r.ok; bad.push(...r.bad); $(k).setAttribute('aria-invalid', !!r.bad.length); }
  R = src.value.trim() ? hardenReport(src.value, o) : null;
  $('stat').innerHTML = (bad.length ? `<p style="color:var(--warn)">Not used, because it is not an address${bad.length > 1 ? ' each' : ''}: ${esc(bad.join(', '))}</p>` : '') + '<p class="dim">Nothing is run, and nothing you load leaves this page.</p>';
  render();
}
const clearSample = () => { for (const x of $('samples').children) x.setAttribute('aria-pressed', false); };
const fresh = () => { off.clear(); accepted.clear(); };
let deb; src.addEventListener('input', () => { clearSample(); fresh(); srcName = ''; clearTimeout(deb); deb = setTimeout(() => { compute(); BUS.loaded(src.value, 'pasted config'); }, 400); });
for (const k of ['nets', 'ntp', 'syslog']) $(k).addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(compute, 300); });
function setText(t, n) { src.value = t; srcName = n || ''; fresh(); compute(); }
async function take(fs) {
  const ok = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page and choose "Hardening check".` : `${f.name} is an archive. Extract the configs first.`); continue; }
    const t = (await f.text()).replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); continue; }
    ok.push({ name: f.name, text: t });
  }
  if (ok.length) { clearSample(); setText(ok.map(x => x.text).join('\n'), ok.map(x => x.name).join(', ')); BUS.loaded(src.value, srcName); }
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
$('file').onchange = e => { take([...e.target.files]); e.target.value = ''; };
PAGE.onDrop(take);
$('clear').onclick = () => { clearSample(); setText('', ''); src.focus(); };
$('q').oninput = e => { query = e.target.value.trim(); render(); };
document.addEventListener('change', e => {
  const i = e.target.closest('[data-inc]'), a = e.target.closest('[data-acc]');
  if (i) { if (i.checked) off.delete(i.dataset.inc); else off.add(i.dataset.inc); }
  if (a) { const v = a.value.trim(); if (v) { accepted.set(a.dataset.acc, v); off.add(a.dataset.acc); } else { accepted.delete(a.dataset.acc); off.delete(a.dataset.acc); } render(); }
});
document.addEventListener('click', async e => {
  const t = e.target.closest('[data-copy],[data-save],[data-show],[data-need]'); if (!t || !R) return;
  if (t.dataset.show) { shown[t.dataset.show] = !shown[t.dataset.show]; render(); $('map').querySelector(`[data-show="${t.dataset.show}"]`).focus(); return; }
  if (t.dataset.need) { PAGE.showCfg(true); $(t.dataset.need).focus(); return; }
  const id = t.dataset.copy || t.dataset.save, S = hardenScripts(R, off);
  if (t.dataset.save) save(`${base()}-${id}.sh`, S[id], 'text/x-shellscript');
  else { try { await navigator.clipboard.writeText(id === 'ask' ? ASK : S[id]); toast('Copied.'); } catch { toast('Copying is not allowed here. Select the text instead.'); } }
});
const base = () => `hardening-${(R && R.host || 'bigip').replace(/[^\w.-]+/g, '_')}-${new Date().toISOString().slice(0, 10)}`;
const ready = () => R && !R.empty ? true : (toast('Load a config first.'), PAGE.closeMenu(), false);
$('xMd').onclick = () => ready() && save(base() + '.md', hardenMarkdown(R, srcName, accepted), 'text/markdown');
$('xCsv').onclick = () => ready() && save(base() + '.csv', hardenCsv(R, accepted), 'text/csv');
$('xFix').onclick = () => ready() && save(base() + '.sh', hardenScripts(R, off).fix, 'text/x-shellscript');
$('samples').innerHTML = HARD_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = HARD_SAMPLES.find(x => x.name === b.dataset.s); for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); setText(s.text, s.name); if (innerWidth <= 1000) PAGE.showCfg(false); };
$('samples').children[0].click();
BUS.attach({ tool: 'harden', kind: 'config', input: src, getText: () => src.value, samples: HARD_SAMPLES.map(s => s.text), accepts: t => /^(ltm|net|sys|auth) /m.test(t),
  load: (t, n) => { clearSample(); setText(t, n); }, loadPair: fs => { clearSample(); setText(fs.map(f => f.text).join('\n'), fs.map(f => f.name).join(', ')); }, pairNote: fs => `Checking ${fs.map(f => f.name).join(', ')}.` });
