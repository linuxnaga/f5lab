/* ---------- 3. Interface ---------- */
let F = null, boxes = [], view = 'map', query = '', S = null, R = null, sample = '';
const empty = t => `<div class="mt"><h2>${t || 'Search every BIG-IP at once'}</h2><p>Type an address, a network like 10.1.20.0/24, an object name, a host name or any text. "If it goes away" shows what would stop.</p><p>Nothing you load leaves this page.</p></div>`;
const none = () => !F || !F.boxes.length ? empty('No boxes yet') : !S ? empty() : '';
const tone = { down: 'high', part: 'medium', thin: 'medium', ok: 'low', was: 'none' }, lv = l => `<span class="lv ${tone[l]}">${LEVEL[l]}</span>`;
const jump = { 'ltm virtual': 1, 'ltm pool': 1, 'ltm node': 1, 'ltm rule': 1, 'ltm policy': 1 };
const mark = t => { if (S.q.net) return esc(t); const i = t.toLowerCase().indexOf(S.q.text); return i < 0 ? esc(t) : `${esc(t.slice(0, i))}<mark>${esc(t.slice(i, i + S.q.text.length))}</mark>${esc(t.slice(i + S.q.text.length))}`; };
function boxList() { $('boxes').innerHTML = boxes.map((b, i) => `<li><span title="${esc(b.name)}">${esc(b.name)}</span><button class="link" data-rm="${i}" aria-label="Remove ${esc(b.name)}">Remove</button></li>`).join('') || '<li class="dim">None yet.</li>'; }
function hitsView() {
  const P = $('map'), n = none(); if (n) { P.innerHTML = n; return; }
  if (!S.total) { P.innerHTML = `<div class="mt"><h2>Not found</h2><p>Nothing in ${splural(F.boxes.length, 'BIG-IP')} mentions <b>${esc(S.q.raw)}</b>. Certificates and files that are not in the configs cannot be searched.</p></div>`; return; }
  P.innerHTML = `<p>${splural(S.total, 'object')} on ${S.boxes.length} of ${splural(F.boxes.length, 'BIG-IP')}.</p>` + S.boxes.map(x => `<h3>${esc(x.b.host)} (${x.hits.length + x.more})</h3><ul class="iss">${x.hits.map(h => `<li class="${h.how === 'is' ? 'info' : ''}"><div class="row"><span class="lv ${h.how === 'is' ? '' : 'none'}">${HOW[h.how]}</span><span class="dim">${esc(h.kind)}</span><span class="t mono">${esc(sbare(h.name) || h.kind)}</span>${jump[h.kind] && BUS.embedded ? `<button class="link" data-go="${esc(x.b.name)}|${esc(h.id)}">Show in the LTM viewer</button>` : ''}</div><pre tabindex="0">${h.lines.slice(0, 12).map(l => `<span class="k-c">${String(l.n).padStart(5)}</span>  ${mark(l.text)}`).join('\n')}${h.lines.length > 12 ? `\n       and ${h.lines.length - 12} more lines` : ''}</pre>${h.reach.length ? `<p class="dim">Used by ${h.reach.slice(0, 12).map(v => esc(sbare(v.name))).join(', ')}${h.reach.length > 12 ? ` and ${h.reach.length - 12} more` : ''}${h.wide.length ? `. DNS: ${esc(h.wide.join(', '))}` : ''}</p>` : h.wide.length && !/^gtm wideip/.test(h.kind) ? `<p class="dim">DNS: ${esc(h.wide.join(', '))}</p>` : ''}</li>`).join('')}</ul>${x.more ? `<p class="dim">${x.more} more are not shown. Search for something narrower.</p>` : ''}`).join('');
}
function goneView() {
  const P = $('tbl'), n = none(); if (n) { P.innerHTML = n; return; }
  if (!R.found) { P.innerHTML = `<div class="mt"><h2>Nothing to take away</h2><p>${S.q.net ? 'No server, pool member or virtual server has this address' : 'No object has exactly this name'}. ${S.total ? '"Where it is used" lists what mentions it.' : ''}</p></div>`; return; }
  const vs = R.boxes.flatMap(x => [...x.vss.values()]), down = vs.filter(v => v.level === 'down').length, wd = R.wide.filter(w => w.level === 'down').length, risky = down || wd;
  P.innerHTML = `<div class="big ${risky ? 'high' : vs.length || R.wide.length ? 'medium' : 'low'}"><b>${risky ? [down && `${splural(down, 'virtual server')} would stop`, wd && `${splural(wd, 'DNS name')} would have no answer`].filter(Boolean).join(', ') : vs.length ? 'Everything keeps working, with less to spare' : 'Nothing would stop'}</b><span>Judged from the configs: members that are disabled there do not count as a spare. Whether a server is healthy right now is not known here.</span></div>`
    + (R.wide.length ? `<h3>DNS names</h3><ul class="iss">${R.wide.map(w => `<li class="${w.level === 'down' ? 'error' : w.level === 'thin' ? 'warn' : ''}"><div class="row">${lv(w.level)}<span class="t mono">${esc(w.w.name)}</span><span class="dim">${esc(w.w.type.toUpperCase())} on ${esc(w.w.box.host)}</span></div><p>Loses ${w.lost} of ${splural(w.of, 'answer')}.</p></li>`).join('')}</ul>` : '')
    + R.boxes.map(x => `<h3>${esc(x.b.host)}</h3>` + ([...x.vss.values()].length ? `<ul class="iss">${[...x.vss.values()].sort((a, b) => ['down', 'part', 'thin'].indexOf(a.level) - ['down', 'part', 'thin'].indexOf(b.level)).map(v => `<li class="${v.level === 'down' ? 'error' : 'warn'}"><div class="row">${lv(v.level)}<span class="t mono">${esc(sbare(v.v.name))}</span><span class="dim">${esc(v.v.ip)}:${esc(v.v.portRaw || v.v.port)}</span></div>${v.why.map(w => `<p>${esc(w[0].toUpperCase() + w.slice(1))}.</p>`).join('')}</li>`).join('')}</ul>` : x.gone.length ? '<p class="dim">No virtual server here is affected.</p>' : '')
      + (x.pools.length ? `<div class="tbl" style="margin-top:10px"><table><tr><th>Pool</th><th>Goes away</th><th>Left in service</th><th></th></tr>${x.pools.map(p => `<tr><td class="n">${esc(sbare(p.p.name))}</td><td class="n">${p.whole ? 'the whole pool' : esc(p.gone.map(m => sbare(m.key)).join(', '))}</td><td class="n">${esc(p.left.map(m => sbare(m.key)).join(', ')) || 'none'}</td><td>${lv(p.level)}</td></tr>`).join('')}</table></div>` : '')
      + (x.mentions.length ? `<details class="dv"><summary>Lines to clean up (${x.mentions.reduce((n, m) => n + m.lines.length, 0)})</summary><pre tabindex="0">${x.mentions.map(m => `<span class="k-k">${esc(m.kind)} ${esc(sbare(m.name))}</span>\n${m.lines.map(l => `<span class="k-c">${String(l.n).padStart(5)}</span>  ${esc(l.text)}`).join('\n')}`).join('\n')}</pre></details>` : '')
      + (x.cmds.length ? `<details class="dv"><summary>Take the server out of service gently</summary><p style="padding:8px 10px">New connections go elsewhere and the ones that are open finish. Persistent clients can still come back until you force it offline.</p><pre tabindex="0">${esc(x.cmds.join('\n'))}</pre></details>` : '')).join('');
}
function render() { for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view); $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; ({ map: hitsView, tbl: goneView })[view](); }
function run() { S = F && query ? searchFleet(F, query) : null; R = S ? retire(F, S.q) : null; render(); }
function load() { F = boxes.length ? readFleet(boxes) : null; boxList(); $('stat').innerHTML = `${F && F.boxes.length < boxes.length ? `<p>${splural(boxes.length - F.boxes.length, 'box', 'boxes')} had no config to search.</p>` : ''}<p class="dim">Passwords and other secrets are never shown. Nothing you load leaves this page.</p>`; run(); }
const unsample = () => { if (sample) { boxes = []; sample = ''; } for (const x of $('samples').children) x.setAttribute('aria-pressed', false); };
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
let deb; $('q').oninput = e => { query = e.target.value.trim(); clearTimeout(deb); deb = setTimeout(run, 250); };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-rm],[data-go]'); if (!t) return;
  if (t.dataset.rm) { boxes.splice(+t.dataset.rm, 1); load(); }
  else { const i = t.dataset.go.indexOf('|'), b = F.boxes.find(x => x.name === t.dataset.go.slice(0, i)), id = t.dataset.go.slice(i + 1); if (b) BUS.open('ltm', { id, label: sbare(id.replace(/^\w+:/, '')), text: b.config, name: b.host }); }
});
async function files(fs) {
  const read = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop the archives on the Start page and choose "Fleet search".` : `${f.name} is an archive. Extract the configs first.`); continue; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); continue; }
    read.push({ name: f.name, text: t.replace(/^\uFEFF/, '') });
  }
  if (!read.length) return; unsample();
  for (const g of FLEET.groupBoxes(read)) { const ex = boxes.find(b => b.name === g.name); if (ex) ex.files.push(...g.files); else boxes.push(g); }
  load();
}
$('file').onchange = e => { files([...e.target.files]); e.target.value = ''; };
PAGE.onDrop(files);
$('clear').onclick = () => { unsample(); boxes = []; load(); };
const base = () => `search-${(S.q.raw || 'fleet').replace(/[^\w.-]+/g, '_').slice(0, 60)}`, ready = () => S && S.total ? true : (toast('Search for something first.'), PAGE.closeMenu(), false);
$('xMd').onclick = () => ready() && save(base() + '.md', searchMarkdown(S, R), 'text/markdown');
$('xCsv').onclick = () => ready() && save(base() + '.csv', searchCsv(S), 'text/csv');
$('samples').innerHTML = SEARCH_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = SEARCH_SAMPLES.find(x => x.name === b.dataset.s); boxes = s.boxes.map(x => ({ name: x.name, files: x.files.map(f => ({ ...f })) })); sample = s.name; for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); query = $('q').value = s.query; load(); if (innerWidth <= 1000) PAGE.showCfg(false); };
$('samples').children[0].click();
BUS.attach({ tool: 'search', kind: 'fleet', input: $('src'), getText: () => '', samples: [], accepts: () => false,
  load: (t, n) => files([new File([t], n || 'config.conf')]),
  loadPair: fs => { unsample(); boxes = FLEET.groupBoxes(fs.map(f => ({ name: f.name, text: f.text }))); query = $('q').value = ''; load(); $('q').focus(); },
  pairNote: fs => `${splural(FLEET.groupBoxes(fs).length, 'box', 'boxes')} loaded. Type what to look for.` });
