/* ---------- 3. Interface ---------- */
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' }, KIND = { gtm: 'BIG-IP DNS', ltm: 'Behind it' };
let D = null, units = [], view = 'map', query = '', sample = '', q = { name: '', type: 'a', ldns: '' };
const gtm = $('gtm');
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No BIG-IP DNS config</h2><p>Paste bigip_gtm.conf, open the configs of the BIG-IPs behind it, or pick a sample.</p><p>Nothing you load leaves this page.</p></div>`;
const issueList = l => `<ul class="iss">${l.map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}${explainHtml(f.title)}</li>`).join('')}</ul>`;
function unitsList() { $('units').innerHTML = units.map((u, i) => `<li><span title="${esc(u.name)}">${esc(u.name)}</span>${u.state ? '<small class="tag">live state</small>' : ''}<button class="link" data-rm="${i}" aria-label="Remove ${esc(u.name)}">Remove</button></li>`).join('') || '<li class="dim">None yet: answers are followed as far as GTM only.</li>'; }
function form() {
  const names = [...D.G.wideips.values()].filter(w => !w.ghost).map(w => [dbare(w.name), w.rtype]);
  return `<form class="pform" id="qf" autocomplete="off">
    <label class="wide2">Name<input type="text" name="name" list="wips" value="${esc(q.name)}" placeholder="www.example.com" spellcheck="false"><datalist id="wips">${[...new Set(names.map(n => n[0]))].map(n => `<option value="${esc(n)}">`).join('')}</datalist></label>
    <label>Type<select name="type">${['a', 'aaaa', 'cname', 'mx', 'srv', 'naptr'].map(t => `<option value="${t}" ${t === q.type ? 'selected' : ''}>${t.toUpperCase()}</option>`).join('')}</select></label>
    <label>Client DNS server<input type="text" name="ldns" value="${esc(q.ldns)}" placeholder="for topology, e.g. 10.1.5.53" spellcheck="false"></label>
  </form>`;
}
function resolveView() {
  const P = $('map'); if (!D || !D.G.wideips.size) { P.innerHTML = empty(); return; }
  if (!q.name) { const w = [...D.G.wideips.values()].find(x => !x.ghost); if (w) { q.name = dbare(w.name); q.type = w.rtype; } }
  const r = resolveDns(D, q), end = r.r.steps.find(s => s.s === 'end');
  const ok = r.r.result.kind === 'answer' && r.ltm.every(x => x.state !== 'no');
  P.innerHTML = form() + `<p class="verdict ${ok ? 'ok' : r.r.result.kind === 'answer' ? 'w' : 'bad'}">${esc(end ? end.t : 'No answer.')}</p>`
    + (r.changed ? `<p class="lookr bad">From the GTM config alone the answer would be ${esc(r.changed)}. The BIG-IPs behind it change that.</p>` : '')
    + `<ol class="hops"><li class="hop ok"><h3><span class="k">${KIND.gtm}</span>Resolving ${esc(q.name)} (${esc(q.type.toUpperCase())})</h3><ul>${r.r.steps.filter(s => s.s !== 'end').map(s => `<li>${esc(s.t)}</li>`).join('')}</ul></li>`
    + r.ltm.map(a => `<li class="arrow" aria-hidden="true"></li><li class="hop ${a.state}"><h3><span class="k">${KIND.ltm}</span>${esc(a.text)}</h3><ul>${a.lines.map(l => `<li>${esc(l)}</li>`).join('')}</ul></li>`).join('') + '</ol>'
    + `<p class="dim" style="margin-top:12px">GTM iRules are not run. "Down" here means what the LTM config or the live state shows; GTM itself only knows what its monitors see.</p>`;
}
function allView() {
  const P = $('fi'); if (!D || !D.G.wideips.size) { P.innerHTML = empty(); return; }
  const l = D.wideips.filter(x => !query || `${x.w.name} ${x.now} ${x.cfg}`.toLowerCase().includes(query.toLowerCase()));
  P.innerHTML = `<p class="dim" style="margin-top:0">${D.U.length ? `With ${D.U.length} BIG-IP config${D.U.length === 1 ? '' : 's'} behind it${D.U.some(u => u.S) ? ', some with live state' : ''}.` : 'Open the BIG-IP configs behind it to see what they change.'}${q.ldns ? ` Client DNS server ${esc(q.ldns)}.` : ''}</p>`
    + `<div class="tbl"><table><tr><th>Wide IP</th><th>Type</th><th>Answer now</th><th>From the GTM config alone</th></tr>${l.map(x => `<tr><td><button class="link" data-q="${esc(dbare(x.w.name))}|${x.w.rtype}">${esc(dbare(x.w.name))}</button></td><td>${x.w.rtype.toUpperCase()}</td><td class="n">${esc(x.now)}</td><td class="n">${x.changed ? `<span style="color:var(--warn)">${esc(x.cfg)}</span>` : '<span class="dim">same</span>'}</td></tr>`).join('')}</table></div>`
    + (D.issues.length ? `<h3>Problems between GTM and the BIG-IPs</h3>${issueList(D.issues)}` : D.U.length ? '<p class="dim">Every GTM virtual server has an LTM virtual server that can serve.</p>' : '');
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vFi').hidden = view !== 'fi';
  const e = D ? D.issues.filter(i => i.sev === 'error').length : 0, w = D ? D.issues.filter(i => i.sev === 'warn').length : 0;
  $('nFi').textContent = e || w || 0; $('nFi').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
  ({ map: resolveView, fi: allView })[view]();
}
function load() {
  D = buildDns(gtm.value, units, { ldns: q.ldns }); unitsList();
  $('stat').innerHTML = gtm.value.trim() ? `<p>${D.G.wideips.size} wide IPs, ${D.G.vss.size} GTM virtual servers, ${units.length} BIG-IP config${units.length === 1 ? '' : 's'}.</p><p class="dim">Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
// Files go together by the start of their name (bigip-east.conf, bigip-east_base.conf, bigip-east-show.txt).
const stem = n => n.replace(/ \(from .*\)$/, '').replace(/\.(conf|scf|txt|out)$/i, '').replace(/[-_.](base|show|state|ltm|status|live)$/i, '');
async function files(fs) {
  if (sample) { units = []; sample = ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', false); }
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it.` : `${f.name} is an archive. Extract the configs first.`); continue; }
    const t = (await f.text()).replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); continue; }
    add(f.name, t);
  }
  load();
}
function add(name, t) {
  if (/^gtm /m.test(t) && !/^ltm virtual /m.test(t)) { gtm.value = gtm.value.trim() ? gtm.value + '\n' + t : t; return; }
  const k = stem(name); let u = units.find(x => stem(x.name) === k);
  if (!u) { u = { name: k, text: '', state: '' }; units.push(u); }
  if (isState(t)) u.state = u.state ? u.state + '\n' + t : t; else u.text = u.text ? u.text + '\n' + t : t;
}
$('file').onchange = e => { files([...e.target.files]); e.target.value = ''; };
PAGE.onDrop(fs => files(fs));
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-rm],[data-q]'); if (!t) return;
  if (t.dataset.rm) { units.splice(+t.dataset.rm, 1); load(); }
  else { const [n, ty] = t.dataset.q.split('|'); q = { ...q, name: n, type: ty }; view = 'map'; render(); }
});
const readForm = f => ({ ...q, ...Object.fromEntries(new FormData(f)) });
let fk; document.addEventListener('input', e => { const f = e.target.closest('#qf'); if (!f || e.target.tagName === 'SELECT') return; clearTimeout(fk); fk = setTimeout(() => { const nm = e.target.name, pos = e.target.selectionStart, ld = q.ldns; q = readForm(f); if (q.ldns !== ld) D = buildDns(gtm.value, units, { ldns: q.ldns }); resolveView(); const a = $('qf').elements[nm]; if (a && a.setSelectionRange) { a.focus(); a.setSelectionRange(pos, pos); } }, 300); });
document.addEventListener('change', e => { const f = e.target.closest('#qf'); if (f && e.target.tagName === 'SELECT') { q = readForm(f); resolveView(); } });
document.addEventListener('submit', e => { if (e.target.id === 'qf') { e.preventDefault(); q = readForm(e.target); resolveView(); } });
let deb; gtm.addEventListener('input', () => { clearTimeout(deb); sample = ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', false); deb = setTimeout(load, 400); });
$('q').oninput = e => { query = e.target.value.trim(); if (view === 'fi') allView(); };
$('clear').onclick = () => { units = []; load(); };
$('xMd').onclick = () => D && D.G.wideips.size ? save('dns-end-to-end.md', dnsMarkdown(D), 'text/markdown') : (toast('Load a BIG-IP DNS config first.'), PAGE.closeMenu());

$('samples').innerHTML = DNS_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = DNS_SAMPLES.find(x => x.name === b.dataset.s); gtm.value = s.gtm; units = s.units.map(u => ({ ...u })); q = { name: 'api.example.com', type: 'a', ldns: s.ldns || '' }; sample = s.name; for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); load(); if (innerWidth <= 1000) PAGE.showCfg(false); };
$('samples').children[0].click();

// Toolkit: a GTM config from another tab; from the Start page, every config (GTM and BIG-IPs) and live state.
BUS.attach({ tool: 'dns', kind: 'config', input: gtm, getText: () => gtm.value, samples: DNS_SAMPLES.map(s => s.gtm), accepts: t => /^gtm wideip /m.test(t),
  load: (t, n) => { if (/^gtm /m.test(t) && !/^ltm virtual /m.test(t)) { gtm.value = t; load(); } else { sample && (units = [], sample = ''); add(n || 'bigip', t); load(); } },
  loadPair: fs => { gtm.value = ''; units = []; sample = ''; for (const f of fs) add(f.name, f.text); view = 'fi'; load(); },
  pairNote: fs => `${fs.length} files loaded.` });
