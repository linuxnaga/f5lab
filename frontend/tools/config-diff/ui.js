/* ---------- 3. Interface ---------- */
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const ST = { changed: 'Changed', added: 'Added', removed: 'Removed', renamed: 'Renamed', same: 'Unchanged' };
const SEV = { error: 'Error', warn: 'Warning', info: 'Note' };
let D = null, view = 'chg', side = 'A', sel = null, query = '', whole = false, names = { A: '', B: '' };
const show = { changed: true, added: true, removed: true, renamed: true, same: false };
const srcA = $('srcA'), srcB = $('srcB');
const label = it => it.name ? short(it.name) : it.kind;
const kindShort = it => it.kind.replace(/^(ltm|gtm|net|sys) /, '').replace(/^file /, '');
const sevDot = l => l.some(i => i.sev === 'error') ? 'error' : l.some(i => i.sev === 'warn') ? 'warn' : l.length ? 'info' : '';

/* ---------- Change list ---------- */
const visible = () => !D ? [] : D.items.filter(it => show[it.status] && (!query || it.key.toLowerCase().includes(query.toLowerCase()) || (it.from || '').toLowerCase().includes(query.toLowerCase())));
function list() {
  if (!D) { $('list').innerHTML = ''; return; }
  const c = D.counts, chip = s => `<button data-show="${s}" aria-pressed="${show[s]}"><span class="st ${s}">${ST[s]}</span> ${c[s]}</button>`;
  const v = visible(), groups = new Map(); for (const it of v) (groups.get(it.group) || groups.set(it.group, []).get(it.group)).push(it);
  $('list').innerHTML = `<div class="chips">${['changed', 'added', 'removed', 'renamed', 'same'].map(chip).join('')}</div>`
    + (v.length ? [...groups].map(([g, l]) => `<details open><summary>${esc(g)}<span>${l.length}</span></summary><ul class="ol">${l.map(it => {
      const dot = sevDot(it.newIssues || []);
      return `<li><button data-key="${esc(it.key)}" ${sel === it.key ? 'aria-current="true"' : ''}><span class="st ${it.status}">${it.status === 'same' ? '=' : ST[it.status][0]}</span><b>${esc(label(it))}${it.from ? `<br><small>was ${esc(short(it.from))}</small>` : ''}</b>${it.status !== 'same' ? `<span class="nums"><span class="p">+${it.adds}</span> <span class="m">−${it.dels}</span></span>` : ''}${dot ? `<span class="dot ${dot}" title="Adds ${esc(SEV[dot].toLowerCase())}s"></span>` : ''}</button></li>`;
    }).join('')}</ul></details>`).join('') : `<p class="dim" style="padding:8px">${query ? 'Nothing matches the search.' : D.items.length ? 'Nothing to show with these filters.' : 'No objects yet.'}</p>`);
}

/* ---------- Diff of one object ---------- */
function inline(a, b) {                             // mark the part of a changed line that differs
  let s = 0; while (s < a.length && s < b.length && a[s] === b[s]) s++;
  let e = 0; while (e < a.length - s && e < b.length - s && a[a.length - 1 - e] === b[b.length - 1 - e]) e++;
  const m = (t) => esc(t.slice(0, s)) + (t.length - e > s ? `<mark>${esc(t.slice(s, t.length - e))}</mark>` : '') + esc(t.slice(t.length - e));
  return [m(a), m(b)];
}
function rowsFor(ops, a, b) {
  const html = [];
  for (let i = 0; i < ops.length; i++) {
    const o = ops[i];
    if (o.t === '=') { html.push(`<div class="r"><span class="no">${o.a + 1}</span><span class="no">${o.b + 1}</span><span class="sg"> </span><span class="t">${esc(a[o.a])}</span></div>`); continue; }
    // A run of removed lines followed by added lines: pair them up to mark what changed inside each line.
    let j = i; while (j < ops.length && ops[j].t === '-') j++;
    let k = j; while (k < ops.length && ops[k].t === '+') k++;
    const dels = ops.slice(i, j), adds = ops.slice(j, k), pair = Math.min(dels.length, adds.length) && dels.length === adds.length;
    dels.forEach((d, n) => html.push(`<div class="r del"><span class="no">${d.a + 1}</span><span class="no"></span><span class="sg">−</span><span class="t">${pair ? inline(a[d.a], b[adds[n].b])[0] : esc(a[d.a])}</span></div>`));
    adds.forEach((d, n) => html.push(`<div class="r add"><span class="no"></span><span class="no">${d.b + 1}</span><span class="sg">+</span><span class="t">${pair ? inline(a[dels[n].a], b[d.b])[1] : esc(b[d.b])}</span></div>`));
    i = Math.max(i, k - 1);
  }
  return html.join('');
}
const issueLi = i => `<li class="${i.sev}"><div class="row"><span class="sev ${i.sev}">${SEV[i.sev]}</span><span class="t">${esc(i.title)}</span><span class="dim">${esc(i.area)}</span></div>${i.detail ? `<p>${esc(i.detail)}</p>` : ''}${i.fix ? `<p class="fx mono">${esc(i.fix)}</p>` : ''}${i.keys && i.keys.length ? `<div class="row">${i.keys.map(k => keyLink(k)).join('<span class="dim">·</span>')}</div>` : ''}</li>`;
const keyLink = (k, text) => D && D.items.some(it => it.key === k) ? `<button class="link" data-key="${esc(k)}">${esc(text || k)}</button>` : `<span class="mono">${esc(text || k)}</span>`;
function detail() {
  const P = $('det');
  if (!D || (!D.A.objects.length && !D.B.objects.length)) { P.innerHTML = `<div class="empty"><h2>Compare two configs</h2><p>Paste the config from before a change on the Before tab and from after it on the After tab, or pick a sample. bigip.conf, bigip_base.conf, bigip_gtm.conf and tmsh list output all work, in multi-line or one-line form.</p><p>Nothing you load leaves this page.</p></div>`; return; }
  const it = sel && D.items.find(x => x.key === sel);
  if (!it) {
    const c = D.counts, I = D.issues, ch = D.items.filter(x => x.status !== 'same');
    P.innerHTML = `<h2>Summary</h2><div class="sumr">${['changed', 'added', 'removed', 'renamed', 'same'].map(s => `<span class="tag"><span class="st ${s}">${ST[s]}</span> ${c[s]}</span>`).join('')}</div>`
      + `<p>${ch.length ? `${ch.length} of ${D.items.length} objects differ.` : D.A.objects.length && D.B.objects.length ? 'The two configs are the same, apart from timestamps and layout.' : 'Paste the other config too.'} ${I.introduced.length || I.fixed.length ? `The change adds ${plural(I.introduced.length, 'issue')} and fixes ${I.fixed.length}.` : ''}</p>`
      + (I.introduced.length ? `<h3>New issues</h3><ul class="iss">${I.introduced.slice(0, 6).map(issueLi).join('')}</ul>${I.introduced.length > 6 ? `<p style="margin-top:8px"><button data-v2="iss">All ${I.introduced.length} new issues</button></p>` : ''}` : '')
      + (ch.length ? `<h3>Reaches</h3><div class="reach">${[...new Map(ch.flatMap(x => x.reach || []).map(r => [r.id, r])).values()].map(r => `<span class="tag">${esc(r.t === 'wideip' ? 'Wide IP' : 'Virtual server')} ${esc(r.name)}</span>`).join('') || '<span class="dim">No virtual server or wide IP depends on the changed objects.</span>'}</div><p class="dim" style="margin-top:14px">Pick a change on the left, or press j and k to step through them.</p>` : '');
    return;
  }
  const a = it.before ? it.before.lines : [], b = it.after ? it.after.lines : [];
  let body;
  if (it.status === 'same') body = `<div class="dl">${rowsFor(a.map((_, i) => ({ t: '=', a: i, b: i })), a, b)}</div>`;
  else if (whole || it.status === 'added' || it.status === 'removed') body = `<div class="dl">${rowsFor(it.ops, a, b)}</div>`;
  else body = `<div class="dl">${it.hunks.map((h, n) => { const prev = n ? it.hunks[n - 1].to : -1, skip = h.from - prev - 1; return (skip > 0 ? `<div class="gap">${plural(skip, 'unchanged line')}</div>` : '') + rowsFor(h.ops, a, b); }).join('')}${it.hunks.length && it.ops.length - 1 - it.hunks[it.hunks.length - 1].to > 0 ? `<div class="gap">${plural(it.ops.length - 1 - it.hunks[it.hunks.length - 1].to, 'unchanged line')}</div>` : ''}</div>`;
  const reach = it.reach || [];
  P.innerHTML = `<div class="row"><span class="st ${it.status}">${ST[it.status]}</span><span class="tag">${esc(it.group)} · ${esc(kindShort(it))}</span>${it.status !== 'same' ? `<span class="nums"><span class="p">+${it.adds}</span> <span class="m">−${it.dels}</span></span>` : ''}</div>`
    + `<p class="big" style="margin:8px 0 4px">${esc(label(it))}</p>${it.from ? `<p class="dim">Renamed from <span class="mono">${esc(it.from)}</span>; the settings are the same.</p>` : ''}`
    + (reach.length ? `<h3>Reaches</h3><div class="reach">${reach.map(r => `<span class="tag">${esc(r.t === 'wideip' ? 'Wide IP' : 'Virtual server')} ${keyLink(r.key, r.name)}</span>`).join('')}</div>` : it.status !== 'same' ? '<p class="dim" style="margin-top:8px">No virtual server or wide IP depends on this object.</p>' : '')
    + ((it.newIssues || []).length ? `<h3>New issues on this object</h3><ul class="iss">${it.newIssues.map(issueLi).join('')}</ul>` : '')
    + ((it.goneIssues || []).length ? `<h3>Fixed by this change</h3><ul class="iss">${it.goneIssues.map(issueLi).join('')}</ul>` : '')
    + `<div class="row" style="margin-top:16px"><h3 style="margin:0;flex:1">${it.status === 'same' ? 'Config' : 'Diff'}</h3>${it.status === 'changed' || it.status === 'renamed' ? `<button id="whole" aria-pressed="${whole}">${whole ? 'Show changes only' : 'Show the whole object'}</button>` : ''}<button id="inCfg">Show in ${it.after ? 'After' : 'Before'}</button>${(j => j ? `<button data-jump="${esc(it.key)}">Open in ${j.tool === 'ltm' ? 'LTM' : 'GTM'} viewer</button>` : '')(BUS.embedded && jumpFor(it))}</div>${body}`;
}

/* ---------- Issues ---------- */
function issues() {
  if (!D) return;
  const I = D.issues, any = D.models.before.ltm || D.models.before.gtm || D.models.after.ltm || D.models.after.gtm;
  const f = l => !query ? l : l.filter(i => (i.title + ' ' + i.detail).toLowerCase().includes(query.toLowerCase()));
  $('iss').innerHTML = !any ? '<p class="dim">Issues are compared for LTM, network and GTM objects. Load configs that have them.</p>'
    : `<p>${I.introduced.length ? `The change adds ${plural(I.introduced.length, 'issue')}` : 'The change adds no issues'}${I.fixed.length ? ` and fixes ${plural(I.fixed.length, 'issue')}` : ''}. ${I.kept.length === 1 ? '1 issue is' : `${I.kept.length} issues are`} in both configs.</p>`
    + `<h3>New issues (${f(I.introduced).length})</h3>${f(I.introduced).length ? `<ul class="iss">${f(I.introduced).map(issueLi).join('')}</ul>` : '<p class="dim">None.</p>'}`
    + `<h3>Fixed issues (${f(I.fixed).length})</h3>${f(I.fixed).length ? `<ul class="iss">${f(I.fixed).map(issueLi).join('')}</ul>` : '<p class="dim">None.</p>'}`
    + `<details style="margin-top:20px"><summary class="dim" style="cursor:pointer">Issues in both configs (${f(I.kept).length})</summary><ul class="iss" style="margin-top:8px">${f(I.kept).map(issueLi).join('')}</ul></details>`
    + '<p class="dim" style="margin-top:16px;font-size:13px">Issues come from the LTM and GTM viewers\' checks, run on each config. An issue counts as new when its text is not in the before config, so a changed count (such as "2 members" becoming "3 members") shows as one fixed and one new.</p>';
}

/* ---------- State ---------- */
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vChg').hidden = view !== 'chg'; $('vIss').hidden = view !== 'iss';
  const n = D ? D.items.filter(x => x.status !== 'same').length : 0, ni = D ? D.issues.introduced : [];
  $('nChg').textContent = n; $('nChg').className = 'cnt ' + (n ? 'w' : 'z');
  $('nIss').textContent = ni.length ? '+' + ni.length : '0'; $('nIss').className = 'cnt' + (ni.some(i => i.sev === 'error') ? '' : ni.some(i => i.sev === 'warn') ? ' w' : ' z');
  $('hits').textContent = query && D ? `${visible().length}` : '';
  list(); detail(); issues();
}
function select(key) {
  sel = key; view = 'chg'; render();
  const b = $('list').querySelector(`[data-key="${CSS.escape(key)}"]`); if (b) b.scrollIntoView({ block: 'nearest' });
  $('det').scrollTop = 0;
  if (innerWidth <= 1000) showCfg(false);
}
function compute() {
  D = diffConfigs(srcA.value, srcB.value);
  if (sel && !D.items.some(x => x.key === sel)) sel = null;
  const W = [['Before', D.A], ['After', D.B]];
  $('stat').innerHTML = W.map(([n, c]) => c.text.trim() ? `<p><b>${n}:</b> ${plural(c.objects.length, 'object')}${c.dup.length ? `, ${plural(c.dup.length, 'duplicate')} ignored` : ''}.</p>${c.warnings.slice(0, 8).map(w => `<p style="color:var(--warn)">Line ${w.line}: ${esc(w.msg)}</p>`).join('')}` : `<p class="dim"><b>${n}:</b> empty.</p>`).join('') + '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
let deb; for (const t of [srcA, srcB]) t.addEventListener('input', () => { clearTimeout(deb); names[t === srcA ? 'A' : 'B'] = ''; fileName(); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); deb = setTimeout(compute, 400); });
function tabTo(s) { side = s; $('tabA').setAttribute('aria-selected', s === 'A'); $('tabB').setAttribute('aria-selected', s === 'B'); $('pA').hidden = s !== 'A'; $('pB').hidden = s !== 'B'; fileName(); }
const fileName = () => $('fname').textContent = names[side] || '';
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
function setBoth(a, b, na, nb) { srcA.value = a; srcB.value = b; names = { A: na || '', B: nb || '' }; sel = null; fileName(); compute(); }

$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-key],[data-show],[data-v2],#whole,#inCfg');
  if (!t) return;
  if (t.dataset.key) select(t.dataset.key);
  else if (t.dataset.show) { show[t.dataset.show] = !show[t.dataset.show]; list(); }
  else if (t.dataset.v2) { view = t.dataset.v2; render(); }
  else if (t.id === 'whole') { whole = !whole; detail(); }
  else if (t.id === 'inCfg') {
    const it = D.items.find(x => x.key === sel), s = it.after ? 'B' : 'A', o = (it.after || it.before).obj, ta = s === 'A' ? srcA : srcB;
    showCfg(true); tabTo(s); ta.focus({ preventScroll: true }); ta.setSelectionRange(o.start, o.end);
    const lh = parseFloat(getComputedStyle(ta).lineHeight) || 19.5; ta.scrollTop = Math.max(0, ta.value.slice(0, o.start).split('\n').length * lh - 60); ta.scrollLeft = 0;
  }
});
$('tabA').onclick = () => tabTo('A'); $('tabB').onclick = () => tabTo('B');
$('swap').onclick = () => { setBoth(srcB.value, srcA.value, names.B, names.A); toast('Swapped before and after.'); };
$('clear').onclick = () => { (side === 'A' ? srcA : srcB).value = ''; names[side] = ''; fileName(); compute(); (side === 'A' ? srcA : srcB).focus(); };
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
$('q').oninput = e => { query = e.target.value.trim(); render(); };
$('q').onkeydown = e => { if (e.key === 'Escape') { query = $('q').value = ''; render(); } if (e.key === 'Enter') { const v = visible(); if (v.length) select(v[0].key); } };
addEventListener('keydown', e => {
  if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === '/') { e.preventDefault(); $('q').focus(); }
  else if (e.key === 'Escape') { $('exp').open = false; if (sel) { sel = null; render(); } }
  else if (e.key === 'j' || e.key === 'k') { const v = visible(); if (!v.length) return; const i = v.findIndex(x => x.key === sel), n = e.key === 'j' ? (i + 1) % v.length : (i <= 0 ? v.length - 1 : i - 1); view = 'chg'; select(v[n].key); }
});
addEventListener('pointerdown', e => { if (!e.target.closest('#exp')) $('exp').open = false; });

/* ---------- Files ---------- */
async function readFiles(fs) {
  const out = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip)$/i.test(f.name)) { toast(/\.(ucs|tgz|qkview|tar)$/i.test(f.name) && BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it and opens each part in the right tool.` : `${f.name} is an archive. Extract the config from it first, or open it on the toolkit's Start page.`); return null; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return null; }
    out.push({ name: f.name, text: t.replace(/\r\n?/g, '\n').replace(/^\uFEFF/, '') });
  }
  return out;
}
async function take(fs) {
  const l = await readFiles(fs); if (!l || !l.length) return;
  for (const b of $('samples').children) b.setAttribute('aria-pressed', false);
  if (l.length === 2) { l.sort((x, y) => x.name.localeCompare(y.name, undefined, { numeric: true })); setBoth(l[0].text, l[1].text, l[0].name, l[1].name); BUS.loaded(l[1].text, l[1].name); toast(`Before: ${l[0].name}. After: ${l[1].name}. Use Swap if that is the wrong way round.`); return; }
  (side === 'A' ? srcA : srcB).value = l.map(x => x.text).join('\n'); names[side] = l.map(x => x.name).join(', '); fileName(); compute(); BUS.loaded((side === 'A' ? srcA : srcB).value, names[side]);
  if (side === 'A' && !srcB.value.trim()) { tabTo('B'); toast('Now open or paste the config from after the change.'); }
}
$('file').onchange = e => { take([...e.target.files]); e.target.value = ''; };
let depth = 0; const hasF = e => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
addEventListener('dragenter', e => { if (hasF(e)) { e.preventDefault(); depth++; $('drop').hidden = false; } });
addEventListener('dragover', e => { if (hasF(e)) e.preventDefault(); });
addEventListener('dragleave', e => { if (hasF(e) && --depth <= 0) { depth = 0; $('drop').hidden = true; } });
addEventListener('drop', e => { if (!hasF(e)) return; e.preventDefault(); depth = 0; $('drop').hidden = true; take([...e.dataTransfer.files]); });
let tt; const toast = m => { $('toast').textContent = m; $('toast').hidden = false; clearTimeout(tt); tt = setTimeout(() => $('toast').hidden = true, 3800); };

/* ---------- Export ---------- */
let dl = null; if (window.claude && claude.use) claude.use('downloads').then(d => dl = d, () => {});
async function save(filename, data, type) {
  $('exp').open = false;
  const blob = new Blob([data], { type });
  if (dl) { try { await dl.save({ filename, data: blob }); } catch { toast('The file was not saved.'); } return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = filename; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
const changed = () => D && D.items.some(x => x.status !== 'same') ? true : (toast('There are no changes to export.'), $('exp').open = false, false);
const base = () => (names.B || names.A || 'config').replace(/ \((before|after)\)$/, '').replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_').replace(/^_+|_+$/g, '') || 'config';
$('xMd').onclick = () => changed() && save(base() + '-changes.md', report(D, { before: names.A, after: names.B }), 'text/markdown');
$('xDiff').onclick = () => changed() && save(base() + '.diff', unified(D), 'text/x-diff');

$('samples').innerHTML = DIFF_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = DIFF_SAMPLES.find(x => x.name === b.dataset.s); for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); setBoth(s.before, s.after, s.name + ' (before)', s.name + ' (after)'); view = 'chg'; render(); if (innerWidth <= 1000) showCfg(false); };
tabTo('A'); showCfg(innerWidth >= 1280);
$('samples').firstElementChild.click();

// Toolkit: take configs from other tabs as Before or After, share what is opened here, and open changed objects in the LTM or GTM viewer.
function jumpFor(it) {
  const k = it.kind, n = it.name; if (!n) return null;
  const L = [[/^ltm virtual$/, 'vs:'], [/^ltm pool$/, 'pool:'], [/^ltm node$/, 'node:'], [/^ltm rule$/, 'rule:'], [/^ltm policy$/, 'policy:'], [/^ltm profile /, 'prof:'], [/^ltm persistence /, 'persist:'], [/^ltm monitor /, 'mon:'], [/^ltm snatpool$/, 'snat:'], [/^ltm virtual-address$/, 'vaddr:'], [/^ltm data-group /, 'dg:'], [/^net vlan$/, 'vlan:'], [/^net self$/, 'self:'], [/^net route$/, 'route:'], [/^sys file ssl-cert$/, 'cert:']];
  for (const [re, p] of L) if (re.test(k)) return { tool: 'ltm', id: p + n };
  let m;
  if ((m = /^gtm wideip(?: (\w+))?$/.exec(k))) return { tool: 'gtm', id: `wideip:${m[1] || 'a'}:${n}` };
  if ((m = /^gtm pool(?: (\w+))?$/.exec(k))) return { tool: 'gtm', id: `pool:${m[1] || 'a'}:${n}` };
  const G = [[/^gtm server$/, 'server:'], [/^gtm datacenter$/, 'dc:'], [/^gtm monitor /, 'mon:'], [/^gtm rule$/, 'rule:'], [/^gtm region$/, 'region:']];
  for (const [re, p] of G) if (re.test(k)) return { tool: 'gtm', id: p + n };
  return null;
}
document.addEventListener('click', e => {
  const b = e.target.closest('[data-jump]'); if (!b) return;
  const it = D.items.find(x => x.key === b.dataset.jump), j = jumpFor(it), after = !!it.after;
  BUS.open(j.tool, { id: j.id, text: after ? srcB.value : srcA.value, name: after ? names.B : names.A, label: `${label(it)} (${after ? 'after' : 'before'} the change)` });
});
BUS.attach({ tool: 'diff', kind: 'config', input: srcB, getText: () => srcB.value, accepts: t => /^(ltm|gtm|net|apm|sys) /m.test(t), load: (t, n) => { srcB.value = t; names.B = n; fileName(); compute(); },
  loadPair: ([a, b]) => { for (const x of $('samples').children) x.setAttribute('aria-pressed', false); setBoth(a.text, b.text, a.name, b.name); view = 'chg'; render(); },
  custom: (m, lbl, bar) => bar(`${lbl} can be compared here.`, [['Use as After', () => { srcB.value = m.text; names.B = m.name; fileName(); compute(); }], ['Use as Before', () => { srcA.value = m.text; names.A = m.name; fileName(); compute(); }]]) });
