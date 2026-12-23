/* ---------- Interface ---------- */
const src = $('src'), M = CIPHER, plural = (n, w) => `${n} ${n === 1 ? w : `${w}s`}`;
let model = null, profiles = [], version = null, vText = '', at = '', view = 'who', change = { drop: ['TLS1', 'TLS1.1'], add13: false, cuts: [], string: '' }, extra = '', seed = null, stats = [], own = [], onlyBad = false, open = { exact: false, mine: false }, form = { name: '', suites: '', lo: 'TLS1', hi: 'TLS1.2' };
const P = () => profiles.find(p => p.id === at) || profiles[0], everyone = () => [...own, ...M.clients], WORD = { breaks: 'Stops connecting', already: 'Fails today too', fixed: 'Starts to connect', changed: 'Connects, differently', same: 'No change' };
const vsName = id => M.tail(id.replace(/^vs:/, '')), seedFor = p => seed && (!seed.string || p.ciphers === seed.string || p.ciphers.startsWith(`${seed.string}:`)) ? { ...seed, string: seed.string || p.ciphers } : null;
const planFor = p => M.plan(model, p, change, seedFor(p)), nothing = () => !change.drop.length && !change.add13 && !change.cuts.length && !change.string.trim();

function readAll() {
  const t = src.value; model = null; profiles = [];
  if (t.trim()) { model = LTM.buildModel(t); const m = /^#TMSH-VERSION:\s*(\d+)\.(\d+)\.?(\d*)/m.exec(t); version = m ? [+m[1], +m[2], +m[3] || 0] : null; vText = m ? version.join('.') : ''; profiles = M.readProfiles(model, SSL.sslReport(model), version); profiles.sort((a, b) => b.users.length - a.users.length); }
  if (!profiles.some(p => p.id === at)) at = profiles[0] ? profiles[0].id : '';
}
function readExtra() {
  const l = M.readListing(extra); seed = l.list.length ? l : null; stats = M.readStats(extra);
}
const cell = r => r.ok ? `<b class="p">${esc(M.PNAME[r.p])}</b><span class="s">${esc(r.s.name)}</span>` : '<b class="p" style="color:var(--dim)">No connection</b>';
const why = x => x.state === 'breaks' || x.state === 'already' ? x.b.why : x.b.ok && M.weak(x.b).length ? `Weak: ${M.weak(x.b).join(', ')}.` : '';

function whoHtml() {
  if (!src.value.trim()) return '<div class="mt"><h2>See who a TLS change cuts off</h2><p>Paste a BIG-IP config, or pick a sample.<br>CipherLab tries a handshake from ${M.clients.length} clients against your SSL profile, before and after the change.</p></div>';
  const p = P(); if (!p) return '<div class="mt"><h2>No client SSL profile here</h2><p>The config has no ltm profile client-ssl, and no virtual server uses the built-in one.</p></div>';
  const X = planFor(p), R = M.compare(X, everyone()), n = k => R.filter(x => x.state === k).length, now = M.versions(X.before), then = M.versions(X.after), shown = onlyBad ? R.filter(x => x.state !== 'same') : R;
  const st = stats.find(s => M.tail(s.name) === M.tail(p.name)), total = st ? Object.values(st.counts).reduce((a, b) => a + b, 0) : 0, lost = st ? now.filter(v => !then.includes(v)).reduce((a, v) => a + (st.counts[v] || 0), 0) : 0;
  const lab = v => { const has = now.includes(v), off = v === 'TLS1.3' ? has : !has; return `<label class="ck${off ? ' off' : ''}"><input type="checkbox" data-${v === 'TLS1.3' ? 'add="1"' : `drop="${v}"`}${v === 'TLS1.3' ? (change.add13 ? ' checked' : '') : change.drop.includes(v) ? ' checked' : ''}>${v === 'TLS1.3' ? 'Turn on TLS 1.3' : `Drop ${M.PNAME[v]}`}${off ? ` (already ${v === 'TLS1.3' ? 'on' : 'off'})` : ''}</label>`; };
  const kinds = [...new Set(shown.map(x => x.c.kind))];
  return `<div class="box"><div class="two"><label class="f">SSL profile<select data-prof>${profiles.map(q => `<option value="${esc(q.id)}"${q === p ? ' selected' : ''}>${esc(M.tail(q.name))}${q.users.length ? ` (${esc(q.users.map(vsName).slice(0, 3).join(', '))}${q.users.length > 3 ? ', …' : ''})` : ' (not used)'}</option>`).join('')}</select></label>
    <div><div class="dim" style="font-size:13px;margin-bottom:4px">Today</div>${M.versions(X.before).length ? esc(now.map(v => M.PNAME[v]).join(', ')) : 'No version'}. <span class="mono">${esc(p.group ? `cipher group ${M.tail(p.group)}` : p.ciphers)}</span></div></div>
  <div class="sets"><fieldset><legend>Versions</legend>${['TLS1', 'TLS1.1', 'TLS1.2', 'TLS1.3'].map(lab).join('')}</fieldset>
    <fieldset><legend>Ciphers to drop</legend>${M.CUTS.map(c => `<label class="ck"><input type="checkbox" data-cut="${c.k}"${change.cuts.includes(c.k) ? ' checked' : ''}>${esc(c.label)}</label>`).join('')}</fieldset>
    <label class="f" style="align-content:start">Or try a whole new cipher string<input type="text" data-str value="${esc(change.string)}" placeholder="ECDHE+AES-GCM:ECDHE+AES" spellcheck="false" autocomplete="off"></label></div></div>
  ${sayHtml(p, X, R, now, then, st, total, lost)}
  <div class="sum"><span class="bad"><b>${n('breaks')}</b> stop connecting</span><span class="ok"><b>${n('same') + n('changed') + n('fixed')}</b> still connect</span>${n('already') ? `<span class="wn"><b>${n('already')}</b> fail today too</span>` : ''}<span class="sp" style="flex:1"></span><label class="ck"><input type="checkbox" data-bad${onlyBad ? ' checked' : ''}>Only what changes</label></div>
  <div class="tbl"><table><thead><tr><th>Client</th><th class="hidephone">Today</th><th>After</th><th>Result</th></tr></thead>${kinds.map(k => `<tbody><tr class="grp"><th colspan="4" scope="colgroup">${esc({ Yours: 'Your clients', Browser: 'Browsers', Phone: 'Android', Library: 'Libraries and tools', App: 'Apps', Bot: 'Search engines' }[k] || k)}</th></tr>${shown.filter(x => x.c.kind === k).map(x => `<tr class="${x.state}"><td>${esc(x.c.name)}${x.c.os ? ` <span class="dim">${esc(x.c.os)}</span>` : ''}${x.c.own ? ` <button class="link" data-delc="${esc(x.c.id)}">remove</button>` : ''}</td><td class="hidephone">${cell(x.a)}</td><td>${cell(x.b)}</td><td><span class="v ${x.state}">${WORD[x.state]}</span> <span class="dim">${esc(why(x))}</span></td></tr>`).join('')}</tbody>`).join('')}</table></div>${shown.length ? '' : '<p class="dim" style="padding:14px">This change makes no difference to any of these clients.</p>'}
  <h3>The change as commands</h3>${X.cmd.length ? `<pre id="cmd" tabindex="0">${esc(X.cmd.join('\n'))}\n\n# To go back\n${esc(X.back.join('\n'))}</pre>` : '<p class="dim">Nothing to change yet.</p>'}
  <details class="m" data-open="exact"${open.exact ? ' open' : ''} style="margin-top:16px"><summary>Use your BIG-IP's own cipher list and counters</summary><div class="box"><p class="dim">Run these on the BIG-IP and paste what they print. The list replaces the built-in model of the cipher string. The counters show how many real handshakes used each version.</p><pre tabindex="0">tmm --clientciphers '${esc(p.group ? 'DEFAULT' : p.ciphers)}'\ntmsh show ltm profile client-ssl ${esc(M.tail(p.name))}</pre><label class="f">Output<textarea data-extra spellcheck="false" autocomplete="off">${esc(extra)}</textarea></label><p id="exn">${extraNote()}</p></div></details>
  <details class="m" data-open="mine"${open.mine ? ' open' : ''}><summary>Add a client of your own</summary><div class="box"><div class="sets"><label class="f">Name<input type="text" data-f="name" value="${esc(form.name)}" placeholder="Payment terminal"></label>${['lo', 'hi'].map(k => `<label class="f">${k === 'lo' ? 'Oldest' : 'Newest'} version<select data-f="${k}">${M.PROTOS.map(v => `<option value="${v}"${form[k] === v ? ' selected' : ''}>${esc(M.PNAME[v])}</option>`).join('')}</select></label>`).join('')}</div><label class="f">Its ciphers, as names or as openssl ciphers -V prints them<textarea data-f="suites" spellcheck="false" placeholder="ECDHE-RSA-AES128-SHA&#10;AES128-SHA">${esc(form.suites)}</textarea></label><div><button data-act="addc">Add client</button></div></div></details>`;
}
function extraNote() {
  if (!extra.trim()) return '';
  return seed || stats.length ? `Read ${seed ? `${plural(seed.list.length, 'cipher entry').replace('entrys', 'entries')}${seed.string ? ` for ${esc(seed.string)}` : ''}` : ''}${seed && stats.length ? ' and ' : ''}${stats.length ? `counters of ${plural(stats.length, 'profile')}` : ''}.${seed && seed.strange ? ` ${plural(seed.strange, 'line')} had a cipher this page does not know.` : ''}` : 'No cipher list or counters were found in this text.';
}
function sayHtml(p, X, R, now, then, st, total, lost) {
  const out = [], cut = now.filter(v => !then.includes(v));
  if (nothing()) out.push('<p class="say">Pick what to drop. This is how the clients connect today.</p>');
  if (!then.length) out.push('<p class="note">After this change the profile accepts no connection at all.</p>');
  if (st) out.push(`<p class="note i">Counters on your BIG-IP: ${cut.length ? `${lost.toLocaleString('en')} of ${total.toLocaleString('en')} handshakes used ${esc(cut.map(v => M.PNAME[v]).join(' or '))} (${total ? (lost / total * 100).toFixed(lost && lost / total < .01 ? 2 : 1) : 0}%). Those clients may support a newer version too.` : `${total.toLocaleString('en')} handshakes, none with a version this change drops.`}</p>`);
  if (p.guess) out.push('<p class="note i">The certificate of this profile is not in the config, so an RSA key is assumed.</p>');
  if (X.unknown.length) out.push(`<p class="note">BIG-IP words this page does not know, so they match nothing: ${X.unknown.map(w => `<code>${esc(w)}</code>`).join(', ')}.</p>`);
  for (const t of X.notes) out.push(`<p class="note i">${esc(t)}</p>`);
  return out.join('');
}
function listHtml() {
  const p = P(); if (!p) return whoHtml();
  const X = planFor(p), a = M.offered(X.before), b = M.offered(X.after), k = e => e.s.id + e.p, B = new Set(b.map(k)), A = new Set(a.map(k)), rows = [...b, ...a.filter(e => !B.has(k(e)))];
  return `<h2>${esc(M.tail(p.name))}: ${plural(b.length, 'cipher entry').replace('entrys', 'entries')} after the change, ${a.length} today</h2><p class="dim" style="margin:6px 0 14px">In the order BIG-IP prefers them. ${seedFor(p) ? 'From the list you pasted.' : `From a model of BIG-IP ${esc(vText || '15.1 and later')}, checked against listings from real boxes. Versions differ a little: paste your own list under Clients to be exact.`} Entries that need another certificate, or a version that is off, are left out.</p>
  <div class="tbl"><table><thead><tr><th>#</th><th>Cipher</th><th>Version</th><th class="hidephone">Key exchange</th><th></th></tr></thead><tbody>${rows.map((e, i) => { const gone = !B.has(k(e)); return `<tr><td class="n">${gone ? '' : i + 1}</td><td class="mono${gone ? ' d' : ''}"><span>${esc(e.s.name)}</span></td><td>${esc(M.PNAME[e.p])}</td><td class="hidephone mono">${esc(e.s.kx === 'TLS13' ? 'ECDHE' : e.s.kx)}</td><td>${gone ? '<span class="v breaks">dropped</span>' : A.has(k(e)) ? '' : '<span class="v fixed">new</span>'} <span class="dim">${esc(M.weak({ ok: true, ...e }).join(', '))}</span></td></tr>`; }).join('')}</tbody></table></div>`;
}
function allHtml() {
  if (!profiles.length) return whoHtml();
  return `<h2>The same change on every profile</h2><p class="dim" style="margin:6px 0 14px">${nothing() ? 'Pick a change under Clients first. This shows today.' : 'What the change picked under Clients does to each client SSL profile.'}</p><div class="tbl"><table><thead><tr><th>Profile</th><th class="hidephone">Virtual servers</th><th>Accepts today</th><th>Clients that stop</th></tr></thead><tbody>${profiles.map(p => { const X = planFor(p), R = M.compare(X, everyone()).filter(x => x.state === 'breaks'); return `<tr class="${R.length ? 'breaks' : ''}"><td><button class="link" data-goto="${esc(p.id)}">${esc(M.tail(p.name))}</button></td><td class="hidephone mono">${esc(p.users.map(vsName).join(', ') || 'none')}</td><td>${esc(M.versions(X.before).map(v => M.PNAME[v]).join(', ') || 'nothing')}</td><td>${X.missing ? '<span class="dim">Its cipher group is not in the config.</span>' : R.length ? `<b>${R.length}</b> <span class="dim">${esc(R.slice(0, 4).map(x => `${x.c.name}${x.c.os ? ` (${x.c.os})` : ''}`).join(', '))}${R.length > 4 ? ', …' : ''}</span>` : 'none'}</td></tr>`; }).join('')}</tbody></table></div>`;
}
function stat() { $('stat').innerHTML = src.value.trim() ? `<p>${plural(profiles.length, 'client SSL profile')}${vText ? `, BIG-IP ${esc(vText)}` : '. No version in the config, so 15.1 or later is assumed'}.</p><p class="dim">A simulation. Test with a real client before production.</p>` : '<p class="dim">Nothing you load leaves this page.</p>'; }
function render() {
  const keep = document.activeElement && document.activeElement.closest('#stage') ? document.activeElement.dataset : null, sel = keep && Object.keys(keep)[0], val = sel && keep[sel];
  for (const b of $('views').children) { const on = b.dataset.v === view; b.setAttribute('aria-selected', on); b.tabIndex = on ? 0 : -1; $(`v_${b.dataset.v}`).hidden = !on; }
  $(view).innerHTML = view === 'who' ? whoHtml() : view === 'list' ? listHtml() : allHtml(); stat();
  if (sel) { const el = [...$(view).querySelectorAll('input,select,button')].find(e => e.dataset[sel] === val && e.dataset[sel] !== undefined); if (el) el.focus({ preventScroll: true }); }
}
const load = t => { src.value = t; readAll(); render(); };
$('samples').innerHTML = CIPHER_SAMPLES.map((s, i) => `<button data-sample="${i}"><span>${esc(s.name)}</span><small>${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('[data-sample]'); if (b) { load(CIPHER_SAMPLES[+b.dataset.sample].text); if (innerWidth < 900) PAGE.showCfg(false); } };
$('clear').onclick = () => { load(''); src.focus(); };
let deb; src.addEventListener('input', () => { clearTimeout(deb); deb = setTimeout(() => { readAll(); render(); }, 350); });
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
$('views').onkeydown = e => { if (!/^Arrow(Left|Right)$/.test(e.key)) return; const t = [...$('views').children], i = (t.findIndex(b => b.dataset.v === view) + (e.key === 'ArrowRight' ? 1 : t.length - 1)) % t.length; view = t[i].dataset.v; render(); t[i].focus(); };
$('stage').addEventListener('change', e => {
  const d = e.target.dataset, on = e.target.checked, flip = (l, v) => on ? [...l.filter(x => x !== v), v] : l.filter(x => x !== v);
  if (d.prof !== undefined) at = e.target.value; else if (d.drop) change.drop = flip(change.drop, d.drop); else if (d.add) change.add13 = on; else if (d.cut) change.cuts = flip(change.cuts, d.cut); else if (d.bad !== undefined) onlyBad = on; else if (d.str !== undefined) change.string = e.target.value.slice(0, 2000); else if (d.f) { form[d.f] = e.target.value; return; } else return;
  render();
});
$('stage').addEventListener('input', e => { const d = e.target.dataset; if (d.f) form[d.f] = e.target.value; else if (d.extra !== undefined) { extra = e.target.value; clearTimeout(deb); deb = setTimeout(() => { readExtra(); const box = e.target, a = box.selectionStart; render(); const n = $('who').querySelector('[data-extra]'); if (n) { n.focus({ preventScroll: true }); n.setSelectionRange(a, a); } }, 400); } });
$('stage').addEventListener('toggle', e => { if (e.target.dataset.open) open[e.target.dataset.open] = e.target.open; }, true);
$('stage').addEventListener('click', e => {
  const b = e.target.closest('button'); if (!b) return; const d = b.dataset;
  if (d.goto) { at = d.goto; view = 'who'; render(); } else if (d.delc) { own = own.filter(c => c.id !== d.delc); render(); }
  else if (d.act === 'addc') { const { client, bad } = M.makeClient(form.name, form.suites, form.lo, form.hi); if (!client.suites.length) { toast('No cipher that BIG-IP has was found in that list.'); return; } client.id = `o${Date.now()}`; own.push(client); form = { ...form, name: '', suites: '' }; render(); toast(`Added with ${plural(client.suites.length, 'cipher')}.${bad.length ? ` Not known here: ${bad.slice(0, 3).join(', ')}.` : ''}`); }
});
async function take(fs) { const f = fs[0]; if (!f) return; if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, then come back: its config is offered here.` : `${f.name} is an archive. Extract the configs first.`); return; } const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; } load(t); BUS.loaded(t, f.name); }
$('file').onchange = e => { take([...e.target.files]); e.target.value = ''; }; PAGE.onDrop(take);
const ready = f => () => { const p = P(); if (!p) { PAGE.closeMenu(); toast('Load a config with an SSL profile first.'); return; } const X = planFor(p); f(p, X, M.compare(X, everyone())); }, md = s => String(s).replace(/[\\|`*_<>]/g, '\\$&'), nice = r => r.ok ? `${M.PNAME[r.p]} ${r.s.name}` : 'no connection';
$('xMd').onclick = ready((p, X, R) => { const B = R.filter(x => x.state === 'breaks'); save('tls-change.md', `# TLS change on ${md(M.tail(p.name))}\n\n${B.length} of ${R.length} clients stop connecting. Simulated with CipherLab: test with real clients before production.\n\n| Client | Today | After | Result |\n|---|---|---|---|\n${R.map(x => `| ${md(x.c.name)} ${md(x.c.os)} | ${nice(x.a)} | ${nice(x.b)} | ${WORD[x.state]}${why(x) ? `. ${md(why(x))}` : ''} |`).join('\n')}\n\n## Commands\n\n\`\`\`\n${X.cmd.join('\n') || 'none'}\n\`\`\`\n\n## To go back\n\n\`\`\`\n${X.back.join('\n') || 'none'}\n\`\`\`\n`, 'text/markdown'); });
$('xCsv').onclick = ready((p, X, R) => { const q = s => { s = String(s); return `"${(/^[=+\-@\t]/.test(s) ? `'${s}` : s).replace(/"/g, '""')}"`; }; save('tls-clients.csv', [['client', 'platform', 'today', 'after', 'result', 'why'], ...R.map(x => [x.c.name, x.c.os, nice(x.a), nice(x.b), WORD[x.state], why(x)])].map(r => r.map(q).join(',')).join('\n'), 'text/csv'); });
$('xCmd').onclick = ready((p, X) => { if (!X.cmd.length) { PAGE.closeMenu(); toast('There is nothing to change yet.'); return; } save('tls-change.txt', `${X.cmd.join('\n')}\n\n# To go back\n${X.back.map(l => `# ${l}`).join('\n')}\n`, 'text/plain'); });
BUS.attach({ tool: 'cipherlab', kind: 'config', input: src, getText: () => src.value, samples: CIPHER_SAMPLES.map(s => s.text), accepts: t => /^ltm (virtual|profile client-ssl) /m.test(t), load });
load(CIPHER_SAMPLES[0].text);
