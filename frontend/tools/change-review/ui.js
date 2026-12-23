/* ---------- 4. Interface ---------- */
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' }, STL = { changed: 'Changed', added: 'Added', removed: 'Removed', renamed: 'Renamed' };
let R = null, view = 'map', query = '', names = { current: '', plan: '' };
const cur = $('src'), plan = $('plan');
const hit = (...x) => !query || x.some(s => String(s || '').toLowerCase().includes(query.toLowerCase()));
const lv = l => `<span class="lv ${l}">${LV[l]}</span>`;
const empty = () => '<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>Review a change before you make it</h2><p>Put the current config in the first box. In the second, put the tmsh commands you plan to run, or the config as it will be.</p><p>Nothing is run, and nothing you load leaves this page.</p></div>';
const issue = i => `<li class="${i.sev}"><div class="row"><span class="sev ${i.sev}">${SEVL[i.sev]}</span><span class="t">${esc(i.title)}</span></div>${i.detail ? `<p>${esc(i.detail)}</p>` : ''}${i.fix ? `<p class="fx">${esc(i.fix)}</p>` : ''}${explainHtml(i.title)}</li>`;
const steps = (t, l) => l.length ? `<h4>${t}</h4><ul class="ck">${l.map(x => `<li><label><input type="checkbox"> <span>${esc(x)}</span></label></li>`).join('')}</ul>` : '';

function summaryView() {
  const P = $('map'); if (!R) { P.innerHTML = empty(); return; }
  const c = R.D.counts, I = R.D.issues, n = R.changes.length;
  P.innerHTML = `<div class="big ${R.level}"><b>${n ? `${LV[R.level]} risk` : 'Nothing changes'}</b><span>${n ? `${c.changed} changed, ${c.added} added, ${c.removed} removed, ${c.renamed} renamed. Reaches ${plural(R.reach.length, 'virtual server or wide IP', 'virtual servers or wide IPs')}.` : R.asCommands ? 'The commands make no difference to this config.' : 'The plan is the same as the current config.'}</span></div>`
    + (R.partial ? '<p class="note">The plan leaves out most of the current config, so it looks like a part of one. Everything that is not in it counts as removed. Load the whole config, or the commands.</p>' : '')
    + (R.notes.length ? `<h3>Commands to check</h3><ul class="iss">${R.notes.map(x => `<li class="${x.sev === 'error' ? 'error' : 'warn'}"><div class="row"><span class="dim">Line ${x.line}</span><span class="t mono">${esc(x.text)}</span></div><p>${esc(x.msg[0].toUpperCase() + x.msg.slice(1))}.</p></li>`).join('')}</ul>` : '')
    + (n ? `<h3>Changes, riskiest first</h3><ul class="iss">${R.changes.filter(({ it, risk }) => hit(it.key, ...risk.why.map(w => w.text))).map(({ it, risk }) => `<li><div class="row">${lv(risk.level)}<span class="dim">${STL[it.status]}</span><span class="t mono">${esc(short(it.name || it.kind))}</span><span class="dim">${esc(it.kind)}</span></div>${risk.why.map(w => `<p>${esc(w.text)}.</p>`).join('')}${(it.reach || []).length ? `<p class="dim">Reaches ${it.reach.map(r => esc(bareName(r.name))).join(', ')}</p>` : ''}</li>`).join('')}</ul>` : '')
    + (n ? `<h3>New issues (${I.introduced.length})</h3>${I.introduced.length ? `<ul class="iss">${I.introduced.filter(i => hit(i.title)).map(issue).join('')}</ul>` : '<p class="dim">None that the LTM, network and GTM checks know.</p>'}${I.fixed.length ? `<h3>Issues it fixes (${I.fixed.length})</h3><ul class="iss">${I.fixed.map(issue).join('')}</ul>` : ''}` : '')
    + (n ? `<h3>Checklist</h3><div class="cks"><div>${steps('Before', R.steps.before)}</div><div>${steps('During', R.steps.during)}${steps('After', R.steps.after)}</div></div>` : '');
}
function diffView() {
  const P = $('tbl'); if (!R) { P.innerHTML = empty(); return; }
  const l = R.changes.filter(({ it }) => hit(it.key));
  P.innerHTML = l.length ? l.map(({ it, risk }) => {
    const a = it.before ? it.before.lines : [], b = it.after ? it.after.lines : [];
    const body = it.hunks.map(h => h.ops.map(o => o.t === '+' ? `<span class="a">+ ${esc(b[o.b])}</span>` : o.t === '-' ? `<span class="d">- ${esc(a[o.a])}</span>` : `<span class="g">  ${esc(a[o.a])}</span>`).join('\n')).join('\n<span class="g">  …</span>\n');
    return `<details class="dv" ${l.length < 8 || risk.level === 'high' ? 'open' : ''}><summary>${lv(risk.level)} <b>${esc(short(it.name || it.kind))}</b> <span class="dim">${STL[it.status].toLowerCase()} ${esc(it.kind)}${it.from ? `, was ${esc(short(it.from))}` : ''}</span></summary><pre tabindex="0">${body || '<span class="g">Only the name changes.</span>'}</pre></details>`;
  }).join('') : '<p class="dim">Nothing changes, or nothing matches the filter.</p>';
}
function scriptsView() {
  const P = $('fi'); if (!R || !R.changes.length) { P.innerHTML = R ? '<p class="dim">Nothing changes, so there is nothing to undo.</p>' : empty(); return; }
  const block = (id, title, about, text) => `<h3>${title}</h3><p class="dim">${about}</p><p><button data-copy="${id}">Copy</button> <button data-save="${id}">Save</button></p><pre class="scr" tabindex="0" id="${id}">${esc(text)}</pre>`;
  P.innerHTML = block('undo', 'Undo script', 'Brings back every changed object as it stands in the current config, then removes what the change added. It starts with "verify", which changes nothing. Read it and try it on a test system before you rely on it; a UCS saved before the change is the safer way back.', R.undo)
    + (R.apply ? block('apply', 'Change script', 'Takes the current config to the plan in the same way. Read and test it first.', R.apply) : '<p class="dim">Your plan is already a list of commands, so there is no separate change script.</p>');
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; $('vFi').hidden = view !== 'fi';
  ({ map: summaryView, tbl: diffView, fi: scriptsView })[view]();
}
function compute() {
  R = cur.value.trim() && plan.value.trim() ? reviewChange(cur.value, plan.value) : null;
  $('stat').innerHTML = R ? `<p>The plan is read as <b>${R.asCommands ? 'tmsh commands' : 'a new config'}</b>.</p><p class="dim">Nothing is run, and nothing you load leaves this page.</p>` : `<p class="dim">${!cur.value.trim() ? 'Load the current config.' : 'Now add the plan.'}</p>`;
  render();
}
const clearSample = () => { for (const x of $('samples').children) x.setAttribute('aria-pressed', false); };
let deb; for (const t of [cur, plan]) t.addEventListener('input', () => { clearSample(); names[t === cur ? 'current' : 'plan'] = ''; clearTimeout(deb); deb = setTimeout(compute, 400); });
function setBoth(a, b, na, nb) { cur.value = a; plan.value = b; names = { current: na || '', plan: nb || '' }; compute(); }
async function take(fs, where) {
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, then come back: its config is offered here.` : `${f.name} is an archive. Extract the configs first.`); continue; }
    const t = (await f.text()).replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); continue; }
    const to = where || (cur.value.trim() && !document.querySelector('#samples [aria-pressed="true"]') || looksLikeCommands(t) ? 'plan' : 'current');
    if (to === 'current') { cur.value = t; names.current = f.name; if (document.querySelector('#samples [aria-pressed="true"]')) plan.value = ''; } else { plan.value = t; names.plan = f.name; }
    clearSample(); toast(`${f.name} is the ${to === 'current' ? 'current config' : 'plan'}.`);
  }
  compute();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
$('file').onchange = e => { take([...e.target.files], 'current'); e.target.value = ''; };
$('file2').onchange = e => { take([...e.target.files], 'plan'); e.target.value = ''; };
PAGE.onDrop(fs => take(fs));
$('clear').onclick = () => { clearSample(); setBoth('', ''); cur.focus(); };
$('q').oninput = e => { query = e.target.value.trim(); render(); };
document.addEventListener('click', async e => {
  const t = e.target.closest('[data-copy],[data-save]'); if (!t || !R) return;
  const id = t.dataset.copy || t.dataset.save, text = R[id];
  if (t.dataset.save) save(`${base()}-${id}.sh`, text, 'text/x-shellscript');
  else { try { await navigator.clipboard.writeText(text); toast('Copied.'); } catch { toast('Copying is not allowed here. Use Save.'); } }
});
const base = () => `change-${(R && R.host || names.current || 'bigip').replace(/\.(conf|txt|scf)$/, '').replace(/[^\w.-]+/g, '_')}-${new Date().toISOString().slice(0, 10)}`;
const ready = () => R && R.changes.length ? true : (toast('There is no change to export yet.'), PAGE.closeMenu(), false);
$('xMd').onclick = () => ready() && save(base() + '.md', reviewMarkdown(R, names), 'text/markdown');
$('xUndo').onclick = () => ready() && save(base() + '-undo.sh', R.undo, 'text/x-shellscript');
$('xAfter').onclick = () => ready() && save(base() + '-after.conf', R.after, 'text/plain');

// The checklist, the commands and the undo script as steps with a clock. Inside the toolkit it opens there.
const todo = l => l.map(x => `# ${x}`).join('\n');
function pilotPlan() {
  const step = (title, cmd, o = {}) => ({ title, min: 10, cmd, checks: '', undo: '', undoMin: 0, ...o }), ucs = `before-${new Date().toISOString().slice(0, 10)}.ucs`;
  return { app: 'cutoverpilot', v: 1, plan: { title: `Change${R.host ? ` on ${R.host}` : ''}`, steps: [step('Save a UCS', `tmsh save sys ucs ${ucs}`, { min: 5, checks: `contains: ${ucs} is saved`, must: true }), step('Before the change', todo(R.steps.before)), step('Make the change', `${R.steps.during.length ? `${todo(R.steps.during)}\n` : ''}${(R.apply || plan.value).trim()}`, { must: true, undo: R.undo, undoMin: 10 }), step('After the change', todo(R.steps.after), { min: 15 })] } };
}
$('xPilot').onclick = () => { if (!ready()) return; const text = JSON.stringify(pilotPlan(), null, 1), name = `${base()}-plan.json`; if (BUS.embedded) { PAGE.closeMenu(); BUS.deliver('cutover', { pair: [{ name, text }] }); } else save(name, text, 'application/json'); };

$('samples').innerHTML = REVIEW_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = REVIEW_SAMPLES.find(x => x.name === b.dataset.s); for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); setBoth(s.current, s.plan, s.name + ' (current)', s.name + ' (plan)'); if (innerWidth <= 1000) PAGE.showCfg(false); };
$('samples').children[0].click();

BUS.attach({ tool: 'review', kind: 'config', input: cur, getText: () => cur.value, samples: REVIEW_SAMPLES.map(s => s.current), accepts: t => /^(ltm|gtm|net|sys) /m.test(t),
  load: (t, n) => { const sample = document.querySelector('#samples [aria-pressed="true"]'); clearSample(); if (sample) plan.value = ''; cur.value = t; names.current = n; compute(); },
  loadPair: ([a, b]) => { clearSample(); setBoth(a.text, b.text, a.name, b.name); }, pairNote: ([a, b]) => `Reviewing the change from ${a.name} to ${b.name}.` });
