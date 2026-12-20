/* ---------- 4. Interface ---------- */
let L = [], view = 'map', query = '', sel = 0;
const src = $('src'), hit = (...x) => !query || x.some(s => String(s || '').toLowerCase().includes(query.toLowerCase()));
const empty = () => '<div class="mt"><h2>Turn simple iRules into policies</h2><p>Load bigip.conf, or paste one iRule. Local traffic policies run faster than iRules and can be edited in the web interface. An iRule is converted only when every line of it is understood.</p><p>Nothing you load leaves this page.</p></div>';
const pickBar = l => l.length > 1 ? `<div class="chips">${l.map(r => `<button data-r="${L.indexOf(r)}" aria-pressed="${L.indexOf(r) === sel}">${esc(ibare(r.name))}</button>`).join('')}</div>` : '';
function listView() {
  const P = $('map'); if (!L.length) { P.innerHTML = src.value.trim() ? '<div class="mt"><h2>No iRule here</h2><p>This text has no iRule of its own.</p></div>' : empty(); return; }
  const yes = L.filter(r => r.policy).length, l = L.filter(r => hit(r.name, r.raw));
  P.innerHTML = `<div class="big ${yes === L.length ? 'low' : yes ? 'medium' : 'none'}"><b>${yes} of ${iplural(L.length, 'iRule')} can become a policy</b><span>The others do things only an iRule can, or that this converter will not guess at.</span></div><h3>iRules</h3><ul class="iss">`
    + l.map(r => `<li class="${r.policy ? 'good' : 'info'}"><div class="row"><span class="lv ${r.policy ? '' : 'none'}">${r.policy ? 'Policy' : 'Stays an iRule'}</span><span class="t mono">${esc(ibare(r.name))}</span>${r.vss.length ? `<span class="dim">on ${esc(r.vss.map(v => ibare(v.name)).join(', '))}</span>` : ''}${r.policy ? `<button class="link" data-show="${L.indexOf(r)}">Show the policy</button>` : ''}</div>`
      + (r.policy ? `<ol class="dec">${r.rules.map(x => `<li><b>${esc(sayWhen(x))}</b><br>${esc(sayActs(x))}</li>`).join('')}</ol>${r.notes.map(x => `<p class="fx0">${esc(x)}</p>`).join('')}` : `<ul class="why">${r.stops.map(s => `<li><span class="dim">Line ${s.line}${s.kind === 'broken' ? ', a mistake in the iRule' : ''}:</span> ${esc(s.why)}</li>`).join('')}</ul>`)
      + `<details class="dv"><summary>The iRule</summary><pre tabindex="0">${r.raw.split('\n').map((x, i) => `<span class="${r.stops.some(s => s.line === i + 1) ? 'bad' : ''}"><span class="k-c">${String(i + 1).padStart(4)}</span>  ${esc(x)}</span>`).join('\n')}</pre></details></li>`).join('') + '</ul>' + (l.length ? '' : '<p class="dim">Nothing matches.</p>');
}
function policyView() {
  const P = $('tbl'), l = L.filter(r => r.policy); if (!l.length) { P.innerHTML = L.length ? '<p class="dim">None of these iRules can become a policy.</p>' : empty(); return; }
  if (!L[sel] || !L[sel].policy) sel = L.indexOf(l[0]); const r = L[sel];
  P.innerHTML = pickBar(l) + (r.swap ? `<p>The script loads the policy, checks it first with "verify", and swaps it for the iRule on ${r.vss.length ? esc(r.vss.map(v => ibare(v.name)).join(', ')) : 'no virtual server'}. The iRule stays on the box. Try it on a test system before production.</p><div class="row" style="margin:10px 0"><h3 style="margin:0;flex:1">Script to swap it in</h3><button data-copy="swap">Copy</button><button data-save="swap">Save</button></div><pre class="scr" tabindex="0">${esc(r.swap)}</pre><div class="row" style="margin:16px 0 10px"><h3 style="margin:0;flex:1">Script to go back</h3><button data-copy="undo">Copy</button><button data-save="undo">Save</button></div><pre class="scr" tabindex="0">${esc(r.undo)}</pre>` : `<p>A name here holds characters that do not belong in a script, so only the policy is shown.</p><pre class="scr" tabindex="0">${esc(r.policy)}</pre>`);
}
function render() { for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view); $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; ({ map: listView, tbl: policyView })[view](); }
function compute() { L = src.value.trim() ? convertRules(src.value) : []; sel = 0; $('stat').innerHTML = '<p class="dim">Nothing is run, and nothing you load leaves this page.</p>'; render(); }
const clearSample = () => { for (const x of $('samples').children) x.setAttribute('aria-pressed', false); };
let deb; src.addEventListener('input', () => { clearSample(); clearTimeout(deb); deb = setTimeout(compute, 400); });
const setText = t => { src.value = t; compute(); };
async function take(fs) {
  const ok = []; for (const f of fs) { if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(`${f.name} is an archive. ${BUS.embedded ? 'Drop it on the Start page first.' : 'Extract the configs first.'}`); continue; } const t = (await f.text()).replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); continue; } ok.push([t, f.name]); }
  if (ok.length) { clearSample(); setText(ok.map(x => x[0]).join('\n')); BUS.loaded(src.value, ok.map(x => x[1]).join(', ')); }
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
$('file').onchange = e => { take([...e.target.files]); e.target.value = ''; }; PAGE.onDrop(take);
$('clear').onclick = () => { clearSample(); setText(''); src.focus(); };
$('q').oninput = e => { query = e.target.value.trim(); render(); };
document.addEventListener('click', async e => {
  const t = e.target.closest('[data-copy],[data-save],[data-r],[data-show]'); if (!t) return;
  if (t.dataset.r) { sel = +t.dataset.r; render(); return; } if (t.dataset.show) { sel = +t.dataset.show; view = 'tbl'; render(); return; }
  const id = t.dataset.copy || t.dataset.save, r = L[sel]; if (!r) return; if (t.dataset.save) save(`${ibare(r.name).replace(/[^\w.-]+/g, '_')}-${id === 'swap' ? 'to-policy' : 'back-to-irule'}.sh`, r[id], 'text/x-shellscript'); else { try { await navigator.clipboard.writeText(r[id]); toast('Copied.'); } catch { toast('Copying is not allowed here. Use Save.'); } }
});
const ready = () => L.length ? true : (toast('Load an iRule first.'), PAGE.closeMenu(), false);
$('xMd').onclick = () => ready() && save('irules-to-policies.md', rulesMarkdown(L), 'text/markdown');
$('xAll').onclick = () => { const l = L.filter(r => r.policy); if (!l.length) { toast('No iRule can become a policy.'); PAGE.closeMenu(); return; } save('policies.conf', l.map(r => r.policy).join(''), 'text/plain'); };
$('samples').innerHTML = POLICY_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = POLICY_SAMPLES.find(x => x.name === b.dataset.s); for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); setText(s.text); if (innerWidth <= 1000) PAGE.showCfg(false); };
$('samples').children[0].click();
BUS.attach({ tool: 'policy', kind: 'config', input: src, getText: () => src.value, samples: POLICY_SAMPLES.map(s => s.text), accepts: t => /^ltm rule /m.test(t), load: t => { clearSample(); setText(t); }, loadPair: fs => { clearSample(); setText(fs.map(f => f.text).join('\n')); } });
