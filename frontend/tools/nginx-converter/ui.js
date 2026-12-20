/* ---------- 5. Interface ---------- */
let N = null, view = 'map', query = '';
const src = $('src'), hit = (...x) => !query || x.some(s => String(s || '').toLowerCase().includes(query.toLowerCase()));
const empty = () => '<div class="mt"><h2>Move virtual servers to NGINX</h2><p>Load bigip.conf. Pools become upstreams, HTTP virtual servers become servers, and simple iRules and policies become maps. What cannot be converted is listed.</p><p>Nothing you load leaves this page.</p></div>', noVs = () => src.value.trim() ? '<div class="mt"><h2>No virtual servers</h2><p>This config has no virtual server to convert.</p></div>' : empty();
function confView() {
  const P = $('map'); if (!N || !N.vss) { P.innerHTML = noVs(); return; }
  const k = x => N.notes.filter(y => y.kind === x).length;
  P.innerHTML = `<div class="big ${k('skip') ? 'medium' : 'low'}"><b>${N.done} of ${gplural(N.vss, 'virtual server')} converted</b><span><button class="link" data-v2="tbl">${gplural(k('skip'), 'thing')} not converted, ${k('review')} to check</button>. Run nginx -t and test it before you move traffic.</span></div>`
    + (N.conf ? `<div class="row" style="margin:14px 0 10px"><h3 style="margin:0;flex:1">nginx.conf</h3>${BUS.embedded ? '<button data-lens="1">Open in NginxLens</button>' : ''}<button data-copy="1">Copy</button><button data-save="1">Save</button></div><pre class="scr" style="max-height:none" tabindex="0">${N.conf.split('\n').map(l => `<span class="${query && hit(l) ? 'fnd' : ''}">${/^\s*#/.test(l) ? `<span class="k-c">${esc(l)}</span>` : esc(l)}</span>`).join('\n')}</pre>` : '<p style="margin-top:14px">None of these virtual servers can be an NGINX server. The notes say why.</p>');
}
function notesView() {
  const P = $('tbl'); if (!N || !N.vss) { P.innerHTML = noVs(); return; }
  P.innerHTML = ['skip', 'review', 'ok'].map(k => { const l = N.notes.filter(x => x.kind === k && hit(x.title, x.detail)); return l.length ? `<h3>${NK[k]} (${l.length})</h3><ul class="iss">${l.map(x => `<li class="${{ skip: 'error', review: 'warn', ok: 'good' }[k]}"><p class="t">${esc(x.title)}</p>${x.detail ? `<p>${esc(x.detail)}</p>` : ''}</li>`).join('')}</ul>` : ''; }).join('') || '<p class="dim">Nothing matches.</p>';
}
function render() { for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view); $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; ({ map: confView, tbl: notesView })[view](); }
function compute() { const c = $('certs').value.trim(), ok = /^\/[\w./-]+$/.test(c); $('certs').setAttribute('aria-invalid', !ok); N = src.value.trim() ? toNginx(src.value, { plus: $('plus').checked, any: $('any').checked, certs: ok ? c.replace(/\/$/, '') : '/etc/nginx/ssl' }) : null; $('stat').innerHTML = '<p class="dim">Nothing you load leaves this page.</p>'; render(); }
const clearSample = () => { for (const x of $('samples').children) x.setAttribute('aria-pressed', false); };
let deb; src.addEventListener('input', () => { clearSample(); clearTimeout(deb); deb = setTimeout(compute, 400); });
for (const i of ['plus', 'any']) $(i).onchange = compute; $('certs').oninput = () => { clearTimeout(deb); deb = setTimeout(compute, 300); };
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
  const t = e.target.closest('[data-copy],[data-save],[data-lens],[data-v2]'); if (!t || !N) return;
  if (t.dataset.v2) { view = t.dataset.v2; render(); } else if (t.dataset.lens) BUS.deliver('nginx', { text: N.conf, name: 'nginx.conf (from BIG-IP)' }); else if (t.dataset.save) save('nginx.conf', N.conf, 'text/plain'); else { try { await navigator.clipboard.writeText(N.conf); toast('Copied.'); } catch { toast('Copying is not allowed here. Use Save.'); } }
});
const ready = () => N && N.vss ? true : (toast('Load a config with virtual servers first.'), PAGE.closeMenu(), false);
$('xConf').onclick = () => { if (ready()) { if (N.conf) save('nginx.conf', N.conf, 'text/plain'); else { toast('No virtual server could be converted.'); PAGE.closeMenu(); } } };
$('xMd').onclick = () => ready() && save('bigip-to-nginx.md', nginxMarkdown(N), 'text/markdown');
$('samples').innerHTML = TONGINX_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = TONGINX_SAMPLES.find(x => x.name === b.dataset.s); for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); setText(s.text); if (innerWidth <= 1000) PAGE.showCfg(false); };
$('samples').children[0].click();
BUS.attach({ tool: 'tonginx', kind: 'config', input: src, getText: () => src.value, samples: TONGINX_SAMPLES.map(s => s.text), accepts: t => /^ltm virtual /m.test(t), load: t => { clearSample(); setText(t); }, loadPair: fs => { clearSample(); setText(fs.map(f => f.text).join('\n')); } });
