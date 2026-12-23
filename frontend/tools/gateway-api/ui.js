/* ---------- Interface ---------- */
let N = null, view = 'yaml';
const { cnt, NK } = GWAPI, src = $('src'), blank = (h, t) => `<div class="mt"><h2>${h}</h2><p>${t}</p><p>Nothing you load leaves this page.</p></div>`;
const nothing = () => src.value.trim() ? blank('No virtual servers', 'This config has none to convert.') : blank('From virtual servers to Gateway API', 'Open bigip.conf. Virtual servers become Gateways and routes, pools become Services. What Gateway API cannot do is listed.');
const color = t => t.split('\n').map(l => /^\s*#/.test(l) ? `<span class="c">${esc(l)}</span>` : (m => m ? `${esc(m[1])}<span class="k">${esc(m[2])}</span>${esc(m[3])}` : esc(l))(/^([ -]*)([\w./-]+:)([\s\S]*)$/.exec(l))).join('\n');
const parts = () => N.yaml.split(/^---\n/m).slice(1);
function yamlHtml() {
  if (!N || !N.vss) return nothing(); const k = x => N.notes.filter(n => n.kind === x).length, P = parts();
  return `<div class="top"><div><p class="lead">${N.done} of ${cnt(N.vss, 'virtual server')} converted</p><p><button class="link" data-v="note">${cnt(k('skip'), 'thing')} not converted, ${k('review')} to check</button></p>${N.checks.n ? `<p class="${N.checks.bad ? 'bad' : 'dim'}">${cnt(N.checks.n, 'made-up request')} sent through the BIG-IP rules and the routes: ${N.checks.bad ? `${cnt(N.checks.bad, 'request')} would go elsewhere.` : 'both decide the same.'}</p>` : ''}</div>${P.length ? '<button data-copy="1">Copy all</button>' : ''}</div>`
    + (P.length ? `<ul class="kinds">${[...N.kinds].map(([a, n]) => `<li><b>${n}</b> ${esc(a)}</li>`).join('')}</ul>${P.slice(0, 400).map((t, i) => { const d = N.docs[i], big = !/^(Service|EndpointSlice)$/.test(d.kind); return `<details class="doc"${big && i < 12 ? ' open' : ''}><summary><b>${esc(d.kind)}</b>${esc(d.metadata.name)} <span>${esc((/^# (.*)/.exec(t) || [])[1] || '')}</span></summary><pre tabindex="0">${color(t.replace(/^(#.*\n)+/, m => m.split('\n').slice(1).join('\n')).trimEnd())}</pre></details>`; }).join('')}${P.length > 400 ? `<p class="dim">${P.length - 400} more are in the file.</p>` : ''}` : '<p style="margin-top:14px">None of these virtual servers can become a Gateway. The notes say why.</p>');
}
const noteHtml = () => !N || !N.vss ? nothing() : ['skip', 'review', 'ok'].map(k => { const l = N.notes.filter(n => n.kind === k); return l.length ? `<h2 class="sec">${NK[k]} (${l.length})</h2><ul class="nl">${l.slice(0, 500).map(n => `<li class="${k}"><b>${esc(n.title)}</b>${n.detail ? `<p>${esc(n.detail)}</p>` : ''}</li>`).join('')}</ul>${l.length > 500 ? `<p class="dim">${l.length - 500} more are in the report.</p>` : ''}` : ''; }).join('');
function render() { for (const b of $('views').children) { const on = b.dataset.v === view; b.setAttribute('aria-selected', on); b.tabIndex = on ? 0 : -1; $(`v_${b.dataset.v}`).hidden = !on; } $(view).innerHTML = view === 'yaml' ? yamlHtml() : noteHtml(); }
const RE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
function compute() {
  const get = (id, d) => { const v = $(id).value.trim(), ok = RE.test(v); $(id).setAttribute('aria-invalid', !ok); return ok ? v : d; }, o = { cls: get('cls', 'change-me'), ns: get('ns', 'default'), mode: $('mode').value === 'pods' ? 'pods' : 'outside', addr: $('addr').checked, regex: $('regex').checked };
  N = src.value.trim() ? GWAPI.toGateway(dropSecrets(src.value), o) : null; $('stat').innerHTML = `<p class="dim">${$('regex').checked ? 'Not every implementation has regular expressions.' : 'Written for the standard channel of Gateway API.'}</p><p class="dim">Nothing you load leaves this page.</p>`; render();
}
const unpress = () => { for (const b of $('samples').children) b.setAttribute('aria-pressed', false); }, setText = t => { src.value = t; compute(); };
$('samples').innerHTML = GWAPI_SAMPLES.map((s, i) => `<button data-sample="${i}"><span>${esc(s.name)}</span><small>${esc(s.note)}</small></button>`).join('');
const sample = i => { unpress(); $('samples').children[i].setAttribute('aria-pressed', true); view = 'yaml'; setText(GWAPI_SAMPLES[i].text); };
$('samples').onclick = e => { const b = e.target.closest('[data-sample]'); if (b) { sample(+b.dataset.sample); if (innerWidth < 900) PAGE.showCfg(false); } };
let deb; const later = () => { clearTimeout(deb); deb = setTimeout(compute, 400); }; src.addEventListener('input', () => { unpress(); later(); }); for (const i of ['cls', 'ns']) $(i).addEventListener('input', later); for (const i of ['mode', 'addr', 'regex']) $(i).onchange = compute;
$('clear').onclick = () => { unpress(); setText(''); src.focus(); };
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
$('views').onkeydown = e => { if (!/^Arrow(Left|Right)$/.test(e.key)) return; view = view === 'yaml' ? 'note' : 'yaml'; render(); $(`t_${view}`).focus(); };
$('yaml').addEventListener('click', async e => { if (e.target.closest('[data-v]')) { view = 'note'; render(); $('t_note').focus(); return; } if (!e.target.closest('[data-copy]')) return; try { await navigator.clipboard.writeText(N.yaml); toast('Copied.'); } catch { toast('Copying is not allowed here. Use Save.'); } });
async function open(fs) { const o = []; for (const f of fs) { if (/\.(ucs|gz|tgz|qkview|zip|tar)$/i.test(f.name)) { toast(`${f.name} is an archive. Open it on the toolkit's Start page.`); continue; } const t = (await f.text()).replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); continue; } o.push([f.name, t]); } if (o.length) { unpress(); setText(o.map(x => x[1]).join('\n')); BUS.loaded(src.value, o.map(x => x[0]).join(', ')); } }
$('file').onchange = e => { const f = [...e.target.files]; e.target.value = ''; open(f); }; PAGE.onDrop(open);
const ready = () => N && N.yaml ? true : (PAGE.closeMenu(), toast(N && N.vss ? 'No virtual server could be converted.' : 'Open a config first.'), false);
$('xYaml').onclick = () => ready() && save('gateway.yaml', N.yaml, 'text/yaml'); $('xMd').onclick = () => N && N.vss ? save('gateway-api.md', GWAPI.markdown(N), 'text/markdown') : ready();
BUS.attach({ tool: 'gwapi', kind: 'config', input: src, getText: () => src.value, samples: GWAPI_SAMPLES.map(s => s.text), accepts: t => /^ltm virtual /m.test(t), load: t => { unpress(); setText(t); }, loadPair: fs => { unpress(); setText(fs.map(f => f.text).join('\n')); } });
sample(0);
