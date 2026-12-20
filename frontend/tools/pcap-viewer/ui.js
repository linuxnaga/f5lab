/* ---------- 3. Interface ---------- */
let P = null, bytes = null, fname = '', model = null, cfgName = '', view = 'map', query = '', sel = 0, only = null, isSample = false;
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' }, ms = x => x === undefined ? '' : x < 1 ? `${(x * 1000).toFixed(x < 0.01 ? 2 : 0)} ms` : `${x.toFixed(2)} s`, size = n => n < 1000 ? `${n} B` : n < 1e6 ? `${(n / 1000).toFixed(1)} kB` : `${(n / 1e6).toFixed(1)} MB`;
const bad = s => /no-answer|refused|tls-failed/.test(s) ? 'high' : s === 'reset' ? 'medium' : s === 'closed' ? 'low' : 'none';
const ep = (ip, port) => { const n = P.name(ip, port); return `${esc(ip)}:${port}${n ? `<br><span class="dim">${esc(n)}</span>` : ''}`; };
const empty = () => `<div class="mt"><h2>Open a packet capture</h2><p>pcap or pcapng, from a BIG-IP or anywhere else. On a BIG-IP this command gives the best result, because it records which connections belong together and why BIG-IP reset one:</p><pre tabindex="0">tcpdump -nni 0.0:nnnp -s0 -w /var/tmp/trouble.pcap host CLIENT_ADDRESS</pre><p>A capture holds real traffic. It is read here and nothing leaves this page.</p></div>`;
const hit = c => !query || `${c.id} ${c.cip}:${c.cport} ${c.sip}:${c.sport} ${P.name(c.sip, c.sport)} ${c.vip} ${STATE[c.state]} ${c.rstCause || ''} ${what(c)} ${c.http.map(h => h.path + ' ' + (h.status || '')).join(' ')}`.toLowerCase().includes(query.toLowerCase());
function findView() {
  const E = $('map'); if (!P) { E.innerHTML = empty(); return; }
  const n = s => P.findings.filter(f => f.sev === s).length, l = P.findings.filter(f => !query || (f.title + f.detail).toLowerCase().includes(query.toLowerCase()));
  E.innerHTML = `<div class="big ${n('error') ? 'high' : n('warn') ? 'medium' : 'low'}"><b>${n('error') || n('warn') ? `${pplural(n('error'), 'error')}, ${pplural(n('warn'), 'warning')}` : 'Nothing looks wrong'}</b><span>${P.C.frames.toLocaleString('en')} packets, ${pplural(P.list.length, 'connection')}, ${P.span.toFixed(1)} seconds from ${esc(new Date(P.C.t0 * 1000).toISOString().replace('T', ' ').slice(0, 19))} UTC.</span><span class="dim">${P.C.trailers ? 'The BIG-IP trailer is there, so client and server sides are paired for certain.' : 'There is no BIG-IP trailer. Client and server sides are matched by what they share, and marked as likely.'}</span></div>`
    + (P.C.notes.length ? `<ul class="iss" style="margin-top:12px">${P.C.notes.map(x => `<li class="info"><p>${esc(x)}</p></li>`).join('')}</ul>` : '')
    + `<h3>What was found</h3>` + (l.length ? `<ul class="iss">${l.map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span></div><p>${esc(f.detail)}</p>${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}${f.ids.length ? `<p><button class="link" data-only="${P.findings.indexOf(f)}">Show ${f.ids.length === 1 ? 'the connection' : `the ${f.ids.length} connections`}</button></p>` : ''}</li>`).join('')}</ul>` : `<p class="dim">${P.findings.length ? 'Nothing matches.' : 'No failed, reset, slow or lossy connections.'}</p>`)
    + (P.M ? '' : '<p class="dim" style="margin-top:14px">Load the BIG-IP config as well and addresses get their names.</p>');
}
function listView() {
  const E = $('tbl'); if (!P) { E.innerHTML = empty(); return; }
  const l = P.list.filter(c => (!only || only.has(c.id)) && hit(c)), part = l.slice(0, 400);
  E.innerHTML = `<p>${pplural(l.length, 'connection')}${only ? ' <button class="link" data-all="1">Show all</button>' : ''}</p>` + (l.length ? `<div class="tbl" style="margin-top:8px"><table><tr><th>#</th><th>Side</th><th>Client</th><th>Server</th><th>State</th><th>Start</th><th>Lasted</th><th>Data up / down</th><th>Sent again</th><th>What</th></tr>${part.map(c => `<tr><td><button class="link" data-c="${c.id}" aria-label="Open connection ${c.id}">${c.id}</button></td><td>${c.side ? `${c.side}<br><span class="dim">with <button class="link" data-c="${c.peer.id}">${c.peer.id}</button>${c.how === 'likely' ? ', likely' : ''}</span>` : ''}</td><td class="n">${ep(c.cip, c.cport)}</td><td class="n">${ep(c.sip, c.sport)}</td><td><span class="lv ${bad(c.state)}">${STATE[c.state]}</span>${c.rstCause ? `<br><span class="dim">${esc(c.rstCause)}</span>` : ''}</td><td class="n">${c.start.toFixed(3)}</td><td class="n">${ms(c.end - c.start)}</td><td class="n">${size(c.bytes[0])} / ${size(c.bytes[1])}</td><td class="n">${c.retx[0] + c.retx[1] || ''}</td><td class="n">${esc(what(c))}</td></tr>`).join('')}</table></div>${l.length > part.length ? `<p class="dim">The first ${part.length} are shown. Use the filter to narrow it down; the CSV export has all of them.</p>` : ''}` : '<p class="dim">Nothing matches.</p>');
}
function ladder(c, max) {
  const t0 = P.list.find(x => x.id === sel).start, l = c.pk.slice(0, max);
  return `<div class="tbl"><table class="lad"><tr><th>Time</th><th>From</th><th>Flags</th><th>Data</th><th>Window</th><th>Note</th></tr>${l.map(p => `<tr class="${/again|missing|full/.test(p.note || '') || p.flags & 4 ? 'w' : ''}"><td class="n">${(p.t - t0).toFixed(6)}</td><td>${p.up ? 'client <span aria-hidden="true">→</span>' : '<span aria-hidden="true">←</span> server'}</td><td class="n">${c.proto === 'udp' ? 'UDP' : flagText(p.flags)}</td><td class="n">${p.plen || ''}</td><td class="n">${c.proto === 'udp' ? '' : p.win}</td><td>${esc([p.note, p.f5 && p.f5.rst && `cause: ${p.f5.rst}`].filter(Boolean).join('; '))}</td></tr>`).join('')}</table></div>${c.pk.length > max ? `<p class="dim">The first ${max} of ${c.pk.length} packets.</p>` : ''}`;
}
function card(c) {
  const rows = [['State', STATE[c.state] + (c.rstCause ? `: ${c.rstCause}` : '')], c.vip && ['Virtual server', c.vip], c.rttServer !== undefined && ['Server answered the SYN in', ms(c.rttServer)], c.rttClient !== undefined && ['Client finished the handshake in', ms(c.rttClient)], ['Data', `${size(c.bytes[0])} from the client, ${size(c.bytes[1])} from the server`], c.retx[0] + c.retx[1] && ['Sent again', `${c.retx[0]} by the client, ${c.retx[1]} by the server`],
    c.tls && c.tls.hello && ['TLS offered', `up to ${tlsVer(c.tls.offered)}, ${pplural(c.tls.ciphers, 'cipher')}${c.tls.sni ? `, for ${c.tls.sni}` : ', no server name'}${c.tls.alpn ? `, ${c.tls.alpn.join(' ')}` : ''}`], c.tls && c.tls.server && ['TLS chosen', `${tlsVer(c.tls.version)}, ${cipherName(c.tls.cipher)}`], c.tls && c.tls.alert !== undefined && ['TLS alert', `${ALERT[c.tls.alert] ? ALERT[c.tls.alert][0] : c.tls.alert}, from the ${c.tls.alertBy}`]].filter(Boolean);
  return `<h3>${c.side ? `${c.side === 'client' ? 'Client side' : 'Server side'}: connection` : 'Connection'} ${c.id}</h3><p class="mono">${esc(c.cip)}:${c.cport} → ${esc(c.sip)}:${c.sport}${P.name(c.sip, c.sport) ? ` (${esc(P.name(c.sip, c.sport))})` : ''}</p><dl style="margin:8px 0">${rows.map(([a, b]) => `<div><dt>${a}</dt><dd>${esc(b)}</dd></div>`).join('')}</dl>`
    + (c.http.length ? `<div class="tbl" style="margin:8px 0"><table><tr><th>Request</th><th>Answer</th><th>Took</th></tr>${c.http.slice(0, 50).map(h => `<tr><td class="n">${esc(h.method)} ${esc(h.host)}${esc(h.path)}</td><td class="n">${h.status || 'none'}</td><td class="n">${ms(h.took)}</td></tr>`).join('')}</table></div>` : '') + ladder(c, 300);
}
function oneView() {
  const E = $('fi'); if (!P) { E.innerHTML = empty(); return; }
  const c = P.list.find(x => x.id === sel); if (!c) { E.innerHTML = '<div class="mt"><h2>No connection picked</h2><p>Pick one in the Connections tab.</p></div>'; return; }
  const two = c.peer ? (c.side === 'client' ? [c, c.peer] : [c.peer, c]) : [c];
  E.innerHTML = (c.peer ? `<p>${c.how === 'sure' ? 'These belong together' : 'These probably belong together'}: ${esc(c.pairWhy)}.</p>` : '') + `<div class="two">${two.map(x => `<section>${card(x)}</section>`).join('')}</div>`;
}
function render() { for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view); $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; $('vFi').hidden = view !== 'fi'; ({ map: findView, tbl: listView, fi: oneView })[view](); }
function compute() {
  P = null; only = null; let err = '';
  if (bytes) try { P = readPcap(bytes, { model }); if (!P.list.length) err = P.C.badLink !== undefined ? `This capture has a link type (${P.C.badLink}) that is not read here.` : 'There are no TCP or UDP packets in this file.'; } catch (e) { err = e.message; }
  if (P && !P.list.some(c => c.id === sel)) sel = P.list.length ? (P.list.find(c => c.state === 'no-answer' || c.state === 'reset') || P.list[0]).id : 0;
  $('stat').innerHTML = `${fname ? `<p>Capture: <b>${esc(fname)}</b></p>` : ''}${err ? `<p style="color:var(--warn)">${esc(err)}</p>` : ''}<p>Config: ${model ? `<b>${esc(cfgName || 'loaded')}</b> <button class="link" id="noCfg">Remove</button>` : 'none'}</p><p class="dim">Nothing you load leaves this page.</p>`;
  render();
}
const clearSample = () => { isSample = false; for (const x of $('samples').children) x.setAttribute('aria-pressed', false); };
function setCfg(t, n) { const M = LTM.buildModel(t); model = M.vss.size || M.pools.size || M.selfs.size ? M : null; cfgName = n; if (!model) toast('That config has no virtual servers, pools or self IPs.'); compute(); }
async function take(fs) {
  for (const f of fs) {
    if (f.size > 1 << 30) { toast(`${f.name} is larger than 1 GB, too big to read here. Filter it first with tcpdump -r.`); continue; }
    let u = new Uint8Array(await f.arrayBuffer());
    if (u[0] === 0x1f && u[1] === 0x8b && typeof DecompressionStream !== 'undefined') try { u = new Uint8Array(await new Response(new Blob([u]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer()); } catch { toast(`${f.name} could not be unpacked.`); continue; }
    if (!u.subarray(0, 4000).includes(0) && u.length) { const t = new TextDecoder().decode(u); if (/^(ltm|net) /m.test(t)) { setCfg(t, f.name); continue; } }
    clearSample(); bytes = u; fname = f.name; compute();
  }
}
const PRE = 'data:application/vnd.tcpdump.pcap;base64,';
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
$('file').onchange = e => { take([...e.target.files]); e.target.value = ''; };
PAGE.onDrop(take);
$('clear').onclick = () => { clearSample(); bytes = null; fname = ''; compute(); };
let deb; $('q').oninput = e => { query = e.target.value.trim(); clearTimeout(deb); deb = setTimeout(render, 200); };
document.addEventListener('click', e => {
  if (e.target.id === 'noCfg') { model = null; cfgName = ''; compute(); return; }
  const t = e.target.closest('[data-only],[data-all],[data-c]'); if (!t || !P) return;
  if (t.dataset.only) { only = new Set(P.findings[+t.dataset.only].ids); if (only.size === 1) { sel = [...only][0]; only = null; view = 'fi'; } else view = 'tbl'; } else if (t.dataset.all) only = null; else { sel = +t.dataset.c; view = 'fi'; }
  render();
});
const base = () => (fname || 'capture').replace(/\.(pcap|pcapng|cap|gz)+$/i, '').replace(/[^\w.-]+/g, '_'), ready = () => P && P.list.length ? true : (toast('Open a capture first.'), PAGE.closeMenu(), false);
$('xMd').onclick = () => ready() && save(base() + '-report.md', pcapMarkdown(P, fname), 'text/markdown');
$('xCsv').onclick = () => ready() && save(base() + '-connections.csv', pcapCsv(P), 'text/csv');
$('samples').innerHTML = PCAP_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = PCAP_SAMPLES.find(x => x.name === b.dataset.s); for (const x of $('samples').children) x.setAttribute('aria-pressed', x === b); isSample = true; bytes = s.make(); fname = s.name; sel = 0; compute(); if (innerWidth <= 1000) PAGE.showCfg(false); };
$('samples').children[0].click();
BUS.attach({ tool: 'pcap', kind: 'capture', input: $('src'), getText: () => '', samples: [], accepts: t => /^ltm (virtual|pool) /m.test(t) && t.length < 5e7,
  custom: (m, label, bar) => { if (!isSample) { setCfg(m.text, m.name || ''); bar(`Names come from ${label}.`, [], 4000); } else bar(`${label} can give names to a capture's addresses.`, [['Use it', () => setCfg(m.text, m.name || '')]]); },
  load: (t, n) => { if (t.startsWith(PRE)) { const s = atob(t.slice(PRE.length)), u = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i); clearSample(); bytes = u; fname = n; sel = 0; view = 'map'; compute(); } else setCfg(t, n); } });
