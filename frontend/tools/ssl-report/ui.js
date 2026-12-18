/* ---------- 3. Interface ---------- */
const SEVL = { error: 'Error', warn: 'Warning', info: 'Note' };
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
let M = null, S = null, view = 'cert', query = '', name = '', bucket = null, hl = '', renDays = 60;
const sevOn = { error: true, warn: true, info: true };
const src = $('src');
const hit = (...x) => !query || x.some(s => String(s || '').toLowerCase().includes(query.toLowerCase()));
const cls = c => Number.isNaN(c.days) ? 'na' : c.days < 0 ? 'ex' : c.days < 30 ? 'soon' : c.days < 90 ? 'mid' : 'ok';
const stat = c => Number.isNaN(c.days) ? (c.missing ? (c.builtin ? 'built-in file' : 'not in config') : 'no date') : c.days < 0 ? `expired ${-c.days}d ago` : `${c.days} days`;
const yn = (v, bad) => v === true ? `<span class="yn ${bad ? 'w' : 'y'}">on</span>` : v === false ? `<span class="yn ${bad ? 'y' : 'n'}">off</span>` : '<span class="yn u" title="Not set in this file; it follows the parent profile and BIG-IP version">—</span>';
const vsLink = id => BUS.embedded ? `<button class="link" data-ltm="${esc(id)}">${esc(bare(id.slice(3)))}</button>` : `<span class="mono">${esc(bare(id.slice(3)))}</span>`;
const certLink = n => { const c = S.certs.find(x => x.name === n); return c ? `<button class="link" data-cert="${esc(n)}">${esc(bare(n))}</button>${Number.isNaN(c.days) ? '' : ` <span class="st ${cls(c)}">${esc(stat(c))}</span>`}` : `<span class="mono">${esc(bare(n))}</span>`; };
const table = (heads, rows) => rows.length ? `<div class="tbl"><table><tr>${heads.map(h => `<th>${h}</th>`).join('')}</tr>${rows.join('')}</table></div>` : '<p class="dim">None.</p>';
const empty = () => `<div style="display:grid;place-content:center;justify-items:center;gap:10px;text-align:center;padding:40px 24px;color:var(--dim)"><h2>No certificates or SSL profiles</h2><p>Paste a bigip.conf, or the output of tmsh list sys file ssl-cert and tmsh list ltm profile client-ssl, or pick a sample.</p><p>Nothing you load leaves this page.</p></div>`;

function certs() {
  const P = $('cert'); if (!S || (!S.certs.length && !S.profiles.length)) { P.innerHTML = empty(); return; }
  const real = S.certs.filter(c => !c.missing), now = new Date(S.now), y0 = now.getUTCFullYear(), m0 = now.getUTCMonth();
  // Expired, then the next 13 months, then later
  const bins = [{ key: 'ex', label: 'Expired', sub: '', test: c => c.days < 0 }];
  for (let i = 0; i < 12; i++) { const y = y0 + Math.floor((m0 + i) / 12), m = (m0 + i) % 12, a = Date.UTC(y, m, 1), b = Date.UTC(y, m + 1, 1); bins.push({ key: `${y}-${m}`, label: MONTHS[m], sub: String(y).slice(2), test: c => c.days >= 0 && c.exp >= a && c.exp < b, a }); }
  const end = Date.UTC(y0 + Math.floor((m0 + 12) / 12), (m0 + 12) % 12, 1); bins.push({ key: 'later', label: 'Later', sub: '', test: c => c.days >= 0 && c.exp >= end });
  const counts = bins.map(b => real.filter(c => !Number.isNaN(c.days) && b.test(c))), max = Math.max(1, ...counts.map(l => l.length));
  const tone = (b, l) => b.key === 'ex' ? 'ex' : !l.length ? '' : l.some(c => c.days < 30) ? 'soon' : l.some(c => c.days < 90) ? 'mid' : 'ok';
  const pick = bucket && bins.find(b => b.key === bucket);
  const list = real.filter(c => (!pick || (!Number.isNaN(c.days) && pick.test(c))) && hit(c.name, c.cn, c.sans.join(' '), c.issuer));
  P.innerHTML = `<p class="dim" style="margin-bottom:4px">Report date ${esc(ymd(S.now))}. Click a month to list only the certificates that expire in it.</p>`
    + `<div class="cal" role="group" aria-label="Expiry by month">${bins.map((b, i) => `<button data-bin="${b.key}" class="${tone(b, counts[i])}" aria-pressed="${bucket === b.key}" title="${counts[i].map(c => bare(c.name)).join(', ') || 'none'}"><b>${counts[i].length}</b><i style="height:${Math.max(2, counts[i].length / max * 28)}px"></i><span>${b.label}${b.sub ? ` ’${b.sub}` : ''}</span></button>`).join('')}</div>`
    + (bucket ? `<p style="margin-bottom:8px"><span class="tag">${esc(pick.label)}${pick.sub ? ' 20' + pick.sub : ''} <button class="link" data-bin="${bucket}" aria-label="Show every certificate">✕</button></span></p>` : '')
    + table(['Status', 'Certificate', 'Expires', 'Key', 'Issuer', 'Used by'], list.map(c => `<tr id="${esc(c.id)}" class="${hl === c.id ? 'hl' : ''}"><td><span class="st ${cls(c)}">${esc(stat(c))}</span></td><td><b class="mono">${esc(bare(c.name))}</b><br>${esc(c.cn)}${c.sans.length ? `<br><span class="sans">${esc(c.sans.join(', '))}</span>` : ''}</td><td class="n">${Number.isNaN(c.exp) ? '' : esc(ymd(c.exp))}</td><td class="n">${esc([c.keyType, c.keySize || '', c.curve].filter(Boolean).join(' '))}</td><td>${c.selfSigned ? '<span class="tag">self-signed</span>' : esc(cnOf(c.issuer) || c.issuer || '')}</td><td>${c.vss.length ? c.vss.map(vsLink).join('<br>') : c.roles.length ? '<span class="dim">no virtual server</span>' : '<span class="dim">nothing</span>'}${c.roles.length ? `<br><span class="dim">${esc(c.roles.join(', '))}</span>` : ''}</td></tr>`))
    + (S.certs.some(c => c.missing) ? `<h3>Named by a profile but not listed here</h3><p class="dim" style="margin-bottom:6px">Add the output of tmsh list sys file ssl-cert to see their dates.</p>${table(['File', 'Used as', 'Virtual servers'], S.certs.filter(c => c.missing && hit(c.name)).map(c => `<tr><td class="mono">${esc(bare(c.name))}${c.builtin ? ' <span class="dim">built-in</span>' : ''}</td><td>${esc(c.roles.join(', '))}</td><td>${c.vss.map(vsLink).join(', ')}</td></tr>`))}` : '');
}
function profs() {
  const P = $('prof'); if (!S || (!S.certs.length && !S.profiles.length)) { P.innerHTML = empty(); return; }
  const cl = S.profiles.filter(p => p.client && hit(p.name, p.serverName, p.ciphers)), sv = S.profiles.filter(p => !p.client && hit(p.name, p.serverName, p.caFile));
  P.innerHTML = `<h3 style="margin-top:0">Client SSL profiles (${cl.length})</h3>` + table(['Profile', 'Certificates', 'TLS 1.0', 'TLS 1.1', 'TLS 1.3', 'Ciphers', 'SNI', 'Used by'], cl.map(p => `<tr id="${esc(p.id)}" class="${hl === p.id ? 'hl' : ''}"><td><b class="mono">${esc(bare(p.name))}</b>${p.builtin ? ' <span class="dim">built-in</span>' : ''}${p.inherited ? `<br><span class="dim">certificate from ${esc(bare(p.inherited))}</span>` : ''}</td><td>${p.chain.map(x => certLink(x.cert) + (x.chain ? `<br><span class="dim">chain</span> ${certLink(x.chain)}` : '')).join('<br>') || '<span class="dim">none</span>'}</td><td>${yn(p.tls.v10, true)}</td><td>${yn(p.tls.v11, true)}</td><td>${yn(p.tls.v13)}</td><td class="n">${esc(p.group ? 'group ' + bare(p.group) : p.ciphers || '—')}</td><td>${p.sniDefault ? '<span class="tag">default</span> ' : ''}${esc(p.serverName && p.serverName !== 'none' ? p.serverName : '')}</td><td>${p.users.map(vsLink).join('<br>') || '<span class="dim">nothing</span>'}</td></tr>`))
    + `<h3>Server SSL profiles (${sv.length})</h3>` + table(['Profile', 'Checks server certificate', 'CA file', 'Server name', 'Client certificate', 'Used by'], sv.map(p => `<tr id="${esc(p.id)}" class="${hl === p.id ? 'hl' : ''}"><td><b class="mono">${esc(bare(p.name))}</b>${p.builtin ? ' <span class="dim">built-in</span>' : ''}</td><td>${p.peerMode === 'require' ? '<span class="yn y">yes</span>' : `<span class="yn w">no</span> <span class="dim">(${esc(p.peerMode)})</span>`}</td><td>${p.caFile && p.caFile !== 'none' ? certLink(canon(p.caFile)) : '<span class="dim">none</span>'}</td><td class="n">${esc(p.serverName && p.serverName !== 'none' ? p.serverName : '')}</td><td>${p.chain.map(x => certLink(x.cert)).join('<br>')}</td><td>${p.users.map(vsLink).join('<br>') || '<span class="dim">nothing</span>'}</td></tr>`))
    + '<p class="dim" style="margin-top:12px;font-size:13px">"—" means the file does not set it, so it follows the parent profile and the BIG-IP version.</p>';
}
function vsView() {
  const P = $('vs'); if (!S || (!S.certs.length && !S.profiles.length)) { P.innerHTML = empty(); return; }
  const prof = n => S.profiles.find(p => p.name === n);
  P.innerHTML = table(['Virtual server', 'Address', 'Client SSL (certificate)', 'Server SSL'], S.vss.filter(v => hit(v.name, v.dest, v.client.join(' '), v.server.join(' '))).map(v => `<tr id="${esc(v.id)}" class="${hl === v.id ? 'hl' : ''}"><td>${vsLink(v.id)}${v.disabled ? ' <span class="tag bad">disabled</span>' : ''}</td><td class="n">${esc(v.dest)}</td><td>${v.client.map(n => { const p = prof(n); return `<button class="link" data-prof="${esc('prof:' + n)}">${esc(bare(n))}</button>${p && p.sniDefault && v.client.length > 1 ? ' <span class="tag">SNI default</span>' : ''}${p ? '<br>' + p.chain.map(x => certLink(x.cert)).join(', ') : ''}`; }).join('<br>') || (v.port === 443 ? '<span class="dim">none (TLS passes through)</span>' : '<span class="dim">none</span>')}</td><td>${v.server.map(n => { const p = prof(n); return `<button class="link" data-prof="${esc('prof:' + n)}">${esc(bare(n))}</button>${p ? ` <span class="dim">${p.peerMode === 'require' ? 'checks certificate' : 'no certificate check'}</span>` : ''}`; }).join('<br>') || '<span class="dim">none</span>'}</td></tr>`));
}
function findings() {
  const P = $('fi'); if (!S) { P.innerHTML = empty(); return; }
  const c = s => S.findings.filter(f => f.sev === s).length, chip = (s, t) => `<button data-sev="${s}" aria-pressed="${sevOn[s]}"><span class="sev ${s}">${t}</span> ${c(s)}</button>`;
  const l = S.findings.filter(f => sevOn[f.sev] && hit(f.title, f.detail));
  P.innerHTML = `<div class="chips">${chip('error', 'Errors')}${chip('warn', 'Warnings')}${chip('info', 'Notes')}</div>` + (l.length ? `<ul class="iss">${l.map(f => `<li class="${f.sev}"><div class="row"><span class="sev ${f.sev}">${SEVL[f.sev]}</span><span class="t">${esc(f.title)}</span></div>${f.detail ? `<p>${esc(f.detail)}</p>` : ''}${f.fix ? `<p class="fx">${esc(f.fix)}</p>` : ''}${explainHtml(f.title)}<div class="row">${f.ids.map(id => id.startsWith('cert:') ? `<button class="link" data-cert="${esc(id.slice(5))}">certificate ${esc(bare(id.slice(5)))}</button>` : id.startsWith('prof:') ? `<button class="link" data-prof="${esc(id)}">profile ${esc(bare(id.slice(5)))}</button>` : vsLink(id)).join('<span class="dim">·</span>')}</div></li>`).join('')}</ul>` : `<p class="dim">${S.findings.length ? 'Nothing matches these filters.' : 'No findings. Certificates are current and the SSL settings hang together.'}</p>`);
}
const host = () => (/^sys global-settings\s*\{[\s\S]*?^\s+hostname\s+(\S+)/m.exec(src.value) || [])[1] || '';
function renewals() {
  const P = $('ren'); if (!S) { P.innerHTML = '<p class="dim">Load a config first.</p>'; return; }
  const R = renewalPlan(S, { days: renDays, host: host() });
  const sel = `<label class="dim">Certificates expiring within <select id="renDays">${[30, 60, 90, 180, 365].map(d => `<option value="${d}" ${d === renDays ? 'selected' : ''}>${d} days</option>`).join('')}</select></label>`;
  if (!R.items.length) { P.innerHTML = `<div class="rplan">${sel}<p class="dim">No certificate in use expires within ${renDays} days.</p></div>`; return; }
  const block = (k, t, file, note) => `<h3>${t}<span class="sp"></span><button class="btn" data-copy="${k}">Copy</button><button class="btn" data-save="${k}" data-file="${file}">Download</button></h3><p class="dim">${note}</p><pre>${esc(R[k])}</pre>`;
  P.innerHTML = `<div class="rplan">${sel}<div class="tbl" style="margin:12px 0"><table><tr><th>Certificate</th><th>Name</th><th>Expires</th><th>Set in</th><th>Virtual servers</th></tr>${R.items.map(it => `<tr><td><button class="link" data-cert="${esc(it.cert.name)}">${esc(bare(it.cert.name))}</button></td><td class="n">${esc(it.cert.cn)}${it.sans.length > 1 ? ` <span class="dim">+${it.sans.length - 1}</span>` : ''}</td><td class="n" style="color:${it.cert.days < 0 ? 'var(--err)' : it.cert.days < 30 ? 'var(--warn)' : 'inherit'}">${ymd(it.cert.exp)} (${it.cert.days < 0 ? `${-it.cert.days} days ago` : `${it.cert.days} days`})</td><td class="n">${esc(it.uses.map(u => bare(u.profile) + (u.via.length ? ` (and ${u.via.length} child${u.via.length > 1 ? 'ren' : ''})` : '')).join(', '))}</td><td class="n">${esc(it.cert.vss.map(v => bare(v.slice(3))).join(', '))}</td></tr>`).join('')}</table></div>`
    + block('csrScript', '1. New keys and signing requests', 'renewal-1-csr.sh', 'Makes each key on the BIG-IP, so it never leaves it, and prints the request to send to your certificate authority. The names, subject alternative names and key type come from the current certificate.')
    + block('swapScript', '2. Install the signed certificates and use them', 'renewal-2-swap.sh', 'Saves a UCS, installs each signed certificate from /var/tmp, and swaps it into the profiles that used the old one: only that chain entry, so other chains stay. The old certificate and key stay on the box.')
    + block('undoScript', 'Undo step 2', 'renewal-undo.sh', 'Puts the old certificate and key back into each profile.')
    + '<p class="dim">Nothing here runs on a BIG-IP. Check the commands on a lab unit for your version first.</p></div>';
}
function render() {
  for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view);
  for (const [v, id] of [['cert', 'vCert'], ['prof', 'vProf'], ['vs', 'vVs'], ['ren', 'vRen'], ['fi', 'vFi']]) $(id).hidden = view !== v;
  const rn = S ? renewalPlan(S, { days: 30 }).items.length : 0; $('nRen').textContent = rn; $('nRen').className = 'cnt' + (rn ? '' : ' z');
  const soon = S ? S.certs.filter(c => !c.missing && c.days < 30).length : 0, e = S ? S.findings.filter(f => f.sev === 'error').length : 0, w = S ? S.findings.filter(f => f.sev === 'warn').length : 0;
  $('nCert').textContent = S ? S.certs.filter(c => !c.missing).length : ''; $('nCert').className = 'cnt' + (soon ? '' : ' z');
  $('nFi').textContent = e || w || 0; $('nFi').className = 'cnt' + (e ? '' : w ? ' w' : ' z');
  ({ cert: certs, prof: profs, vs: vsView, ren: renewals, fi: findings })[view]();
  if (hl) { const el = document.getElementById(hl); if (el) el.scrollIntoView({ block: 'center' }); }
}
function show(id) { hl = id; bucket = null; query = ''; $('q').value = ''; view = id.startsWith('cert:') ? 'cert' : id.startsWith('prof:') ? 'prof' : 'vs'; render(); }
function load() {
  M = LTM.buildModel(src.value); S = sslReport(M); bucket = null; hl = '';
  const n = S.certs.filter(c => !c.missing).length;
  $('stat').innerHTML = src.value.trim() ? `<p>${plural(n, 'certificate')}, ${plural(S.profiles.length, 'SSL profile')}, ${plural(S.vss.length, 'virtual server')} with SSL or on port 443.</p>${!n && S.profiles.length ? '<p style="color:var(--warn)">No certificate details: add the output of tmsh list sys file ssl-cert to see expiry dates.</p>' : ''}<p class="dim">Days are counted from today, in this browser. Nothing you load leaves this page.</p>` : '<p class="dim">Nothing you load leaves this page.</p>';
  render();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; hl = ''; render(); } };
document.addEventListener('click', e => {
  const t = e.target.closest('[data-bin],[data-cert],[data-prof],[data-ltm],[data-sev]'); if (!t) return;
  if (t.dataset.bin) { bucket = bucket === t.dataset.bin ? null : t.dataset.bin; hl = ''; certs(); }
  else if (t.dataset.cert) show('cert:' + t.dataset.cert);
  else if (t.dataset.prof) show(t.dataset.prof);
  else if (t.dataset.sev) { sevOn[t.dataset.sev] = !sevOn[t.dataset.sev]; findings(); }
  else if (t.dataset.ltm) BUS.open('ltm', { id: t.dataset.ltm, text: src.value, name, label: 'virtual server ' + bare(t.dataset.ltm.slice(3)) });
});
$('q').oninput = e => { query = e.target.value.trim(); hl = ''; render(); };
addEventListener('keydown', e => { if (e.target.closest && e.target.closest('input,textarea,select') || e.metaKey || e.ctrlKey || e.altKey) return; if (e.key === '/') { e.preventDefault(); $('q').focus(); } else if (e.key === 'Escape') $('exp').open = false; });
let deb; src.addEventListener('input', () => { clearTimeout(deb); for (const b of $('samples').children) b.setAttribute('aria-pressed', false); name = ''; deb = setTimeout(load, 400); });
function showCfg(on) { $('cfg').hidden = !on; $('tCfg').setAttribute('aria-expanded', on); }
$('tCfg').onclick = () => showCfg($('cfg').hidden);
for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => showCfg(false);
const setText = (t, label) => { src.value = t; src.scrollTop = 0; name = label || ''; for (const b of $('samples').children) b.setAttribute('aria-pressed', b.dataset.s === name); load(); };
$('clear').onclick = () => { setText(''); src.focus(); };
async function files(fs) {
  const out = [];
  for (const f of fs) {
    if (/\.(ucs|gz|tgz|qkview|zip)$/i.test(f.name)) { toast(/\.(ucs|tgz|qkview|tar)$/i.test(f.name) && BUS.embedded ? `${f.name} is an archive. Drop it on the Start page, which unpacks it and opens each part in the right tool.` : `${f.name} is an archive. Extract the config from it first, or open it on the toolkit's Start page.`); return; }
    const t = await f.text(); if (t.slice(0, 4000).includes('\0')) { toast(`${f.name} is not a text file.`); return; }
    out.push(t);
  }
  if (out.length) { setText(out.join('\n').replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''), fs.map(f => f.name).join(', ')); BUS.loaded(src.value, name); }
}
$('file').onchange = e => { files([...e.target.files]); e.target.value = ''; };
PAGE.onDrop(fs => files(fs));

const ready = () => S && (S.certs.length || S.profiles.length) ? true : (toast('Load a config first.'), $('exp').open = false, false);
const base = () => (name.split(',')[0] || 'bigip').replace(/\.[^.]+$/, '').replace(/[^\w.-]+/g, '_') || 'bigip';
$('xMd').onclick = () => ready() && save(base() + '-ssl-report.md', sslMarkdown(S), 'text/markdown');
$('xCsv').onclick = () => ready() && save(base() + '-certificates.csv', sslCsv(S), 'text/csv');

$('samples').innerHTML = SSL_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; setText(SSL_SAMPLES.find(s => s.name === b.dataset.s).text, b.dataset.s); if (innerWidth <= 1000) showCfg(false); };
showCfg(innerWidth >= 1280);
setText(SSL_SAMPLES[0].text, SSL_SAMPLES[0].name);

// Toolkit: configs from other tabs, certificates or profiles another tab asks for, and files from the Start page.
BUS.attach({ tool: 'ssl', kind: 'config', input: src, getText: () => src.value, samples: SSL_SAMPLES.map(s => s.text), accepts: t => /^(ltm profile (client|server)-ssl|sys file ssl-cert)\s/m.test(t), load: (t, n) => setText(t, n),
  focus: f => { const ok = f.id && (f.id.startsWith('cert:') ? S.certs.some(c => c.id === f.id) : S.profiles.some(p => p.id === f.id)); if (ok) show(f.id); else BUS.bar(`${f.label || 'That object'} is not in the config loaded here.`, [], 5000); } });

document.addEventListener('change', e => { if (e.target.id === 'renDays') { renDays = +e.target.value; renewals(); } });
document.addEventListener('click', e => {
  const t = e.target.closest('[data-copy],[data-save]'); if (!t || !S) return;
  const R = renewalPlan(S, { days: renDays, host: host() });
  if (t.dataset.copy) (navigator.clipboard ? navigator.clipboard.writeText(R[t.dataset.copy]) : Promise.reject()).then(() => toast('Copied.'), () => toast('Copy did not work here. Use Download.'));
  else save(t.dataset.file, R[t.dataset.save], 'text/x-shellscript');
});
