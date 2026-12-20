/* ---------- 4. Interface ---------- */
let pcap = null, logs = [], snaps = [], conn = 0, view = 'map', reel = null, player = null, aheadSet = false, sample = false, shareNow = null, shareKey = '';
const D = () => ({ pcap: pcap && pcap.P, logs, snaps, ahead: aheadOf() }), hms = s => `${s < 0 ? '-' : ''}${Math.floor(Math.abs(s) / 3600)}:${String(Math.floor(Math.abs(s) / 60) % 60).padStart(2, '0')}:${String(Math.round(Math.abs(s) % 60)).padStart(2, '0')}`;
function aheadOf() { const m = /^\s*([+-]?)(\d{1,2})(?::(\d{2}))?(?::(\d{2}(?:\.\d+)?))?\s*$/.exec($('ahead').value); $('ahead').setAttribute('aria-invalid', !m); return m ? (m[1] === '-' ? -1 : 1) * (+m[2] * 3600 + +(m[3] || 0) * 60 + +(m[4] || 0)) : 0; }
const yearOf = () => pcap ? new Date(pcap.P.C.s0 * 1000).getUTCFullYear() : undefined;
const empty = () => `<div class="mt"><h2>Replay an incident, frame by frame</h2><p>Open a packet capture, the logs and the configs from around that time, in any combination. One playhead then shows the packets, the log lines, the config in force at that moment, and the config line behind each decision.</p><p>A capture from a BIG-IP tells the most when taken with <code>tcpdump -nni 0.0:nnnp -s0 -w trouble.pcap</code>.</p><p>Nothing you load leaves this page.</p></div>`;
function lists() {
  $('files').innerHTML = [pcap && `<li><div class="row"><span class="tag">Capture</span><span class="nm" title="${esc(pcap.name)}">${esc(pcap.name)}</span><button class="link" data-rm="p" aria-label="Remove ${esc(pcap.name)}">Remove</button></div></li>`, ...logs.map((l, i) => `<li><div class="row"><span class="tag">Log</span><span class="nm" title="${esc(l.name)}">${esc(l.name)}</span><button class="link" data-rm="l${i}" aria-label="Remove ${esc(l.name)}">Remove</button></div></li>`),
    ...snaps.map((s, i) => `<li><div class="row"><span class="tag">Config</span><span class="nm" title="${esc(s.name)}">${esc(s.name)}</span><button class="link" data-rm="c${i}" aria-label="Remove ${esc(s.name)}">Remove</button></div><label>Saved at (UTC) <input type="datetime-local" step="1" data-date="${i}" value="${s.t === null ? '' : new Date(s.t * 1000).toISOString().slice(0, 19)}"></label></li>`)].filter(Boolean).join('') || '<li class="dim">Nothing is open yet.</li>';
  $('clockBox').hidden = !logs.length; const P = pcap && pcap.P, q = $('cq').value.trim().toLowerCase(); if (!P) { $('moments').innerHTML = logs.length ? '<li class="dim">The logs are replayed as a whole. Add a capture to follow one connection.</li>' : ''; return; }
  const M = moments(P), found = q ? P.list.filter(c => c.side !== 'server' && `${c.cip}:${c.cport} ${c.sip}:${c.sport} ${c.vip} ${PCAP.STATE[c.state]} ${PCAP.what(c)}`.toLowerCase().includes(q)).slice(0, 60).map(c => ({ id: c.id, sev: c.state === 'closed' ? '' : 'info', text: `${PCAP.STATE[c.state]}: ${PCAP.what(c) || `${c.sip}:${c.sport}`}` })) : M;
  $('moments').innerHTML = found.map(m => { const c = P.list.find(x => x.id === m.id); return `<li><button data-conn="${m.id}" aria-current="${m.id === conn}"><span class="dot ${m.sev}"></span><b>${esc(m.text)}<small>${esc(c.cip)}:${c.cport}, at ${c.start.toFixed(1)} s</small></b></button></li>`; }).join('') || `<li class="dim">${q ? 'No connection matches.' : 'No connection looks wrong. Search for one to replay it.'}</li>`;
}
function build() {
  if (player) player.stop(); player = null; shareNow = null; reel = null; const d = D(); if (d.pcap && !d.pcap.list.some(c => c.id === conn)) { const m = moments(d.pcap); conn = m.length ? m[0].id : (d.pcap.list.find(c => c.side !== 'server') || { id: 0 }).id; }
  lists(); if (d.pcap || logs.length) try { reel = buildReel(d, { conn: d.pcap ? conn : undefined, around: +$('around').value }); } catch (e) { console.error(e); toast('These files could not be replayed together.'); }
  $('stat').innerHTML = '<p class="dim">Nothing you load leaves this page.</p>'; $('map').innerHTML = ''; if (!reel) $('map').innerHTML = empty(); else { const el = document.createElement('div'); $('map').append(el); player = REPLAY.mount(el, reel); } render();
}
function lineUp(say) {
  const g = pcap && logs.length ? suggestClock(pcap.P, logs, { year: yearOf() }) : null, zoneless = logs.length && readLogs(logs, { year: yearOf() }).events.some(e => !e.fixed);
  if (g) { $('ahead').value = hms(g.ahead); $('clockSay').textContent = `Lined up by ${g.n} log ${g.n === 1 ? 'line that names' : 'lines that name'} a connection in the capture.`; } else $('clockSay').textContent = !zoneless && logs.length ? 'These lines have their own time zone, so this is not needed.' : say ? 'No log line names a client port that is in the capture. Set the difference by hand, for example 1:00:00.' : 'Not lined up yet: check the time zone of the log.'; aheadSet = !!g;
}
function shareView() {
  const P = $('tbl'); if (!reel) { P.innerHTML = empty(); return; }
  if (!P.querySelector('.shr')) P.innerHTML = `<div class="shr"><div><h2>A file that plays this incident</h2><p class="dim">One .html file for a ticket or a support case. It opens in any browser and loads nothing from a network. It holds only this replay: its packets' headers, the log lines shown and the config objects involved. Request bodies, cookies and query strings are never in it.</p></div>
    <label>Title <input type="text" id="sTitle" maxlength="160" placeholder="Payments down for ten seconds"></label><label>Note for the reader <textarea id="sNote" rows="2" maxlength="1000"></textarea></label>
    <div class="fl2"><label class="ck0"><input type="checkbox" id="sClean" checked> Replace names, addresses, paths and secrets</label><label class="ck0"><input type="checkbox" id="sDate"> Keep the real date and time</label></div><label id="sWordsL">Also replace these words (company, product, people), separated by commas <input type="text" id="sWords" autocomplete="off" spellcheck="false"></label>
    <div class="row"><button id="sSave" class="btn">Save the replay file</button><span class="dim" id="sCount"></span></div><div id="sLeft"></div><details class="dv" id="sAll"><summary>Read everything that will be in the file</summary><pre tabindex="0" id="sText"></pre></details></div>`; refresh();
}
function shared() {
  const clean = $('sClean').checked, words = $('sWords').value.split(',').map(x => x.trim()).filter(x => x.length > 1), o = { title: $('sTitle').value.trim(), note: $('sNote').value.trim(), date: $('sDate').checked, words }; if (!shareKey) shareKey = [...crypto.getRandomValues(new Uint8Array(16))].map(x => x.toString(16)).join('');
  if (clean) return { ...anonymize(reel, D(), { ...o, key: shareKey }), clean }; const R = structuredClone(reel); if (o.title) R.title = o.title; if (o.note) R.notes.unshift(o.note); if (!o.date) R.epoch = 0; return { reel: R, left: [], clean };
}
let sdeb; function refresh() {
  if (!reel || !$('sClean')) return; const A = shareNow = shared(), r = A.replaced; $('sWordsL').hidden = !A.clean; const num = (n, a, b) => n ? `${n} ${n === 1 ? a : b}` : '';
  $('sCount').textContent = A.clean ? `Replaced: ${[num(r.addresses, 'address', 'addresses'), num(r.names, 'object name', 'object names'), num(r.domains, 'domain', 'domains'), num(r.boxes, 'box', 'boxes'), num(r.people, 'person', 'people'), num(r.paths, 'path word', 'path words'), num(r.words, 'word of yours', 'words of yours')].filter(Boolean).join(', ') || 'nothing'}.` : 'Nothing is replaced.';
  $('sLeft').innerHTML = !A.clean ? '<p class="note">The file will hold real names, addresses and log lines.</p>' : A.left.length ? `<p class="note">Look at these before you share the file:</p><ul class="iss" style="margin-top:8px">${A.left.slice(0, 30).map(x => `<li class="warn"><p class="t">${esc(x.title)}</p><p class="mono">${esc(x.text)}</p></li>`).join('')}</ul>` : '<p class="dim">No replaced name is left over. Free text in log lines and iRule comments can still say things no pattern catches, so read it through once.</p>';
  const all = []; reelStrings(structuredClone(A.reel), s => { if (s.trim()) all.push(s); return s; }); $('sText').textContent = [...new Set(all)].join('\n');
}
function render() { for (const b of $('views').children) b.setAttribute('aria-selected', b.dataset.v === view); $('vMap').hidden = view !== 'map'; $('vTbl').hidden = view !== 'tbl'; if (view !== 'map' && player) player.stop(); if (view === 'tbl') { shareView(); if (!shareNow) refresh(); } }
const unsample = () => { if (sample) { pcap = null; logs = []; snaps = []; sample = false; conn = 0; } for (const x of $('samples').children) x.setAttribute('aria-pressed', false); };
function addText(name, t) {
  t = t.replace(/\r\n?/g, '\n').replace(/^\uFEFF/, ''); if (/^(ltm|net|gtm|security|sys) [^\n]*\{/m.test(t)) { const d = DRIFT.snapshotDate(t, name); snaps.push({ name, text: t, t: Number.isFinite(d.t) ? d.t / 1000 : null }); return true; }
  if (LOG.parseLogs(t.slice(0, 200000)).events.length) { logs.push({ name, text: t }); return true; } return false;
}
function addCapture(name, u) { const P = PCAP.readPcap(u); if (!P.list.length) throw new Error('There are no TCP or UDP packets in this capture.'); pcap = { name, P }; conn = 0; }
async function take(fs) {
  unsample(); let any = false;
  for (const f of fs) {
    if (/\.(ucs|qkview|tgz|zip|tar)$/i.test(f.name)) { toast(BUS.embedded ? `${f.name} is an archive. Drop it on the Start page and choose "Incident replay".` : `${f.name} is an archive. Extract the files first.`); continue; } if (f.size > 1 << 30) { toast(`${f.name} is larger than 1 GB, too big to read here.`); continue; }
    try { let u = new Uint8Array(await f.arrayBuffer()); if (u[0] === 0x1f && u[1] === 0x8b) u = new Uint8Array(await new Response(new Blob([u]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer());
      const m = u.length > 4 ? (u[0] << 24 | u[1] << 16 | u[2] << 8 | u[3]) >>> 0 : 0; if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a].includes(m)) { addCapture(f.name, u); any = true; } else if (!u.subarray(0, 4000).includes(0) && addText(f.name, new TextDecoder().decode(u))) any = true; else toast(`${f.name} is not a capture, a BIG-IP log or a config.`); } catch (e) { toast(`${f.name}: ${e.message}`); }
  }
  if (any) lineUp(); build();
}
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) { view = b.dataset.v; render(); } };
$('file').onchange = e => { take([...e.target.files]); e.target.value = ''; }; PAGE.onDrop(take);
$('clear').onclick = () => { unsample(); pcap = null; logs = []; snaps = []; conn = 0; $('ahead').value = '0:00:00'; $('tbl').innerHTML = ''; build(); };
let deb; $('ahead').oninput = () => { clearTimeout(deb); deb = setTimeout(() => { $('clockSay').textContent = aheadOf() || /^0/.test($('ahead').value) ? 'Set by hand.' : 'Write it as hours:minutes:seconds.'; build(); }, 500); }; $('lineUp').onclick = () => { lineUp(true); build(); }; $('around').onchange = build; $('cq').oninput = lists;
document.addEventListener('click', e => {
  const t = e.target.closest('[data-rm],[data-conn],#sSave'); if (!t) return; if (t.id === 'sSave') { saveFile(); return; }
  if (t.dataset.conn) { conn = +t.dataset.conn; view = 'map'; build(); const b = $('moments').querySelector(`[data-conn="${conn}"]`); if (b) b.focus(); if (innerWidth <= 1000) PAGE.showCfg(false); return; } const k = t.dataset.rm, i = +k.slice(1); if (k === 'p') { pcap = null; conn = 0; } else (k[0] === 'l' ? logs : snaps).splice(i, 1); sample = false; build();
});
document.addEventListener('change', e => { const i = e.target.dataset && e.target.dataset.date; if (i !== undefined) { const v = Date.parse(e.target.value + (e.target.value.length === 16 ? ':00Z' : 'Z')); snaps[+i].t = Number.isFinite(v) ? v / 1000 : null; build(); } if (/^s(Clean|Date)$/.test(e.target.id)) refresh(); });
document.addEventListener('input', e => { if (/^s(Title|Note|Words)$/.test(e.target.id)) { clearTimeout(sdeb); sdeb = setTimeout(refresh, 400); } });
const ready = () => reel ? true : (toast('Open a capture or a log first.'), PAGE.closeMenu(), false);
function saveFile() { if (!ready()) return; if (view !== 'tbl') { view = 'tbl'; render(); PAGE.closeMenu(); toast('Check what is in the file, then save it.'); $('sSave').focus(); return; } clearTimeout(sdeb); refresh(); const A = shareNow; save('incident-replay.html', replayHtml(A.reel, PLAYER_JS, PLAYER_CSS, A.clean), 'text/html'); }
$('xHtml').onclick = saveFile;
$('xMd').onclick = () => { if (!ready()) return; const c = s => s.replace(/[<>]/g, x => x === '<' ? '&lt;' : '&gt;'), at = f => reel.epoch ? new Date((reel.epoch + f.t) * 1000).toISOString().slice(11, 23) : f.t.toFixed(3); save('incident.md', `# ${c(reel.title)}\n\n${c(reel.summary)}\n\nTimes are in UTC.\n\n${reel.frames.map((f, i) => { const d = reel.dec.filter(x => x.f === i); return d.length || f.bad || f.lane === 'config' ? `- **${at(f)}** ${c(f.title)}${f.lane !== 'packet' && f.detail ? `: \`${f.detail.replace(/`/g, "'").slice(0, 300)}\`` : ''}\n${d.map(x => `  - ${c(x.text)} (${HOWS[x.how]})\n`).join('')}` : ''; }).join('')}`, 'text/markdown'); };
$('samples').innerHTML = REPLAY_SAMPLES.map(s => `<button data-s="${esc(s.name)}"><span>${esc(s.name)}</span><small>Sample: ${esc(s.note)}</small></button>`).join('');
$('samples').onclick = e => { const b = e.target.closest('button'); if (!b) return; const s = REPLAY_SAMPLES.find(x => x.name === b.dataset.s); unsample(); pcap = null; addCapture(s.pcap.name, s.pcap.make()); logs = s.logs.map(x => ({ ...x })); snaps = s.snaps.map(x => ({ ...x })); sample = true; b.setAttribute('aria-pressed', true); lineUp(); build(); if (innerWidth <= 1000) PAGE.showCfg(false); };
$('samples').children[0].click();
const PRE = 'data:application/vnd.tcpdump.pcap;base64,';
function give(fs) { unsample(); for (const f of fs) try { if (f.text.startsWith(PRE)) { const s = atob(f.text.slice(PRE.length)), u = new Uint8Array(s.length); for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i); addCapture(f.name, u); } else addText(f.name, f.text); } catch (e) { toast(`${f.name}: ${e.message}`); } lineUp(); view = 'map'; build(); }
BUS.attach({ tool: 'replay', kind: 'incident', input: $('src'), getText: () => '', samples: [], accepts: () => false, load: (t, n) => give([{ text: t, name: n }]), loadPair: fs => { pcap = null; logs = []; snaps = []; give(fs); }, pairNote: fs => `${rplural(fs.length, 'file')} loaded for the replay.` });
