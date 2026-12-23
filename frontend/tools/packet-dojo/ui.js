/* ---------- Interface ---------- */
const STORE = 'packetdojo.log', { EXERCISES, LEVELS } = DOJO, today = () => DOJO.dayNo(new Date()), readLog = () => { try { return DOJO.cleanLog(JSON.parse(localStorage.getItem(STORE) || 'null')); } catch { return []; } };
let view = 'day', log = readLog(), G = null, asked = false, warned = false;   // G: the round being played, with where (day or prac)
const keep = () => { try { localStorage.setItem(STORE, JSON.stringify({ log: log.slice(-2000) })); } catch { if (!warned) toast('This browser does not keep the score.'); warned = true; } };
const cnt = (n, w) => `${n} ${n === 1 ? w : w + 's'}`, badge = lv => `<span class="lv l${lv}">${LEVELS[lv]}</span>`, last = id => { const l = log.filter(e => e.id === id); return l.length ? l[l.length - 1] : null; }, said = e => e ? `<span class="res ${e.ok ? 'y' : 'n'}">${e.ok ? `Right${e.found ? ', with the packet' : ''}: ${cnt(e.pts, 'point')}` : 'Not found'}</span>` : '';
const start = (id, where, seed) => { G = { P: DOJO.play(id, seed), where, day: today() }; view = where; render(); $(where).scrollTop = 0; $(where).focus(); };
const fresh = () => crypto.getRandomValues(new Uint32Array(1))[0];

function gameHtml() {
  const { P } = G, X = P.X, D = P.done, w = DOJO.worth(P), sel = P.row >= 0 ? P.rows[P.row] : null, conv = r => [r.src, r.dst].sort().join(' '), same = sel ? conv(sel) : '';
  const choices = P.choices.map((c, i) => `<label class="op${i === P.pick ? ' on' : ''}${D ? c.ok ? ' y' : i === P.pick ? ' x' : '' : ''}"><input type="radio" name="cause" value="${i}"${i === P.pick ? ' checked' : ''}${D ? ' disabled' : ''}><span>${D && (c.ok || i === P.pick) ? `<em>${c.ok ? 'The cause' : 'Your answer'}</em>` : ''}${esc(c.text)}${D && !c.ok ? `<small>${esc(c.why)}</small>` : ''}</span></label>`).join('');
  const left = G.where === 'day' ? DOJO.dailyDone(log, G.day).filter(e => !e).length : 0;
  return `<div class="game"><div class="q"><div class="bk"><button data-act="back">Back</button>${badge(X.lv)}<span class="dim">${esc(X.area)}</span></div><h2>${esc(X.title)}</h2><p>${esc(X.ask)}</p>${X.setup ? `<pre class="set" tabindex="0">${esc(X.setup)}</pre>` : ''}
  ${D ? `<div class="out ${D.ok ? 'y' : 'n'}" id="out" tabindex="-1"><p class="lead">${D.ok ? D.found ? 'Right, and that packet proves it' : 'Right cause, other packet' : 'Not this time'}</p><p class="dim">${D.pts} of ${cnt(D.max, 'point')}. The packets that show it are green.</p><p>${esc(X.why)}</p><p><b>Fix:</b> ${esc(X.fix)}</p><p class="dim">Do it on a real box: LabForge has the scenario "${esc(X.id)}".</p><div class="bk">${G.where === 'day' ? left ? '<button class="go" data-act="nextday">Next trace</button>' : '<button class="go" data-act="back">Done for today</button>' : '<button class="go" data-act="next">Next trace</button>'}</div></div>` : ''}
  <fieldset><legend>What is the cause?</legend>${choices}</fieldset>
  ${D ? '' : `${X.hints.slice(0, P.hints).map(h => `<p class="hint">${esc(h)}</p>`).join('')}<p class="step">${sel ? `Your packet: <b>${esc(sel.what)}</b> at ${sel.t.toFixed(4)} s` : 'Then click the packet in the trace that proves it.'}</p>${G.need ? `<p class="need" role="alert">${G.need === 'cause' ? 'Pick a cause first.' : 'One more step: click the packet in the trace that proves it.'}</p>` : ''}<div class="bk chk"><button class="go" data-act="check">Check</button>${P.hints < X.hints.length ? `<button data-act="hint">Hint</button>` : ''}<span class="dim">${w.cause + w.proof} points${P.hints < X.hints.length ? `, ${Math.round(w.full * 0.7 * 0.25)} less per hint` : ''}</span></div>`}</div>
  <div class="tr${G.need === 'packet' ? ' ask' : ''}" tabindex="0" aria-label="Trace"><table><thead><tr><th></th><th class="t">Seconds</th><th>From</th><th>To</th><th>Packet</th></tr></thead><tbody>${P.rows.map((r, i) => { const f = a => { const [n, x] = DOJO.host(P, a); return `<b>${esc(n)}</b><span class="a">${esc(x)}</span>`; }, on = i === P.row; return `<tr class="p${on ? ' on' : same && conv(r) === same ? ' same' : ''}${D && r.proof ? ' pf' : ''}${D && on && !r.proof ? ' miss' : ''}${r.rst ? ' rst' : ''}" data-row="${i}"><td><input type="radio" name="packet" value="${i}" aria-label="Packet ${i + 1}: ${esc(r.what)}"${on ? ' checked' : ''}></td><td class="t">${DOJO.clock(r.t)}</td><td>${f(r.src)}</td><td>${f(r.dst)}</td><td class="w">${esc(r.what)}</td></tr>${on && r.more ? `<tr class="on"><td class="mr" colspan="5"><pre>${esc(r.more)}</pre></td></tr>` : ''}`; }).join('')}</tbody></table></div></div>`;
}
function dayHtml() {
  if (G && G.where === 'day') return gameHtml(); const d = today(), ids = DOJO.daily(d), done = DOJO.dailyDone(log, d), n = done.filter(Boolean).length, S = DOJO.streak(log, d);
  return `<p class="lead">${n === 3 ? `Done for today: ${cnt(done.reduce((s, e) => s + e.pts, 0), 'point')}` : 'Find the cause in three traces'}</p><p class="dim">${n === 3 ? 'New ones come tomorrow. Practice goes on.' : 'Pick the cause, and the packet that proves it. Everybody gets the same three today.'}${S.now ? ` Streak: ${cnt(S.now, 'day')}.` : ''}</p><div class="cards">${ids.map((id, i) => { const X = DOJO.byId(id), e = done[i]; return `<div class="cd">${badge(X.lv)}<h2>${esc(X.title)}</h2><p>${esc(X.ask)}</p>${e ? `${said(e)}<button data-again="${id}">Look again</button>` : `<button class="go" data-daily="${id}">Start</button>`}</div>`; }).join('')}</div>`;
}
function pracHtml() {
  if (G && G.where === 'prac') return gameHtml(); const lv = DOJO.level(log);
  return `<p class="lead">Practice at your level: ${LEVELS[lv]}</p><p class="dim">Two right in a row take you up a level, a wrong one takes you down. Addresses and order change every time.</p><p style="margin-top:12px"><button class="go" data-act="next">Give me a trace</button></p>${[1, 2, 3].map(l => `<h2 class="sec">${LEVELS[l]}</h2><ul class="lst">${EXERCISES.filter(x => x.lv === l).map(x => `<li><div>${esc(x.title)}<small>${esc(x.area)}</small></div>${said(last(x.id))}<button data-play="${x.id}">Play</button></li>`).join('')}</ul>`).join('')}`;
}
function progHtml() {
  const S = DOJO.stats(log, today()); if (!S.n) return '<div class="lead">Nothing played yet</div><p class="dim">Your points, your streak and the areas to work on show up here. They stay in this browser.</p>';
  return `<div class="nums">${[[S.pts, 'points'], [`${S.solved}/${EXERCISES.length}`, 'causes found'], [`${Math.round(S.ok / S.n * 100)}%`, `right, of ${S.n} played`], [S.now, `${S.now === 1 ? 'day' : 'days'} in a row, best ${S.best}`], [LEVELS[S.level], 'level']].map(([a, b]) => `<div><b>${esc(a)}</b><span>${esc(b)}</span></div>`).join('')}</div><div class="tbl" tabindex="0"><table><tr><th>Area</th><th>Played</th><th>Right</th><th>With the packet</th></tr>${S.areas.map(a => `<tr><td>${esc(a.area)}</td><td>${a.n}</td><td>${a.ok}</td><td>${a.found}</td></tr>`).join('')}</table></div><p class="dim" style="margin:12px 0">The score stays in this browser.</p><button data-act="wipe">${asked ? 'Yes, delete my score' : 'Start over'}</button>`;
}
function render() {
  for (const b of $('views').children) { const on = b.dataset.v === view; b.setAttribute('aria-selected', on); b.tabIndex = on ? 0 : -1; $(`v_${b.dataset.v}`).hidden = !on; }
  const box = $(view), tr = box.querySelector('.tr'), top = tr ? tr.scrollTop : 0, el = document.activeElement, name = el && box.contains(el) && el.name ? `[name="${el.name}"][value="${el.value}"]` : '';
  box.innerHTML = view === 'day' ? dayHtml() : view === 'prac' ? pracHtml() : progHtml(); const now = box.querySelector('.tr'); if (now) now.scrollTop = top; if (name) box.querySelector(name)?.focus({ preventScroll: true });
  $('score').textContent = log.length ? cnt(log.reduce((s, e) => s + e.pts, 0), 'point') : ''; $('xPcap').disabled = !G; $('xPcap').title = G ? '' : 'Start a trace first';
}
const go = v => { view = v; asked = false; render(); };
const nextDay = () => { const d = today(), i = DOJO.dailyDone(log, d).findIndex(e => !e); if (i < 0) { G = null; render(); } else start(DOJO.daily(d)[i], 'day', `day${d}`); };
const ACT = {
  back() { G = null; render(); $(view).scrollTop = 0; $(view).focus(); }, hint() { G.P.hints = Math.min(G.P.hints + 1, G.P.X.hints.length); render(); }, next() { start(DOJO.next(log), 'prac', fresh()); }, nextday: nextDay,
  check() { const P = G.P; if (P.done) return;
    if (P.pick < 0 || P.row < 0) { G.need = P.pick < 0 ? 'cause' : 'packet'; render(); const el = $(view).querySelector(P.pick < 0 ? '[name=cause]' : '.tr'); el.focus({ preventScroll: true }); el.scrollIntoView({ block: 'nearest' }); return; }
    if (!DOJO.answer(P)) return; const other = readLog(); if (other.length > log.length) log = other; const e = { id: P.X.id, day: G.day, daily: G.where === 'day', ok: P.done.ok, found: P.done.found, pts: P.done.pts }; if (!(e.daily && log.some(x => x.daily && x.day === e.day && x.id === e.id))) { log.push(e); keep(); } render(); const T = $(view).querySelector('.tr'), pf = T.querySelector('tr.pf'); if (!P.done.found && pf) T.scrollTop = Math.max(0, pf.offsetTop - 80); $('out').focus(); $('out').scrollIntoView({ block: 'nearest' }); },
  wipe() { if (!asked) { asked = true; render(); $('prog').querySelector('[data-act]').focus(); return; } asked = false; log = []; keep(); render(); $('prog').focus(); },
};
$('stage').addEventListener('click', e => {
  const b = e.target.closest('button'); if (b) { const d = b.dataset; if (d.act) ACT[d.act](); else if (d.daily) start(d.daily, 'day', `day${today()}`); else if (d.again) start(d.again, 'prac', `day${today()}`); else if (d.play) start(d.play, 'prac', fresh()); return; }
  const r = e.target.closest('tr[data-row]'); if (r && G && e.target.tagName !== 'INPUT') { G.P.row = +r.dataset.row; G.need = ''; render(); }
});
$('stage').addEventListener('change', e => { if (!G) return; if (e.target.name === 'cause' && !G.P.done) G.P.pick = +e.target.value; else if (e.target.name === 'packet') G.P.row = +e.target.value; else return; G.need = ''; render(); });
$('views').onclick = e => { const b = e.target.closest('[data-v]'); if (b) go(b.dataset.v); };
$('views').onkeydown = e => { if (!/^Arrow(Left|Right)$/.test(e.key)) return; const l = ['day', 'prac', 'prog']; go(l[(l.indexOf(view) + (e.key === 'ArrowRight' ? 1 : 2)) % 3]); $(`t_${view}`).focus(); };
$('xPcap').onclick = () => G && save(`${G.where === 'day' ? DOJO.dayText(G.day) : 'trace'}-${G.P.X.lv}.pcap`, G.P.bytes(), 'application/vnd.tcpdump.pcap'); $('xMd').onclick = () => save('packetdojo.md', DOJO.markdown(log, today()), 'text/markdown');
addEventListener('storage', e => { if (e.key === STORE && !(G && !G.P.done)) { log = readLog(); render(); } });
document.addEventListener('visibilitychange', () => { if (!document.hidden && !G) render(); });
BUS.attach({ tool: 'dojo', kind: 'none', input: null, getText: () => '', samples: [], accepts: () => false, load() {} });
render();
