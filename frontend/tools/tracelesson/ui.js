/* ================= 7. State and small helpers ================= */
const $ = id => document.getElementById(id), esc = s => String(s ?? '').replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const EMBEDDED = (() => { const e = $('tl-lesson'); if (!e) return null; try { return JSON.parse(e.textContent); } catch { return { broken: true }; } })();
const state = { orig: null, view: null, scrub: false, mode: EMBEDDED ? 'class' : 'studio', k: 0, playing: false, speed: 1, run: 0, itab: 'layers', stab: 'insp', prog: {}, quiz: null, resume: false, finds: [], geo: null, gs: [], done: false, samples: new Map() };
const REDUCED = matchMedia('(prefers-reduced-motion: reduce)');
// The icons the page uses are built in; when the Lucide library has loaded, it draws them.
function icons(root = document) {
  if (window.lucide && window.lucide.createIcons) { try { window.lucide.createIcons({ root }); } catch { /* the built-in icons below take over */ } }
  for (const i of root.querySelectorAll('i[data-lucide]')) { const n = ICONS[i.dataset.lucide]; if (!n) continue; const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: `lucide ${i.className}` })) s.setAttribute(k, v); for (const [tag, at] of n) { const e = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const [k, v] of Object.entries(at)) e.setAttribute(k, v); s.append(e); } i.replaceWith(s); }
}
let toastT = 0; function toast(m) { const t = $('toast'); t.textContent = m; t.hidden = false; const open = document.querySelector('dialog[open]'); (open || document.body).append(t); clearTimeout(toastT); toastT = setTimeout(() => { t.hidden = true; }, 3600); }
function download(name, text, type) { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); }
const slug = s => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 60) || 'lesson';
const steps = () => state.view.steps, N = () => state.view.steps.length, cur = () => state.view.steps[state.k], quizzes = () => state.view.quizzes.filter(q => q.enabled), inClass = () => state.mode === 'class';
const pname = i => state.view.participants[i]?.name ?? '?';

/* ================= 8. Building lessons ================= */
function lessonFromSample(s) { const L = parseTrace(s.text, s.title); Object.assign(L, { id: s.id, title: s.title, intro: s.intro, notes: { ...s.notes } }); L.quizzes = generateQuizzes(L); return L; }
function lessonFromInput(input, name) { const L = parseTrace(input, name); L.id = 'custom'; L.quizzes = generateQuizzes(L); return L; }
function setLesson(L) {
  stop(); state.orig = L; state.k = 0; state.prog = {}; state.quiz = null; state.done = false; $('badge').hidden = true;
  if (!state.samples.has(L.id) && L.id !== 'custom') state.samples.set(L.id, L); refreshView(); renderAll(); $('diagWrap').scrollTo({ top: 0 });
}
function refreshView() { if (state.scrub) { const r = anonymizeTrace(state.orig); state.view = r.lesson; state.scrubbed = r; } else { state.view = state.orig; state.scrubbed = null; } state.finds = detectAnomalies(state.view); }
function fillSamples() { const s = $('sample'), custom = state.orig && state.orig.id === 'custom'; s.innerHTML = `${custom ? `<option value="custom">${esc(state.orig.title)}</option>` : ''}<optgroup label="Sample lessons">${SAMPLE_TRACES.map(x => `<option value="${x.id}">${esc(x.title)}</option>`).join('')}</optgroup>`; s.value = state.orig ? state.orig.id : SAMPLE_TRACES[0].id; }

/* ================= 9. renderSequenceDiagram() ================= */
const ROW = 46, TOP = 10, GUT = 112, CH = 6.3;
const cut = (s, n) => s.length > n ? `${s.slice(0, Math.max(1, n - 1))}…` : s;
function renderSequenceDiagram() {
  const L = state.view, P = L.participants, wrap = $('diagWrap'), W = Math.max(wrap.clientWidth - 4, 420), col = Math.max(P.length > 3 ? 172 : 200, (W - GUT - 16) / Math.max(P.length, 1)), w = Math.ceil(GUT + col * P.length + 16), h = TOP + L.steps.length * ROW + 28, X = i => GUT + col * (i + 0.5);
  state.geo = { X, w, h, col };
  $('diagHead').style.width = `${w}px`; $('diagHead').innerHTML = P.map((p, i) => `<div class="tl-part" style="left:${X(i)}px" title="${esc(p.addr)}"><b>${esc(p.name)}</b><span>${esc(p.addr)}</span></div>`).join('');
  const C = { ok: '#38bdf8', warn: '#f59e0b', error: '#fb7185' }, marks = Object.entries(C).map(([k, c]) => `<marker id="ah-${k}" viewBox="0 0 10 10" refX="9" refY="5" markerUnits="userSpaceOnUse" markerWidth="11" markerHeight="11" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${c}"/></marker>`).join('');
  const rows = L.steps.map((s, i) => {
    const y = TOP + i * ROW + 30, x1 = X(s.from), x2 = X(s.to), self = s.from === s.to, dir = x2 >= x1 ? 1 : -1, prev = L.steps[i - 1], dt = prev ? s.t - prev.t : 0, slow = L.timed && dt > 200;
    const badge = cut(s.proto, 12), bw = badge.length * 6.4 + 10, span = self ? Math.max(col - 30, 120) : Math.abs(x2 - x1), room = Math.max(14, Math.floor((span - bw - 18) / CH)), text = cut(s.summary, room), tw = bw + 6 + text.length * CH;
    let bx = self ? x1 + 34 : (x1 + x2) / 2 - tw / 2; bx = Math.max(GUT + 2, Math.min(bx, w - tw - 4));
    const line = self ? `<path class="ln" d="M${x1} ${y - 7} h28 v14 h-24" marker-end="url(#ah-${s.status})"/><line class="hit" x1="${x1}" y1="${y}" x2="${x1 + 30}" y2="${y}"/>` : `<line class="hit" x1="${x1}" y1="${y}" x2="${x2}" y2="${y}"/><line class="ln" x1="${x1}" y1="${y}" x2="${x2 - dir * 2}" y2="${y}" marker-end="url(#ah-${s.status})"/>`;
    const note = L.notes[s.n] ? `<circle class="note" cx="${self ? x1 + 30 : x2 - dir * 16}" cy="${y + 9}" r="5" aria-hidden="true"/>` : '';
    return `<g class="tl-step s-${s.status}" data-n="${s.n}" role="button" tabindex="-1"><rect class="band" x="0" y="${TOP + i * ROW}" width="${w}" height="${ROW}"/><text class="gut n" x="12" y="${y - 3}">#${s.n}</text><text class="gut d${slow ? ' slow' : ''}" x="12" y="${y + 11}">${L.timed ? esc(fmtD(dt)) : ''}</text>${line}<g class="lbl"><rect class="badge" x="${bx}" y="${y - 21}" width="${bw}" height="15" rx="3"/><text class="bt" x="${bx + 5}" y="${y - 10}">${esc(badge)}</text><text class="sm" x="${bx + bw + 6}" y="${y - 9}">${esc(text)}</text></g>${note}<title>${esc(`Step ${s.n}: ${pname(s.from)} to ${pname(s.to)}, ${s.proto}, ${s.summary}${s.status === 'error' ? ', error' : s.status === 'warn' ? ', warning' : ''}`)}</title></g>`;
  }).join('');
  $('diag').innerHTML = `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" xmlns="http://www.w3.org/2000/svg"><defs>${marks}</defs>${P.map((p, i) => `<line class="tl-life" x1="${X(i)}" y1="0" x2="${X(i)}" y2="${h}"/>`).join('')}${rows}<circle id="tlDot" class="tl-dot" r="6" cx="-20" cy="-20" visibility="hidden"/></svg>`;
  state.gs = [...$('diag').querySelectorAll('.tl-step')]; paintSteps();
}
// Classes only: which step is now, which are still ahead (hidden from learners).
function paintSteps() {
  const k = state.k, cls = inClass(); state.gs.forEach((g, i) => { g.classList.toggle('is-now', i === k); g.classList.toggle('is-future', cls && i > k); g.setAttribute('tabindex', i === k ? '0' : '-1'); g.setAttribute('aria-current', i === k ? 'step' : 'false'); if (cls && i > k) g.setAttribute('aria-hidden', 'true'); else g.removeAttribute('aria-hidden'); });
  $('diag').classList.toggle('tl-picking', !!(state.quiz && state.quiz.phase === 'a'));
}
function scrollToStep(i, smooth = true) { const wrap = $('diagWrap'), y = TOP + i * ROW, top = wrap.scrollTop + 56, bottom = wrap.scrollTop + wrap.clientHeight - 20; if (y < top || y + ROW > bottom) wrap.scrollTo({ top: Math.max(0, y - wrap.clientHeight / 2 + ROW), behavior: smooth && !REDUCED.matches ? 'smooth' : 'auto' }); }

/* ---- Playback: a dot travels each arrow, and the pause before it follows the real gap ---- */
const alive = run => run === state.run && state.playing;
const wait = (ms, run) => new Promise(r => { const t = setTimeout(r, ms); const chk = setInterval(() => { if (!alive(run)) { clearTimeout(t); clearInterval(chk); r(); } }, 50); setTimeout(() => clearInterval(chk), ms + 60); });
function fly(i, ms, run) {
  const s = steps()[i], dot = $('tlDot'); if (!dot || REDUCED.matches || ms < 30) return Promise.resolve(); const { X } = state.geo, y = TOP + i * ROW + 30, x1 = X(s.from), x2 = s.from === s.to ? x1 + 28 : X(s.to);
  scrollToStep(i); dot.setAttribute('visibility', 'visible'); const t0 = performance.now();
  return new Promise(r => { const f = now => { if (!alive(run)) { dot.setAttribute('visibility', 'hidden'); r(); return; } const p = Math.min(1, (now - t0) / ms), e = p < 0.5 ? 2 * p * p : 1 - (-2 * p + 2) ** 2 / 2; dot.setAttribute('cx', x1 + (x2 - x1) * e); dot.setAttribute('cy', y); if (p < 1) requestAnimationFrame(f); else { dot.setAttribute('visibility', 'hidden'); r(); } }; requestAnimationFrame(f); });
}
async function play() {
  if (state.playing) { stop(); return; } if (inClass() && pendingHere()) { showQuiz(); return; }
  if (state.k >= N() - 1) go(0, false); state.playing = true; const run = ++state.run; renderControls();
  while (alive(run) && state.k < N() - 1) {
    const a = steps()[state.k], b = steps()[state.k + 1], gap = state.view.timed ? Math.min(900, 120 + Math.log10(1 + Math.max(0, b.t - a.t)) * 230) : 260;
    await wait(gap / state.speed, run); if (!alive(run)) break;
    await fly(state.k + 1, 620 / state.speed, run); if (!alive(run)) break;
    go(state.k + 1, true);
    if (inClass() && state.view.notes[cur().n]) await wait(2200 / state.speed, run);   // time to read the note
  }
  if (run === state.run) { state.playing = false; renderControls(); }
}
function stop() { if (state.playing) { state.playing = false; state.run++; } const d = $('tlDot'); if (d) d.setAttribute('visibility', 'hidden'); renderControls(); }
const pendingHere = () => { const n = steps()[state.k]?.n; return quizzes().find(q => q.at === n && !(state.prog[q.id] && state.prog[q.id].done)); };
function go(i, playing = false) {
  i = Math.max(0, Math.min(N() - 1, i));
  // A learner cannot pass a checkpoint that is still open: going forward stops at the first one.
  if (inClass() && i > state.k) { if (pendingHere()) { showQuiz(); return; } const from = steps()[state.k].n, to = steps()[i].n, block = quizzes().filter(q => q.at > from && q.at <= to && !(state.prog[q.id] && state.prog[q.id].done)).sort((a, b) => a.at - b.at)[0]; if (block) i = steps().findIndex(s => s.n === block.at); }
  state.k = i; paintSteps(); scrollToStep(i, !playing); renderSide(); renderControls();
  if (inClass()) { const q = pendingHere(); if (q) { if (state.playing) { state.resume = true; stop(); } showQuiz(); } else if (i === N() - 1) finishCheck(); }
}
function renderControls() {
  if (!state.view) return; const p = $('play'); p.innerHTML = `<i data-lucide="${state.playing ? 'pause' : 'play'}"></i>`; p.setAttribute('aria-label', state.playing ? 'Pause' : 'Play'); p.title = state.playing ? 'Pause (space)' : 'Play (space)'; icons(p);
  $('prev').disabled = state.k <= 0; $('next').disabled = state.k >= N() - 1; const r = $('range'); r.max = N(); r.value = state.k + 1; r.setAttribute('aria-valuetext', `Step ${state.k + 1} of ${N()}`);
  const s = cur(); $('pos').textContent = `${state.k + 1} / ${N()}${state.view.timed ? `  ${fmtD(s.t)}` : ''}`;
  for (const b of document.querySelectorAll('.tl-speed')) b.setAttribute('aria-pressed', String(+b.dataset.speed === state.speed));
}

/* ================= 10. Inspector ================= */
const ORDER = ['Network / IP', 'Transport / TCP', 'Transport / UDP', 'Application / TLS', 'Application / TLS: server certificate', 'Application / HTTP', 'Application / DNS'];
const val = v => Array.isArray(v) ? v.join(', ') : v && typeof v === 'object' ? JSON.stringify(v) : String(v);
const kv = o => `<dl class="tl-kv">${Object.entries(o).filter(([, v]) => v !== '' && v !== undefined && v !== null).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(val(v))}</dd>`).join('')}</dl>`;
function stepFinds(n) { return state.finds.filter(a => a.shows === n || a.origin === n); }
function renderInspector() {
  const L = state.view, s = cur(), i = state.k, prev = L.steps[i - 1], leg = L.steps.slice(0, i).reverse().find(p => p.from === s.from && p.to === s.to || p.from === s.to && p.to === s.from);
  $('stepHead').innerHTML = `<div class="flex items-center gap-2 flex-wrap"><span class="text-slate-400">Step ${s.n} of ${L.steps.length}</span><span class="tl-chip ${s.status === 'ok' ? '' : s.status}">${esc(s.proto)}</span>${s.flags.filter(f => !/^(DATA)$/.test(f)).slice(0, 4).map(f => `<span class="tl-chip">${esc(f)}</span>`).join('')}</div><p class="mt-1 text-white font-medium">${esc(pname(s.from))} <span class="text-slate-400">→</span> ${esc(pname(s.to))}</p><p class="mt-1 font-mono text-[12px] text-slate-200 break-words">${esc(s.summary)}</p>`;
  const f = stepFinds(s.n); $('stepFind').innerHTML = (inClass() ? [] : f).map(a => `<p class="tl-fb ${a.sev === 'error' ? 'bad' : 'info'} flex gap-2"><i data-lucide="${a.sev === 'error' ? 'circle-alert' : 'triangle-alert'}"></i><span>${a.shows === s.n ? '' : `Starts here: `}${esc(a.title)}${a.origin !== a.shows && a.shows === s.n ? ` <span class="opacity-80">(starts at step ${a.origin})</span>` : ''}</span></p>`).join('');
  const frame = { Number: s.n, 'Since the start': L.timed ? fmtD(s.t) : 'not timed', 'Since the last step': L.timed && prev ? fmtD(s.t - prev.t) : '', 'Since the last on this connection': L.timed && leg ? fmtD(s.t - leg.t) : '', 'Absolute time': L.epoch ? new Date(L.epoch + s.t).toISOString().replace('T', ' ').replace('Z', ' UTC') : '', Length: s.len ? `${s.len} bytes` : '', From: `${pname(s.from)}  ${s.src}`, To: `${pname(s.to)}  ${s.dst}` };
  const keys = Object.keys(s.layers).sort((a, b) => (ORDER.indexOf(a) + 1 || 99) - (ORDER.indexOf(b) + 1 || 99));
  $('layers').innerHTML = `<details class="tl-layer" open><summary>Frame / Timing</summary>${kv(frame)}</details>${keys.map(k => `<details class="tl-layer"${/^Application/.test(k) || keys.length < 3 ? ' open' : ''}><summary>${esc(k)}</summary>${kv(s.layers[k])}</details>`).join('')}`;
  const b = bytesOf(s); $('hex').innerHTML = b ? `${s.raw ? '' : '<p class="text-slate-400 mb-2">This trace has the text of the message, not the packet. These are the bytes of that text.</p>'}<div class="tl-hex" aria-label="Bytes, 16 to a row">${hexdump(b.slice(0, 8192)).map(r => `<div class="r"><span class="o">${r.off}</span><span class="h">${r.hex.join(' ')}</span><span class="a">${esc(r.text)}</span></div>`).join('')}</div>${b.length > 8192 ? `<p class="text-slate-400 mt-1">First 8,192 of ${b.length.toLocaleString('en')} bytes.</p>` : ''}` : `<p class="text-slate-400">${s.rawRemoved ? 'The privacy scrub removed the bytes: they still hold the real addresses and names. The decoded layers are scrubbed.' : 'This trace has no bytes for this step. tshark adds them with -x.'}</p>`;
  $('layers').hidden = state.itab !== 'layers'; $('hex').hidden = state.itab !== 'hex'; $('iLayers').setAttribute('aria-selected', String(state.itab === 'layers')); $('iHex').setAttribute('aria-selected', String(state.itab === 'hex'));
  const note = L.notes[s.n]; $('noteCall').hidden = !(inClass() && note); if (note && inClass()) $('noteCall').innerHTML = `<div class="tl-callout tl-in"><i data-lucide="sticky-note"></i><div><p class="text-[11px] uppercase tracking-wider text-amber-400 font-semibold">Instructor note</p><p>${esc(note)}</p></div></div>`;
  $('noteEdit').hidden = inClass(); if (!inClass()) { $('noteLabel').textContent = `Instructor note for step ${s.n}${state.scrub ? ' (learners see it scrubbed)' : ''}`; if (document.activeElement !== $('noteText')) $('noteText').value = state.orig.notes[s.n] || ''; }
  $('introCard').hidden = !(inClass() && state.k === 0 && !state.quiz); if (!$('introCard').hidden) $('introCard').innerHTML = `<div class="tl-card tl-in"><h3><i data-lucide="book-open"></i>${esc(L.title)}</h3>${L.intro ? `<p class="text-slate-300 leading-relaxed">${esc(L.intro)}</p>` : ''}<p class="text-slate-400">${L.steps.length} steps, ${quizzes().length} checkpoint${quizzes().length === 1 ? '' : 's'}. Press play, or step with the arrow keys. Playback stops at each checkpoint.</p><button type="button" class="tl-btn tl-primary justify-self-start" data-act="start"><i data-lucide="play"></i>Start the lesson</button></div>`;
}
function renderSide() { if (!state.view) return; renderInspector(); renderQuizCard(); if (!inClass()) { renderQuizList(); renderLessonPane(); } icons($('side')); }

/* ================= 11. Checkpoints for learners ================= */
const prog = q => state.prog[q.id] || (state.prog[q.id] = { a: null, tries: 0, b: null, done: false, skipped: false });
function showQuiz() { const q = pendingHere(); if (!q) return; state.quiz = { id: q.id, phase: prog(q).a ? 'b' : 'a', hint: false, msg: null }; paintSteps(); renderSide(); const c = $('quizCard'); if (c.scrollIntoView) c.scrollIntoView({ block: 'nearest', behavior: REDUCED.matches ? 'auto' : 'smooth' }); setTimeout(() => { const f = c.querySelector('button.tl-opt:not(:disabled), [data-act=hint]'); if (f) f.focus({ preventScroll: true }); }, 30); }
function renderQuizCard() {
  const box = $('quizCard'), Q = state.quiz && state.view.quizzes.find(q => q.id === state.quiz.id); box.hidden = !(inClass() && Q); renderPills(); if (box.hidden) return;
  const p = prog(Q), all = quizzes(), idx = all.indexOf(Q) + 1, ph = state.quiz.phase, letter = i => 'ABCD'[i] || String(i + 1);
  const head = `<p class="text-[11px] uppercase tracking-wider text-violet-300 font-semibold flex items-center gap-2"><i data-lucide="flag"></i>Checkpoint ${idx} of ${all.length}</p><h3>${esc(Q.title)}</h3>${Q.also && Q.also.length ? `<p class="text-slate-400 text-xs">Also here: ${esc(Q.also.join('; '))}</p>` : ''}`;
  const msg = state.quiz.msg ? `<p class="tl-fb ${state.quiz.msg[0]} tl-in">${esc(state.quiz.msg[1])}</p>` : '', hint = Q.hint ? `<button type="button" class="tl-link justify-self-start text-left inline-flex items-center gap-1" data-act="hint" aria-expanded="${state.quiz.hint}"><i data-lucide="lightbulb"></i>${state.quiz.hint ? 'Hide the hint' : 'Show a hint'}</button>${state.quiz.hint ? `<p class="tl-fb info tl-in">${esc(Q.hint)}</p>` : ''}` : '';
  let body;
  if (ph === 'a') body = `<p class="text-slate-200 leading-relaxed"><b class="text-violet-300">Part 1.</b> ${esc(Q.prompt)}</p><p class="text-slate-400 text-xs">Click an arrow in the diagram. ${p.tries ? `${2 - p.tries} more ${2 - p.tries === 1 ? 'try' : 'tries'} before the answer is shown.` : 'You have two tries.'}</p>${msg}${hint}<div class="flex gap-2"><button type="button" class="tl-btn tl-sm" data-act="skip">Skip this checkpoint</button></div>`;
  else {
    const answered = p.b !== null; body = `${msg}<p class="text-slate-200 leading-relaxed"><b class="text-violet-300">Part 2.</b> ${esc(Q.question)}</p><div class="grid gap-2" role="group" aria-label="Answers">${Q.options.map((o, i) => `<button type="button" class="tl-opt${answered && i === Q.correct ? ' right' : answered && i === p.b ? ' wrong' : ''}" data-opt="${i}"${answered ? ' disabled' : ''}><span class="k">${letter(i)}</span><span>${esc(o)}</span>${answered && i === Q.correct ? '<i data-lucide="check" class="ml-auto text-emerald-300"></i>' : answered && i === p.b ? '<i data-lucide="x" class="ml-auto text-rose-300"></i>' : ''}</button>`).join('')}</div>${answered ? '' : hint}`;
    if (answered) { const o = steps().find(s => s.n === Q.answer), at = steps().find(s => s.n === Q.at); body += `<div class="tl-card tl-in" style="background:#0b1222"><h3><i data-lucide="search-check"></i>Root cause</h3><ol class="grid gap-1 text-slate-300 list-decimal pl-5"><li>Starts at <button type="button" class="tl-link" data-jump="${Q.answer}">step ${Q.answer}</button>: ${esc(o ? `${pname(o.from)} → ${pname(o.to)}, ${o.summary}` : '')}</li>${Q.answer !== Q.at ? `<li>Shows up at <button type="button" class="tl-link" data-jump="${Q.at}">step ${Q.at}</button>: ${esc(at ? at.summary : Q.title)}</li>` : ''}<li>${esc(Q.options[Q.correct])}</li></ol>${Q.explain ? `<p class="text-slate-300 leading-relaxed">${esc(Q.explain)}</p>` : ''}</div><button type="button" class="tl-btn tl-primary justify-self-start" data-act="continue"><i data-lucide="${state.k >= N() - 1 ? 'check' : 'play'}"></i>${state.k >= N() - 1 ? 'Finish' : 'Continue'}</button>`; }
  }
  box.innerHTML = `<div class="tl-card tl-quiz tl-in">${head}${body}</div>`;
}
function judgeArrow(n) {
  const Q = state.view.quizzes.find(q => q.id === state.quiz.id), p = prog(Q), g = state.gs[steps().findIndex(s => s.n === n)], flash = (el, c) => { if (!el) return; el.classList.add(c); setTimeout(() => el.classList.remove(c), 1400); };
  if (Q.accept.includes(n) || n === Q.answer) { p.a = 'right'; p.firstA = p.tries === 0; flash(g, 'is-right'); state.quiz = { ...state.quiz, phase: 'b', msg: ['good', n === Q.answer ? `Right: step ${n} is where it starts.` : `Close enough: step ${n} shows it. It starts at step ${Q.answer}.`], hint: false }; }
  else { p.tries++; flash(g, 'is-wrong'); if (p.tries >= 2) { p.a = 'shown'; p.firstA = false; const ga = state.gs[steps().findIndex(s => s.n === Q.answer)]; flash(ga, 'is-answer'); scrollToStep(steps().findIndex(s => s.n === Q.answer)); state.quiz = { ...state.quiz, phase: 'b', msg: ['bad', `Not this one. It starts at step ${Q.answer}, marked in the diagram.`], hint: false }; } else state.quiz = { ...state.quiz, msg: ['bad', n > Q.answer ? `Step ${n} comes after the cause. Look earlier.` : `Step ${n} is still fine. Look a little later.`] }; }
  paintSteps(); renderSide(); const f = $('quizCard').querySelector('button.tl-opt:not(:disabled)'); if (f && state.quiz.phase === 'b') f.focus({ preventScroll: true });
}
function answer(i) { const Q = state.view.quizzes.find(q => q.id === state.quiz.id), p = prog(Q); p.b = i; p.firstB = i === Q.correct; state.quiz.msg = i === Q.correct ? ['good', 'Correct.'] : ['bad', 'Not quite. The right answer is marked.']; renderSide(); const c = $('quizCard').querySelector('[data-act=continue]'); if (c) c.focus({ preventScroll: true }); }
function closeQuiz(skipped) { const Q = state.view.quizzes.find(q => q.id === state.quiz.id), p = prog(Q); p.done = true; p.skipped = !!skipped; state.quiz = null; paintSteps(); renderSide(); if (state.k >= N() - 1) finishCheck(); else if (state.resume) { state.resume = false; play(); } }
function renderPills() { const box = $('cpPills'); if (!inClass() || !state.view) { box.innerHTML = ''; return; } const all = quizzes(); box.innerHTML = all.length ? `<span class="text-xs text-slate-400 mr-1">Checkpoints</span>${all.map((q, i) => { const p = state.prog[q.id], c = p && p.done ? p.skipped || !p.firstB ? 'miss' : 'done' : state.quiz && state.quiz.id === q.id ? 'now' : ''; return `<span class="tl-pill ${c}" title="${esc(q.title)}${p && p.done ? p.skipped ? ': skipped' : p.firstB ? ': right' : ': answered' : ''}">${p && p.done && !p.skipped && p.firstB ? '✓' : i + 1}</span>`; }).join('')}` : ''; }
function finishCheck() { if (state.done || !inClass()) return; const all = quizzes(); if (all.some(q => !(state.prog[q.id] && state.prog[q.id].done))) return; state.done = true; const a = all.filter(q => state.prog[q.id].firstA && !state.prog[q.id].skipped).length, b = all.filter(q => state.prog[q.id].firstB && !state.prog[q.id].skipped).length; $('badgeText').textContent = all.length ? `You found where it started on the first try in ${a} of ${all.length} checkpoint${all.length === 1 ? '' : 's'}, and chose the right diagnosis in ${b} of ${all.length}.` : 'You stepped through the whole trace.'; $('badge').hidden = false; icons($('badge')); $('badgeClose').focus(); }

/* ================= 12. Studio: notes, checkpoints, lesson details ================= */
function renderQuizList() {
  const Q = state.orig.quizzes; $('nQuiz').textContent = Q.filter(q => q.enabled).length; $('qAddText').textContent = `Add a checkpoint at step ${cur().n}`;
  $('qList').innerHTML = Q.length ? Q.map((q, i) => `<li class="tl-qi${q.enabled ? '' : ' off'}" data-q="${esc(q.id)}"><div class="flex items-start gap-2"><span class="tl-pill">${i + 1}</span><div class="min-w-0 flex-1"><p class="font-medium text-white">${esc(state.scrub ? state.view.quizzes[i]?.title ?? q.title : q.title)}</p><p class="text-xs text-slate-400">Pauses at step ${q.at}, starts at step ${q.answer}${q.custom ? ', your own' : ''}</p></div><label class="flex items-center gap-1 text-xs text-slate-300"><input type="checkbox" data-qact="toggle"${q.enabled ? ' checked' : ''}>On</label></div><div class="flex gap-1 flex-wrap"><button type="button" class="tl-btn tl-sm" data-qact="go"><i data-lucide="crosshair"></i>Go to step ${q.at}</button><button type="button" class="tl-btn tl-sm" data-qact="edit"><i data-lucide="pencil"></i>Edit</button><button type="button" class="tl-btn tl-sm tl-danger" data-qact="del" aria-label="Delete checkpoint ${i + 1}"><i data-lucide="trash-2"></i>Delete</button></div></li>`).join('') : '<li class="text-slate-400">No checkpoints. The trace has no finding, so add your own.</li>';
}
function renderLessonPane() {
  const L = state.orig; if (document.activeElement !== $('fTitle')) $('fTitle').value = L.title; if (document.activeElement !== $('fIntro')) $('fIntro').value = L.intro || '';
  if (!$('fParts').contains(document.activeElement)) $('fParts').innerHTML = L.participants.map((p, i) => `<label class="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-2 items-center"><input class="tl-field" data-part="${i}" value="${esc(p.name)}" maxlength="40" aria-label="Name for ${esc(p.addr)}"><span class="font-mono text-xs text-slate-400 truncate" title="${esc(p.addr)}">${esc(state.scrub ? state.view.participants[i].addr : p.addr)}</span></label>`).join('');
  const z = state.scrubbed; $('fInfo').innerHTML = `<p>Read as <b class="text-slate-200">${esc(L.format)}</b>: ${L.steps.length} steps, ${state.finds.length} finding${state.finds.length === 1 ? '' : 's'}.</p>${L.warnings.map(w => `<p class="tl-fb info">${esc(w)}</p>`).join('')}${z ? `<p class="tl-fb good">Privacy scrub: ${z.count.ips} addresses, ${z.count.hosts} host names and ${z.count.headers} secret headers replaced${z.lesson.steps.some(s => s.rawRemoved) ? '; packet bytes removed' : ''}.</p>${z.warn.map(w => `<p class="tl-fb info">${esc(w)}</p>`).join('')}` : ''}`;
}
let noteT = 0, editT = 0;
const edited = (diagram = false) => { clearTimeout(editT); editT = setTimeout(() => { refreshView(); if (diagram) renderSequenceDiagram(); $('lessonName').textContent = state.view.title; renderSide(); }, 350); };
function editQuiz(id) {
  const q = id ? state.orig.quizzes.find(x => x.id === id) : blankQuiz(state.orig, cur().n); state.editing = { q, isNew: !id };
  $('qeTitle').textContent = id ? 'Edit checkpoint' : 'New checkpoint'; $('qeName').value = q.title; $('qeAt').value = q.at; $('qeAns').value = q.answer; $('qeAt').max = $('qeAns').max = N(); $('qePrompt').value = q.prompt; $('qeQ').value = q.question; $('qeExp').value = q.explain; $('qeHint').value = q.hint; $('qeErr').hidden = true;
  $('qeOpts').innerHTML = [0, 1, 2, 3].map(i => `<div class="flex items-center gap-2"><input type="radio" name="qeRight" value="${i}" id="qeR${i}"${i === q.correct ? ' checked' : ''} aria-label="Answer ${'ABCD'[i]} is the right one" class="accent-emerald-500 w-4 h-4"><label for="qeR${i}" class="font-mono text-violet-300 w-4">${'ABCD'[i]}</label><input class="tl-field flex-1" data-opt="${i}" value="${esc(q.options[i] || '')}" maxlength="300" aria-label="Answer ${'ABCD'[i]}"></div>`).join('');
  $('dlgQuiz').showModal(); $('qeName').focus();
}
function saveQuiz() {
  const { q, isNew } = state.editing, n = N(), at = +$('qeAt').value, ans = +$('qeAns').value, opts = [...$('qeOpts').querySelectorAll('[data-opt]')].map(x => x.value.trim()), right = +(document.querySelector('input[name=qeRight]:checked') || { value: 0 }).value, err = m => { $('qeErr').textContent = m; $('qeErr').hidden = false; };
  if (!$('qeName').value.trim()) return err('Give the checkpoint a title.'); if (!(at >= 1 && at <= n) || !(ans >= 1 && ans <= n)) return err(`Steps go from 1 to ${n}.`); if (ans > at) return err('The problem has to start at or before the step where the lesson pauses: learners can only click steps they have seen.'); if (!$('qeQ').value.trim()) return err('Write the question.'); if (!opts[right]) return err('The answer marked as right is empty.'); if (opts.filter(Boolean).length < 2) return err('Give at least two answers.');
  const kept = opts.map((o, i) => [o, i]).filter(([o]) => o);
  Object.assign(q, { title: $('qeName').value.trim(), at, answer: ans, accept: ans === q.answer ? [...new Set([ans, ...q.accept.filter(x => x <= at)])] : [ans], prompt: $('qePrompt').value.trim() || 'Click the arrow where the problem starts.', question: $('qeQ').value.trim(), options: kept.map(([o]) => o), correct: kept.findIndex(([, i]) => i === right), explain: $('qeExp').value.trim(), hint: $('qeHint').value.trim(), custom: true });
  if (isNew) state.orig.quizzes.push(q); state.orig.quizzes.sort((a, b) => a.at - b.at); $('dlgQuiz').close(); refreshView(); renderSide(); toast(isNew ? `Checkpoint added at step ${at}.` : 'Checkpoint saved.');
}

/* ================= 13. Exports ================= */
// exportStandaloneLesson(): this page as Classroom only, with the lesson inside and no network.
function exportStandaloneLesson(L = state.view) {
  const data = JSON.stringify({ ...L, classroomOnly: true }).replace(/[<>&\u2028\u2029]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`), end = '</' + 'script>';
  return `<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'">\n<meta name="viewport" content="width=device-width,initial-scale=1">\n<meta name="robots" content="noindex">\n<title>${esc(L.title)} | TraceLesson</title>\n<style id="tl-css">${$('tl-css').textContent}</style>\n</head>\n<body>\n${SHELL}\n<script type="application/json" id="tl-lesson">${data}${end}\n<script id="tl-app">${APP_SOURCE}${end}\n</body>\n</html>\n`;
}
function saveHtml() { download(`${slug(state.view.title)}.html`, exportStandaloneLesson(), 'text/html'); toast(state.scrub ? 'Lesson saved, scrubbed. It opens in any browser, without a network.' : 'Lesson saved with the real addresses and names. Turn on the privacy scrub before sharing it outside your team.'); }
function saveMd() { download(`${slug(state.view.title)}.md`, lessonMarkdown(state.view), 'text/markdown'); toast('Summary saved, with a Mermaid diagram.'); }

/* ================= 14. Wiring ================= */
function setMode(m) {
  if (m === state.mode) return; stop(); state.mode = m; state.quiz = null; state.resume = false; $('badge').hidden = true; if (m === 'class') { state.prog = {}; state.done = false; state.k = 0; } renderAll(); $('diagWrap').scrollTo({ top: 0 });
  if (m === 'class') toast('Classroom: steps ahead are hidden, and playback stops at each checkpoint.');
}
function setStab(t) { state.stab = t; for (const [k, id] of [['insp', 'Insp'], ['quiz', 'Quiz'], ['lesson', 'Lesson']]) { $(`tab${id}`).setAttribute('aria-selected', String(t === k)); $(`pane${id}`).hidden = t !== k; } }
function renderAll() {
  const L = state.view, cls = inClass(); $('lessonName').textContent = L.title; document.title = `${L.title} | TraceLesson`;
  $('modeStudio').setAttribute('aria-pressed', String(!cls)); $('modeClass').setAttribute('aria-pressed', String(cls)); $('scrub').setAttribute('aria-checked', String(state.scrub));
  $('sideTabs').hidden = cls; $('side').classList.toggle('no-tabs', cls); if (cls) setStab('insp'); else setStab(state.stab);
  if (EMBEDDED) { for (const id of ['modeSwitch', 'sampleBox', 'btnLoad', 'scrub', 'btnHtml', 'btnMd']) $(id).hidden = true; $('sharedTag').hidden = false; }
  fillSamples(); renderSequenceDiagram(); renderSide(); renderControls(); icons(document.querySelector('header'));
}
async function readFile(f) { $('inName').textContent = `${f.name}, ${(f.size / 1024).toFixed(f.size < 10240 ? 1 : 0)} KB`; const u8 = new Uint8Array(await f.arrayBuffer()); state.file = { u8, name: f.name }; const m = u8.length > 4 ? (u8[0] << 24 | u8[1] << 16 | u8[2] << 8 | u8[3]) >>> 0 : 0; $('inText').value = [0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a].includes(m) ? '' : new TextDecoder().decode(u8.slice(0, 2_000_000)); $('inText').placeholder = $('inText').value ? '' : 'A packet capture: it is read when you build the lesson.'; $('inErr').hidden = true; }
function loadInput(input, name) {
  try { const L = lessonFromInput(input, name); setLesson(L); if ($('dlgLoad').open) $('dlgLoad').close(); const f = state.finds.length; toast(`${L.steps.length} steps from ${L.format}: ${f} finding${f === 1 ? '' : 's'}, ${L.quizzes.length} checkpoint${L.quizzes.length === 1 ? '' : 's'}.${L.warnings.length ? ` ${L.warnings[0]}` : ''}`); return true; }
  catch (e) { const m = e instanceof TraceError ? e.message : `The trace could not be read: ${e.message}`; if ($('dlgLoad').open) { $('inErr').textContent = m; $('inErr').hidden = false; } else toast(m); return false; }
}
function wire() {
  $('modeStudio').onclick = () => setMode('studio'); $('modeClass').onclick = () => setMode('class');
  $('sample').onchange = e => { const id = e.target.value; if (id === 'custom') return; const s = SAMPLE_TRACES.find(x => x.id === id); setLesson(state.samples.get(id) || lessonFromSample(s)); };
  $('btnLoad').onclick = () => { $('inErr').hidden = true; state.file = null; $('inName').textContent = ''; $('dlgLoad').showModal(); $('inText').focus(); };
  $('inFile').onchange = e => { if (e.target.files[0]) readFile(e.target.files[0]); };
  const drop = $('drop'); drop.ondragover = e => { e.preventDefault(); drop.classList.add('over'); }; drop.ondragleave = () => drop.classList.remove('over'); drop.ondrop = e => { e.preventDefault(); drop.classList.remove('over'); if (e.dataTransfer.files[0]) readFile(e.dataTransfer.files[0]); };
  $('inText').oninput = () => { state.file = null; $('inName').textContent = ''; };
  $('inGo').onclick = () => { const f = state.file; if (f && !$('inText').value) loadInput(f.u8, f.name); else loadInput($('inText').value, f ? f.name : ''); };
  for (const b of document.querySelectorAll('[data-close]')) b.onclick = () => b.closest('dialog').close();
  $('scrub').onclick = () => { state.scrub = !state.scrub; refreshView(); state.quiz = state.quiz && { ...state.quiz }; renderAll(); const z = state.scrubbed; toast(z ? `Privacy scrub on: ${z.count.ips} addresses, ${z.count.hosts} host names and ${z.count.headers} secret headers replaced. Your notes and edits keep the originals.` : 'Privacy scrub off: the real trace is shown.'); };
  $('btnHtml').onclick = saveHtml; $('btnMd').onclick = saveMd;
  $('prev').onclick = () => { stop(); go(state.k - 1); }; $('next').onclick = () => { stop(); go(state.k + 1); }; $('play').onclick = play;
  for (const b of document.querySelectorAll('.tl-speed')) b.onclick = () => { state.speed = +b.dataset.speed; renderControls(); };
  $('range').oninput = e => { stop(); go(+e.target.value - 1); };
  $('diag').onclick = e => { const g = e.target.closest('.tl-step'); if (!g || g.classList.contains('is-future')) return; const n = +g.dataset.n; if (inClass() && state.quiz && state.quiz.phase === 'a') { judgeArrow(n); return; } stop(); go(steps().findIndex(s => s.n === n)); };
  $('diagWrap').onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { const g = e.target.closest && e.target.closest('.tl-step'); if (g && inClass() && state.quiz && state.quiz.phase === 'a') { e.preventDefault(); e.stopPropagation(); judgeArrow(+g.dataset.n); } } };
  $('tabInsp').onclick = () => setStab('insp'); $('tabQuiz').onclick = () => setStab('quiz'); $('tabLesson').onclick = () => setStab('lesson');
  $('iLayers').onclick = () => { state.itab = 'layers'; renderInspector(); }; $('iHex').onclick = () => { state.itab = 'hex'; renderInspector(); };
  $('noteText').oninput = e => { const n = cur().n, v = e.target.value; if (v.trim()) state.orig.notes[n] = v; else delete state.orig.notes[n]; clearTimeout(noteT); noteT = setTimeout(() => edited(true), 300); };
  $('fTitle').oninput = e => { state.orig.title = e.target.value.trim() || 'Untitled lesson'; edited(); }; $('fIntro').oninput = e => { state.orig.intro = e.target.value; edited(); };
  $('fParts').oninput = e => { const i = e.target.dataset.part; if (i === undefined) return; state.orig.participants[+i].name = e.target.value.trim() || `Host ${+i + 1}`; edited(true); };
  $('qAdd').onclick = () => editQuiz(null); $('qeSave').onclick = saveQuiz; $('qeForm').onsubmit = e => { e.preventDefault(); saveQuiz(); };
  $('qRegen').onclick = () => { const own = state.orig.quizzes.filter(q => q.custom), fresh = generateQuizzes(state.orig).filter(q => !own.some(o => o.id === q.id)); state.orig.quizzes = [...own, ...fresh].sort((a, b) => a.at - b.at); refreshView(); renderSide(); toast(`${fresh.length} checkpoint${fresh.length === 1 ? '' : 's'} from the findings${own.length ? `, and your ${own.length} kept` : ''}.`); };
  $('qList').onclick = e => { const b = e.target.closest('[data-qact]'), li = e.target.closest('[data-q]'); if (!b || !li) return; const q = state.orig.quizzes.find(x => x.id === li.dataset.q); if (!q) return; const a = b.dataset.qact; if (a === 'go') { setStab('insp'); go(steps().findIndex(s => s.n === q.at)); } else if (a === 'edit') editQuiz(q.id); else if (a === 'del') { const i = state.orig.quizzes.indexOf(q); state.orig.quizzes.splice(i, 1); state.undo = { q, i }; refreshView(); renderSide(); toast(`Checkpoint deleted. Press Ctrl+Z to bring it back.`); } else if (a === 'toggle') { q.enabled = b.checked; refreshView(); renderSide(); } };
  $('side').addEventListener('click', e => { const a = e.target.closest('[data-act],[data-opt],[data-jump]'); if (!a || !$('side').contains(a)) return; if (a.dataset.jump) { const i = steps().findIndex(s => s.n === +a.dataset.jump); scrollToStep(i); const g = state.gs[i]; g.classList.add('is-answer'); setTimeout(() => g.classList.remove('is-answer'), 1600); return; } if (a.dataset.opt !== undefined && a.classList.contains('tl-opt')) { answer(+a.dataset.opt); return; } const act = a.dataset.act; if (act === 'start') play(); else if (act === 'hint') { state.quiz.hint = !state.quiz.hint; renderSide(); } else if (act === 'skip') closeQuiz(true); else if (act === 'continue') closeQuiz(false); });
  $('badgeClose').onclick = () => { $('badge').hidden = true; $('diagWrap').focus(); }; $('badgeAgain').onclick = () => { $('badge').hidden = true; state.prog = {}; state.done = false; state.quiz = null; state.k = 0; paintSteps(); renderSide(); renderControls(); $('diagWrap').scrollTo({ top: 0 }); };
  document.addEventListener('keydown', e => {
    if (e.target.closest && e.target.closest('input,textarea,select,[contenteditable]') || document.querySelector('dialog[open]')) return;
    if ((e.ctrlKey || e.metaKey) && e.key === 'z' && state.undo && !inClass()) { const { q, i } = state.undo; state.orig.quizzes.splice(i, 0, q); state.undo = null; refreshView(); renderSide(); toast('Checkpoint restored.'); e.preventDefault(); return; }
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === 'ArrowRight') { e.preventDefault(); stop(); go(state.k + 1); } else if (e.key === 'ArrowLeft') { e.preventDefault(); stop(); go(state.k - 1); } else if (e.key === ' ' && !(e.target.closest && e.target.closest('button,a,summary,.tl-step'))) { e.preventDefault(); play(); } else if (e.key === 'Home' && !inClass()) { stop(); go(0); } else if (e.key === 'End' && !inClass()) { stop(); go(N() - 1); } else if (e.key === 'Escape' && !$('badge').hidden) $('badge').hidden = true;
  });
  let rt = 0; addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(() => { if (state.view) renderSequenceDiagram(); }, 150); });
}
function start() {
  wire(); icons();
  if (EMBEDDED) { if (EMBEDDED.broken || !Array.isArray(EMBEDDED.steps)) { $('diag').innerHTML = '<p class="p-6 text-rose-200">This lesson file is damaged: its data does not read. Export it again from TraceLesson.</p>'; return; } const L = EMBEDDED; L.notes = L.notes || {}; L.quizzes = L.quizzes || []; L.warnings = L.warnings || []; state.orig = L; refreshView(); renderAll(); return; }
  setLesson(lessonFromSample(SAMPLE_TRACES[0]));
  // Tailwind's script, when it loads, restyles the page: the diagram is measured again after that.
  setTimeout(() => { if (state.view) renderSequenceDiagram(); }, 400);
}
