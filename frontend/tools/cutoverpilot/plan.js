/* ---------- 1. A plan ----------
 * A maintenance window with steps. Each step has commands, what their output must show, how long it takes, and
 * the way back. The advice (go, no-go, roll back) comes from two things only: what the pasted output says, and
 * whether there is still time to undo everything before the window ends.
 */
const MIN = 60000, STATES = ['todo', 'doing', 'done', 'failed', 'skipped', 'undone'], PHASES = ['plan', 'run', 'back', 'done'];
const newStep = o => ({ id: '', title: '', who: '', min: 5, cmd: '', checks: '', undo: '', undoMin: 5, gate: false, must: false, state: 'todo', t0: 0, t1: 0, out: '', note: '', ...o });
const newPlan = (title = 'Untitled change') => ({ v: 1, title, start: 0, end: 0, n: 0, phase: 'plan', began: 0, ended: 0, result: '', steps: [], log: [] });
const addStep = (p, o = {}, at = p.steps.length) => { const s = newStep({ ...o, id: `s${++p.n}` }); p.steps.splice(at, 0, s); return s; };
const planOf = (title, steps) => { const p = newPlan(title); for (const s of steps) addStep(p, s); return p; };
const hm = t => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), dur = ms => { const m = Math.max(0, Math.round(Math.abs(ms) / MIN)); return m < 60 ? `${m} min` : `${Math.floor(m / 60)} h${m % 60 ? ` ${m % 60} min` : ''}`; };

/* ---------- 2. Checks: one per line ----------
 *   contains: In Sync            not: offline              matches: ^Status\s+available
 *   number: Current Connections < 100                      count: available >= 2
 */
const OPS = { '<': (a, b) => a < b, '<=': (a, b) => a <= b, '>': (a, b) => a > b, '>=': (a, b) => a >= b, '=': (a, b) => a === b, '!=': (a, b) => a !== b };
const UNIT = { k: 1e3, m: 1e6, g: 1e9, t: 1e12 };
function parseChecks(text) {
  return String(text || '').split('\n').map((raw, i) => {
    const t = raw.trim(); if (!t || t[0] === '#') return null; const m = /^(contains|has|not|matches|number|count)\s*:\s*(.+)$/i.exec(t); if (!m) return { bad: `Line ${i + 1} is not a check. Start it with contains:, not:, matches:, number: or count:.`, text: t };
    const k = m[1].toLowerCase() === 'has' ? 'contains' : m[1].toLowerCase(), v = m[2]; if (k === 'contains' || k === 'not') return { k, v, text: t };
    if (k === 'matches') { try { return { k, re: new RegExp(v, 'im'), v, text: t }; } catch { return { bad: `Line ${i + 1} is not a valid pattern.`, text: t }; } }
    const n = /^(.+?)\s*(<=|>=|!=|=|<|>)\s*(-?[\d.]+)\s*([kmgt])?$/i.exec(v); return n ? { k, v: n[1], op: n[2], n: +n[3] * (n[4] ? UNIT[n[4].toLowerCase()] : 1), text: t } : { bad: `Line ${i + 1} needs a comparison, such as ${k === 'number' ? 'number: Current Connections < 100' : 'count: available >= 2'}.`, text: t };
  }).filter(Boolean);
}
// What tmsh, bash and curl print when a command did not work.
const ERRORS = [/^\s*(?:Syntax|Data Input|Unexpected|Configuration) Error\b.*$/im, /^.*\b01[0-9a-f]{6}:[0-3]:.*$/im, /^.*\b(?:command not found|No such file or directory|Permission denied|Connection refused|Connection timed out|Could not resolve host)\b.*$/im, /^\s*(?:error|fatal)\s*:.*$/im, /^curl: \(\d+\).*$/im];
const low = s => s.toLowerCase(), clip = s => s.trim().slice(0, 240);
function judge(step, output = step.out) {   // verdict: go, no, look (nothing to check against) or wait (no output yet)
  const text = String(output || ''), lines = text.split('\n'), checks = parseChecks(step.checks), res = []; if (!text.trim()) return { verdict: 'wait', res: checks.map(c => ({ text: c.text, ok: null, why: c.bad || '' })) };
  for (const re of ERRORS) { const m = re.exec(text); if (m && !checks.some(c => c.k === 'contains' && low(m[0]).includes(low(c.v)))) { res.push({ text: 'No error in the output', ok: false, why: clip(m[0]) }); break; } }
  for (const c of checks) {
    if (c.bad) { res.push({ text: c.text, ok: null, why: c.bad }); continue; } const hit = c.k === 'matches' ? null : lines.filter(l => low(l).includes(low(c.v)));
    if (c.k === 'contains') res.push({ text: c.text, ok: hit.length > 0, why: hit.length ? clip(hit[0]) : `"${c.v}" is not in the output.` }); else if (c.k === 'not') res.push({ text: c.text, ok: !hit.length, why: hit.length ? clip(hit[0]) : '' });
    else if (c.k === 'matches') { const m = c.re.exec(text); res.push({ text: c.text, ok: !!m, why: m ? clip(m[0]) : 'Nothing in the output matches.' }); }
    else if (c.k === 'count') res.push({ text: c.text, ok: OPS[c.op](hit.length, c.n), why: `${hit.length} ${hit.length === 1 ? 'line has' : 'lines have'} "${c.v}".` });
    else {   // every number that follows the label must hold
      const nums = hit.map(l => [l, /(-?[\d,]*\.?\d+)\s*([kmgt])?\b/i.exec(l.slice(low(l).indexOf(low(c.v)) + c.v.length))]).filter(x => x[1]).map(([l, m]) => [l, +m[1].replace(/,/g, '') * (m[2] ? UNIT[m[2].toLowerCase()] : 1)]), bad = nums.find(([, n]) => !OPS[c.op](n, c.n));
      res.push({ text: c.text, ok: nums.length > 0 && !bad, why: !nums.length ? `No number follows "${c.v}" in the output.` : clip((bad || nums[0])[0]) });
    }
  }
  return { verdict: res.some(r => r.ok === false) ? 'no' : res.some(r => r.ok) ? 'go' : 'look', res };
}

/* ---------- 3. Time, and the advice ---------- */
const touched = s => s.state === 'done' || s.state === 'failed' || s.state === 'doing', sum = (l, f) => l.reduce((a, s) => a + f(s), 0);
const wayBack = p => { const g = p.steps.findLastIndex(s => s.gate && s.state === 'done'); return p.steps.slice(g + 1).filter(s => touched(s) && s.undo.trim()).reverse(); };
const passedGate = p => p.steps.some(s => s.gate && s.state === 'done');
function clock(p, now) {
  const open = p.steps.filter(s => s.state === 'todo' || s.state === 'doing' || s.state === 'failed'), need = sum(open, s => s.state === 'doing' ? Math.max(0, s.min * MIN - (now - s.t0)) : s.min * MIN), undo = sum(wayBack(p), s => s.undoMin * MIN), next = p.steps.find(s => s.state === 'todo'), at = Math.max(now, p.phase === 'plan' ? p.start : 0);
  return { left: p.end - now, need, undo, finish: at + need, lastCall: p.end ? p.end - undo : 0, next, nextFits: !p.end || !next || at + next.min * MIN + undo + (next.undo.trim() ? next.undoMin * MIN : 0) <= p.end };
}
function advice(p, now) {
  const c = clock(p, now), why = [], gate = passedGate(p), cur = p.steps.find(s => s.state === 'doing'), bad = p.steps.find(s => s.state === 'failed'), j = cur && judge(cur), say = (word, tone) => ({ word, tone, why, ...c });
  if (p.phase === 'done') { why.push(p.result === 'back' ? 'The change was rolled back.' : p.result === 'part' ? 'The window was closed before every step was done.' : 'Every step is done.'); return say(p.result === 'back' ? 'Rolled back' : p.result === 'part' ? 'Closed early' : 'Complete', p.result ? 'hold' : 'go'); }
  if (p.phase === 'back') { const l = wayBack(p); why.push(l.length ? `${l.length} ${l.length === 1 ? 'step' : 'steps'} still to undo, about ${dur(c.undo)}.` : 'Everything with a way back is undone. Check the service, then close the window.'); if (p.end && now + c.undo > p.end) why.push(`That ends ${dur(now + c.undo - p.end)} after the window.`); return say('Rolling back', 'stop'); }
  if (p.phase === 'plan') { why.push(p.start && now < p.start ? `The window opens in ${dur(p.start - now)}.` : 'Start the window when everyone is ready.'); return say('Not started', 'hold'); }
  const fail = bad || (j && j.verdict === 'no' ? cur : null), first = fail && (fail.state === 'failed' ? judge(fail) : j).res.find(r => r.ok === false);
  if (fail) why.push(`"${fail.title}" ${fail.state === 'failed' ? 'failed' : 'does not look right'}${first ? `: ${first.why || first.text}` : '.'}`.replace(/([^.!?…])$/, '$1.'));
  if (gate) {
    if (fail) { why.push('You are past the point of no return, so the way out is forward.'); return say('Fix forward', 'stop'); } if (p.end && c.finish > p.end) why.push(`At this pace you finish at ${hm(c.finish)}, ${dur(c.finish - p.end)} after the window. Tell whoever needs to know now.`); else why.push('You are past the point of no return.'); return say('Go', p.end && c.finish > p.end ? 'hold' : 'go');
  }
  if (fail && fail.must) { why.push('This step was marked as one the change cannot do without.'); return say('Roll back', 'stop'); }
  if (p.end && c.undo && now >= c.lastCall) { why.push(`Undoing what is done takes ${dur(c.undo)}, and ${now > p.end ? 'the window is over' : `the window ends in ${dur(c.left)}`}. Start back now.`); return say('Roll back', 'stop'); }
  if (fail) { why.push(p.end && c.undo ? `Fix it or try again until ${hm(c.lastCall)}. After that there is no time left to undo.` : 'Fix it, try again, or roll back.'); return say('No-go', 'hold'); }
  if (!c.next && !cur) { why.push('Every step is done. Close the window when the service has been checked.'); return say('Go', 'go'); }
  if (!cur && !c.nextFits) { why.push(`"${c.next.title}" takes ${dur(c.next.min * MIN)}, and there would be no time left to undo ${c.next.undo.trim() ? 'it' : 'what is already done'}. ${c.undo ? 'Roll back, or get' : 'Stop here, or get'} the window extended first.`); return say('No-go', 'hold'); }
  if (cur && now - cur.t0 > cur.min * MIN) why.push(`"${cur.title}" has taken ${dur(now - cur.t0)} and was planned for ${dur(cur.min * MIN)}.`);
  if (p.end && c.finish > p.end) { why.push(`At this pace you finish at ${hm(c.finish)}, ${dur(c.finish - p.end)} after the window.`); return say('Go, but late', 'hold'); }
  if (j && j.verdict === 'go') why.push(`"${cur.title}" shows what it should. Mark it done.`); else if (j && j.verdict === 'look') why.push('The output shows no error, and there is no check for this step. Read it yourself.'); else if (cur) why.push(`Paste the output of "${cur.title}" to have it checked.`); else why.push(`Next: "${c.next.title}".`);
  return say('Go', 'go');
}

/* ---------- 4. What to fix before the window ---------- */
function gaps(p) {
  const out = [], add = (sev, text, id = '') => out.push({ sev, text, id }); if (!p.steps.length) return out;
  if (!p.start || !p.end) add('warn', 'Set when the window starts and ends. Without that there is no last moment to turn back.'); else if (p.end <= p.start) add('error', 'The window ends before it starts.');
  const total = sum(p.steps, s => s.min * MIN), g = p.steps.findIndex(s => s.gate), back = sum(p.steps.slice(0, g < 0 ? undefined : g), s => s.undo.trim() ? s.undoMin * MIN : 0);
  if (p.end > p.start && p.start) { if (total > p.end - p.start) add('error', `The steps take ${dur(total)}, and the window is ${dur(p.end - p.start)}.`); else if (total + back > p.end - p.start) add('warn', `The steps take ${dur(total)} and undoing them ${dur(back)}. If the last one fails, you cannot be back before the window ends. That leaves ${dur(p.end - p.start - back)} of working time.`); }
  p.steps.forEach((s, i) => {
    const runs = s.cmd.split('\n').some(l => l.trim() && !/^\s*#/.test(l)), name = `Step ${i + 1}, "${s.title || 'no title'}"`, c = parseChecks(s.checks); for (const x of c) if (x.bad) add('error', `${name}: ${x.bad}`, s.id);
    if (/\[REDACTED\]/.test(s.cmd + s.undo)) add('error', `${name}: a password or token was taken out of the commands, so they cannot run as they stand. Put it back when you run them.`, s.id); if (!s.checks.trim() && runs) add('warn', `${name} has nothing to check its output against.`, s.id); if (!s.undo.trim() && s.cmd.trim() && !s.gate && CHANGES.test(s.cmd) && (g < 0 || i < g)) add('warn', `${name} changes something and has no way back. Write one, or mark the step as the point of no return.`, s.id); if (!(s.min > 0)) add('warn', `${name} has no duration.`, s.id);
  });
  if (p.steps.filter(s => s.gate).length > 1) add('warn', 'More than one step is a point of no return. Only what comes after the last one can be undone.'); if (!p.steps.some(s => /\.ucs\b|save sys ucs/i.test(s.cmd)) && p.steps.some(s => CHANGES.test(s.cmd))) add('info', 'No step saves a UCS. It is the way back that works when all others fail.');
  return out;
}
const CHANGES = /(?:^|[\s'"])(?:create|modify|delete|install|reboot|load|mv|cp|rm|run\s+(?:cm\s+config-sync|sys\s+failover)|restart|switchboot)\b/m;

/* ---------- 5. A plan from tmsh commands ---------- */
function commandsOf(text) {
  const out = []; let cur = '', d = 0, q = ''; for (const raw of String(text || '').replace(/\r\n?/g, '\n').split('\n')) { if (!cur && /^\s*(#|$)/.test(raw)) { if (/^\s*#\s*\S/.test(raw)) out.push({ note: raw.replace(/^\s*#+\s*/, '').trim() }); continue; } cur += (cur ? '\n' : '') + raw; for (let i = 0; i < raw.length; i++) { const c = raw[i]; if (c === '\\') i++; else if (q) { if (c === q) q = ''; } else if (c === '"' || c === "'") q = c; else if (c === '{') d++; else if (c === '}') d--; } if (d <= 0 && !q && !/\\$/.test(raw)) { out.push({ cmd: cur }); cur = ''; d = 0; } } if (cur.trim()) out.push({ cmd: cur }); return out;
}
// The way back, only where the command itself says what it was.
function undoOf(cmd) {
  const m = /^(\s*(?:tmsh\s+)?)(create|modify)\s+([\s\S]+)$/.exec(cmd); if (!m) return ''; const rest = m[3].trim(); if (m[2] === 'create') { const w = /^((?:[a-z][\w-]*\s+)+)([^\s{]+)/.exec(rest); return w ? `${m[1]}delete ${w[1].trim()} ${w[2]}` : ''; }
  const flip = [[/\bsession user-disabled\b/g, 'session user-enabled'], [/\bsession user-enabled\b/g, 'session user-disabled'], [/\bstate user-down\b/g, 'state user-up'], [/\bstate user-up\b/g, 'state user-down']].find(([re]) => { re.lastIndex = 0; return re.test(rest); }); if (flip) { let t = rest; for (const [a, b] of [['user-disabled', 'user-enabled'], ['user-down', 'user-up']]) t = t.replace(new RegExp(`\\b(${a}|${b})\\b`, 'g'), x => x === a ? b : a); return `${m[1]}modify ${t}`; }
  const vs = /^(ltm virtual \S+) (enabled|disabled)$/.exec(rest); return vs ? `${m[1]}modify ${vs[1]} ${vs[2] === 'enabled' ? 'disabled' : 'enabled'}` : '';
}
function titleOf(cmd) { const t = cmd.replace(/^\s*tmsh\s+/, '').replace(/\/Common\//g, '').split('\n')[0].replace(/\s*\{.*$/, '').trim(); return (t[0] || '').toUpperCase() + t.slice(1, 90); }
function planFromCommands(text, title = 'Change from commands') {
  const steps = []; let note = ''; for (const x of commandsOf(text)) { if (x.note) { note = x.note; continue; } const c = x.cmd.trim(), vs = /\bltm (virtual|pool) (\S+)/.exec(c); steps.push({ title: (note || titleOf(c)).slice(0, 140), cmd: c + (CHANGES.test(c) && vs && !/\bdelete ltm (virtual|pool) /.test(c) ? `\ntmsh show ltm ${vs[1]} ${vs[2]}${vs[1] === 'pool' ? ' members' : ''}` : ''), checks: CHANGES.test(c) && vs && !/\bdelete ltm (virtual|pool) /.test(c) ? 'contains: available' : '', undo: undoOf(c), min: 5, undoMin: 5 }); note = ''; }
  if (steps.some(s => CHANGES.test(s.cmd))) steps.unshift({ title: 'Save a UCS and copy it off the box', cmd: 'tmsh save sys ucs /var/local/ucs/before-change.ucs\nls -l /var/local/ucs/before-change.ucs', checks: 'contains: before-change.ucs', min: 5, undoMin: 0 }); return planOf(title, steps);
}

/* ---------- 6. Doing it ---------- */
const note = (p, now, what, id = '') => { p.log.push({ t: now, what, id }); if (p.log.length > 2000) p.log.shift(); };
const act = {
  begin(p, now) { p.phase = 'run'; p.began = now; note(p, now, 'Window started'); },
  start(p, id, now) { const s = p.steps.find(x => x.id === id); for (const x of p.steps) if (x.state === 'doing' && x !== s) { x.state = 'todo'; x.t0 = 0; } if (s.state === 'failed') { note(p, now, `Trying again: ${s.title}`, id); s.out = ''; } else note(p, now, `Started: ${s.title}`, id); s.state = 'doing'; s.t0 = now; s.t1 = 0; },
  done(p, id, now) { const s = p.steps.find(x => x.id === id), j = judge(s); s.state = 'done'; s.t0 ||= now; s.t1 = now; note(p, now, `Done: ${s.title}${j.verdict === 'go' ? ' (all checks pass)' : j.verdict === 'no' ? ' (accepted although a check fails)' : j.verdict === 'look' ? ' (judged by eye)' : ' (no output kept)'}`, id); if (s.gate) note(p, now, 'Point of no return passed', id); },
  fail(p, id, now) { const s = p.steps.find(x => x.id === id); s.state = 'failed'; s.t0 ||= now; s.t1 = now; const r = judge(s).res.find(x => x.ok === false); note(p, now, `Failed: ${s.title}${r ? ` (${r.why || r.text})` : ''}`, id); },
  skip(p, id, now) { const s = p.steps.find(x => x.id === id); s.state = 'skipped'; s.t1 = now; note(p, now, `Skipped: ${s.title}`, id); },
  back(p, now) { p.phase = 'back'; note(p, now, 'Rollback started'); }, undone(p, id, now) { const s = p.steps.find(x => x.id === id); s.state = 'undone'; s.t1 = now; note(p, now, `Undone: ${s.title}`, id); },
  close(p, now) { p.result = p.phase === 'back' ? 'back' : p.steps.some(s => s.state === 'todo' || s.state === 'doing' || s.state === 'failed') ? 'part' : ''; p.phase = 'done'; p.ended = now; note(p, now, p.result === 'back' ? 'Window closed after a rollback' : p.result === 'part' ? 'Window closed before every step was done' : 'Window closed, change complete'); },
};
const again = p => { const c = structuredClone(p); Object.assign(c, { phase: 'plan', began: 0, ended: 0, result: '', log: [], start: 0, end: 0, title: `${p.title} (copy)`.slice(0, 160) }); for (const s of c.steps) Object.assign(s, { state: 'todo', t0: 0, t1: 0, out: '', note: '' }); return c; };

/* ---------- 7. In and out ---------- */
class PlanError extends Error {}
function cleanPlan(v) {
  if (v && v.app === 'cutoverpilot') v = v.plan; if (!v || typeof v !== 'object' || !Array.isArray(v.steps)) throw new PlanError('This file is not a CutoverPilot plan.'); const str = (x, n = 400) => typeof x === 'string' || typeof x === 'number' ? String(x).slice(0, n) : '', num = (x, d, max = 1e5) => Number.isFinite(+x) && x !== '' && x !== null ? Math.max(0, Math.min(max, +x)) : d, one = (l, x) => l.find(k => k === x) ?? l[0];
  const p = newPlan(str(v.title, 160) || 'Untitled change'), T = 8.64e15; Object.assign(p, { start: num(v.start, 0, T), end: num(v.end, 0, T), phase: one(PHASES, v.phase), began: num(v.began, 0, T), ended: num(v.ended, 0, T), result: one(['', 'back', 'part'], v.result) }); const ids = new Map();
  for (const s of v.steps.slice(0, 300)) if (s && typeof s === 'object') { const x = addStep(p, { title: str(s.title, 200), who: str(s.who, 100), min: num(s.min, 5), cmd: dropSecrets(str(s.cmd, 1e5)), checks: str(s.checks, 2e4), undo: dropSecrets(str(s.undo, 2e5)), undoMin: num(s.undoMin, 5), gate: s.gate === true, must: s.must === true, state: one(STATES, s.state), t0: num(s.t0, 0, T), t1: num(s.t1, 0, T), out: dropSecrets(str(s.out, 3e5)), note: str(s.note, 4000) }); ids.set(s.id, x.id); }
  for (const l of Array.isArray(v.log) ? v.log.slice(-2000) : []) if (l && typeof l === 'object') p.log.push({ t: num(l.t, 0, T), what: str(l.what, 600), id: ids.get(l.id) || '' }); return p;
}
const md = s => String(s).replace(/[\\|`*_[\]<>#]/g, '\\$&').replace(/\s*\n\s*/g, ' '), fence = t => { const f = '`'.repeat(Math.max(3, ...[...t.matchAll(/`+/g)].map(m => m[0].length + 1))); return `${f}\n${t.trim()}\n${f}`; }, full = t => t ? new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : 'not set';
const STATE = { todo: 'Not done', doing: 'Under way', done: 'Done', failed: 'Failed', skipped: 'Skipped', undone: 'Undone' };
function planMarkdown(p, record) {
  const total = sum(p.steps, s => s.min * MIN), back = sum(p.steps, s => s.undo.trim() ? s.undoMin * MIN : 0);
  let t = `# ${md(p.title)}\n\nWindow: ${full(p.start)} to ${full(p.end)}. ${p.steps.length} steps, about ${dur(total)}. Undoing all of it takes about ${dur(back)}${p.end ? `, so the last moment to start back is ${full(p.end - back)}` : ''}.\n`;
  if (record) t += `\nStarted ${full(p.began)}, ended ${full(p.ended)}. Result: ${p.phase === 'done' ? p.result === 'back' ? 'rolled back' : p.result === 'part' ? 'closed before every step was done' : 'complete' : 'still open'}.\n\n## Log\n\n${p.log.map(l => `- ${full(l.t)}: ${md(l.what)}`).join('\n') || 'Nothing yet.'}\n`;
  t += '\n## Steps\n'; p.steps.forEach((s, i) => { t += `\n### ${i + 1}. ${md(s.title || 'No title')}\n\n${s.who ? `${md(s.who)}. ` : ''}${dur(s.min * MIN)}.${s.must ? ' If this fails, roll back.' : ''}${s.gate ? ' **Point of no return.**' : ''}${record ? ` ${STATE[s.state]}${s.t0 && s.t1 ? `, took ${dur(s.t1 - s.t0)}` : ''}.` : ''}\n${s.cmd.trim() ? `\n${fence(s.cmd)}\n` : ''}${s.checks.trim() ? `\nThe output must show:\n\n${parseChecks(s.checks).map(c => `- ${md(c.text)}`).join('\n')}\n` : ''}${s.undo.trim() ? `\nWay back (${dur(s.undoMin * MIN)}):\n\n${fence(s.undo)}\n` : ''}${record && s.out.trim() ? `\nOutput:\n\n${fence(s.out.slice(0, 20000))}\n` : ''}${record && s.note.trim() ? `\nNote: ${md(s.note)}\n` : ''}`; });
  return t;
}
