/* ---------- 3. Drift over time ----------
 * Several snapshots of one system (configs or UCS files taken on different days), put in date
 * order and compared step by step with the Config diff model: what changed at each step, which
 * issues each step added or fixed, and the history of every object that ever changed.
 * A snapshot's date comes from the newest last-modified-time / creation-time stamp in it, or from
 * a date in the file name; the page lets the person correct it.
 */
const TS = /\b(?:last-modified-time|creation-time|last-update-time|create-time)\s+"?(\d{4}-\d{2}-\d{2})[T:\s](\d{2}:\d{2}:\d{2})/g;
function snapshotDate(text, name = '') {
  // A recorded snapshot (LabForge) says when it was taken; that wins.
  const taken = /^# snapshot taken (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)$/m.exec(String(text || '').slice(0, 2000));
  if (taken) return { t: Date.parse(taken[1]), from: 'snapshot' };
  let best = NaN;
  for (const m of String(text || '').matchAll(TS)) { const t = Date.parse(`${m[1]}T${m[2]}Z`); if (Number.isFinite(t) && !(t <= best)) best = t; }
  if (Number.isFinite(best)) return { t: best, from: 'config' };
  const n = /(20\d{2})[-_.]?(0[1-9]|1[0-2])[-_.]?(0[1-9]|[12]\d|3[01])(?:[-_T. ]?([01]\d|2[0-3])[-_:.]?([0-5]\d))?/.exec(name);
  if (n) return { t: Date.parse(`${n[1]}-${n[2]}-${n[3]}T${n[4] || '00'}:${n[5] || '00'}:00Z`), from: 'name' };
  return { t: NaN, from: '' };
}
const day = t => Number.isFinite(t) ? new Date(t).toISOString().slice(0, 16).replace('T', ' ') : 'no date';

function buildDrift(input, opts = {}) {
  const now = opts.now || Date.now();
  const snaps = input.map((s, i) => { const d = Number.isFinite(s.t) ? { t: s.t, from: s.from || 'set' } : snapshotDate(s.text, s.name); return { name: s.name || `Snapshot ${i + 1}`, text: s.text, t: d.t, from: d.from, i }; })
    .sort((a, b) => (Number.isFinite(a.t) ? a.t : Infinity) - (Number.isFinite(b.t) ? b.t : Infinity) || a.i - b.i);
  const R = { snaps, steps: [], objects: [], issueCounts: [] };
  if (snaps.length < 2) return R;
  const issCount = Ms => { const c = { error: 0, warn: 0, info: 0 }; for (const M of [Ms.ltm, Ms.gtm].filter(Boolean)) for (const i of M.issues) c[i.sev]++; return c; };
  for (let k = 1; k < snaps.length; k++) {
    const D = diffConfigs(snaps[k - 1].text, snaps[k].text, { now });
    if (k === 1) R.issueCounts.push(issCount(D.models.before));
    R.issueCounts.push(issCount(D.models.after));
    R.steps.push({ from: k - 1, to: k, counts: D.counts, items: D.items.filter(it => it.status !== 'same'), introduced: D.issues.introduced, fixed: D.issues.fixed });
  }
  // Object history: the canonical body of each object in each snapshot.
  const cfgs = snaps.map(s => readConfig(s.text)), keys = new Set(cfgs.flatMap(c => [...c.map.keys()]));
  for (const key of keys) {
    const bodies = cfgs.map(c => c.map.get(key) || null), states = [];
    let prev = null, seen = false, changes = 0;
    bodies.forEach((b, i) => {
      const st = !b ? (seen && prev ? 'removed' : 'absent') : !seen || !prev ? (i === 0 ? 'same' : 'added') : b.body === prev.body ? 'same' : 'changed';
      if (st !== 'same' && st !== 'absent') changes++;
      states.push(st); if (b) seen = true; prev = b;
    });
    if (!changes) continue;
    const any = bodies.find(Boolean);
    R.objects.push({ key, kind: any.kind, name: any.name, group: any.group, states, changes, bodies: bodies.map(b => b && b.lines) });
  }
  R.objects.sort((a, b) => b.changes - a.changes || KIND_ORDER.indexOf(a.group) - KIND_ORDER.indexOf(b.group) || a.key.localeCompare(b.key));
  return R;
}
// The versions of one object, as diffs between the snapshots where it changed.
function objectVersions(o) {
  const out = []; let last = null, lastI = -1;
  o.bodies.forEach((lines, i) => {
    if (o.states[i] === 'same' && last) { last = lines; lastI = i; return; }
    if (o.states[i] === 'absent') return;
    const before = o.states[i] === 'added' || !last ? [] : last, after = lines || [];
    if (i > 0 || o.states[i] !== 'same') { const ops = lineDiff(before, after); out.push({ at: i, prevAt: lastI, state: o.states[i], before, after, hunks: hunks(ops) }); }
    last = lines; lastI = i;
  });
  return out;
}
function driftMarkdown(R) {
  const row = r => `| ${r.join(' | ')} |`;
  return `# Configuration drift\n\n${R.snaps.length} snapshots, ${day(R.snaps[0].t)} to ${day(R.snaps[R.snaps.length - 1].t)}.\n\n${row(['Snapshot', 'Date', 'Errors', 'Warnings', 'Changed', 'Added', 'Removed', 'Issues added', 'Issues fixed'])}\n|---|---|---|---|---|---|---|---|---|\n`
    + R.snaps.map((s, i) => { const st = R.steps[i - 1]; return row([s.name, day(s.t), R.issueCounts[i].error, R.issueCounts[i].warn, st ? st.counts.changed : '', st ? st.counts.added : '', st ? st.counts.removed : '', st ? st.introduced.length : '', st ? st.fixed.length : '']); }).join('\n')
    + `\n\n## Steps\n` + R.steps.map(st => `\n### ${R.snaps[st.from].name} → ${R.snaps[st.to].name}\n\n${st.items.map(it => `- ${it.status}: ${it.kind} ${it.name}${it.from ? ` (from ${it.from})` : ''}`).join('\n') || 'No change.'}${st.introduced.length ? `\n\nIssues added:\n${st.introduced.map(i => `- ${i.sev}: ${i.title}`).join('\n')}` : ''}${st.fixed.length ? `\n\nIssues fixed:\n${st.fixed.map(i => `- ${i.title}`).join('\n')}` : ''}`).join('\n')
    + `\n\n## Objects that changed most\n\n${R.objects.slice(0, 30).map(o => `- ${o.kind} ${o.name}: ${o.changes} change${o.changes === 1 ? '' : 's'} (${o.states.join(', ')})`).join('\n')}\n`;
}
