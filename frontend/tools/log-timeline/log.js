/* ---------- 1. Log reading ----------
 * Reads BIG-IP syslog lines (/var/log/ltm, gtm, daemon.log; classic "Dec 18 06:12:03" or ISO
 * timestamps). Each line becomes an event; lines about pool members, nodes, pools, virtual
 * addresses and GTM objects also carry a subject and a state, which the timeline turns into
 * up and down periods. Times are kept as written in the log (no time zone conversion).
 */
const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
const SEV_WORD = { emerg: 0, alert: 1, crit: 2, err: 3, error: 3, warning: 4, warn: 4, notice: 5, info: 6, debug: 7 };
const SEV_NAME = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'];
const short = n => String(n || '').replace(/^\/Common\//, '');
const plural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const LINE = /^(?:<\d+>)?(?:(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})|(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+(?:(emerg|alert|crit|err|error|warning|warn|notice|info|debug)\s+)?([^\s:[]+)(?:\[(\d+)\])?:\s*(?:([0-9a-f]{8}):(\d):\s*)?(.*)$/i;
const STATE = s => { s = String(s).toLowerCase(); return /^(up|available|green|enabled|user-enabled)$/.test(s) ? 'up' : /^(down|red|unavailable|offline|forced down|forced offline|node down)$/.test(s) ? 'down' : /disabled|yellow/.test(s) ? 'disabled' : 'unknown'; };

function durText(ms) {
  if (!Number.isFinite(ms)) return '';
  const s = Math.round(ms / 1000); if (s < 60) return s + 's';
  const m = Math.floor(s / 60); if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60); if (h < 48) return `${h}h ${m % 60}m`;
  return `${Math.floor(h / 24)}d ${h % 24}h`;
}
const pad = n => String(n).padStart(2, '0');
const fmtTime = (t, withDate) => { const d = new Date(t); return (withDate ? `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` : '') + `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`; };
// "was up for 2hrs:1min:4sec" -> ms
function wasFor(t) { const m = /was (up|down|disabled|unchecked|checking)\s+for\s+([^\]]+)/i.exec(t); if (!m) return null; let ms = 0; for (const [, n, u] of m[2].matchAll(/(\d+)\s*(day|hr|min|sec)/gi)) ms += +n * { day: 864e5, hr: 36e5, min: 6e4, sec: 1e3 }[u.toLowerCase()]; return { state: STATE(m[1]), ms }; }
const lastError = t => { const m = /last error:\s*(?:\/[^:]+:\s*)?(.*?)\s*(?:@\d{4}\/\d|\]|$)/i.exec(t); return m ? m[1].replace(/\.$/, '').trim() : ''; };

// What the message says, if it is one we know.
function classify(e) {
  const t = e.text; let m;
  if ((m = /^Pool (\S+) member (\S+) monitor status (forced down|node down|up|down|unchecked|checking|disabled|enabled)/i.exec(t)))
    return { kind: 'member', key: `member ${m[1]} ${m[2]}`, label: `${short(m[1])} ${short(m[2])}`, group: m[1], state: STATE(m[3]), why: lastError(t) || (/forced down/i.test(m[3]) ? 'forced down' : /node down/i.test(m[3]) ? 'node down' : ''), was: wasFor(t) };
  if ((m = /^Pool (\S+) member (\S+) session status (\S+(?: \S+)?)/i.exec(t)))
    return { kind: 'member', key: `member ${m[1]} ${m[2]}`, label: `${short(m[1])} ${short(m[2])}`, group: m[1], state: /disabled/i.test(m[3]) ? 'disabled' : 'up', admin: true, why: 'session ' + m[3] };
  if ((m = /^Node (\S+) address (\S+) monitor status (up|down|unchecked|checking|forced down)/i.exec(t)))
    return { kind: 'node', key: `node ${m[1]}`, label: short(m[1]) === m[2] ? m[2] : `${short(m[1])} (${m[2]})`, state: STATE(m[3]), why: lastError(t), was: wasFor(t) };
  if ((m = /^Node (\S+) address (\S+) session status (\S+(?: \S+)?)/i.exec(t)))
    return { kind: 'node', key: `node ${m[1]}`, label: short(m[1]) === m[2] ? m[2] : `${short(m[1])} (${m[2]})`, state: /disabled/i.test(m[3]) ? 'disabled' : 'up', admin: true, why: 'session ' + m[3] };
  if ((m = /No members available for pool (\S+)/i.exec(t))) return { kind: 'pool', key: `pool ${m[1]}`, label: short(m[1]), state: 'down', why: 'no members available' };
  if ((m = /Pool (\S+) now has available members/i.exec(t))) return { kind: 'pool', key: `pool ${m[1]}`, label: short(m[1]), state: 'up' };
  if ((m = /^Virtual Address (\S+) general status changed from (\w+) to (\w+)/i.exec(t))) return { kind: 'vaddr', key: `vaddr ${m[1]}`, label: short(m[1]), state: STATE(m[3]) };
  if ((m = /^Virtual (\S+) has (?:become )?(available|unavailable)/i.exec(t))) return { kind: 'vs', key: `vs ${m[1]}`, label: short(m[1]), state: STATE(m[2]) };
  if ((m = /^(?:SNMP_TRAP:\s*)?(VS|Pool|Wide IP|Server|Data ?center|Link|Pool member)\s+(\S+)(?:\s+\([^)]*\))*\s+state change (\w+) --> (\w+)(?:\s*\((.*)\))?/i.exec(t))) {
    const ty = m[1].replace(/\s+/g, ' ');
    return { kind: 'gtm', key: `gtm ${ty.toLowerCase()} ${m[2]}`, label: `${ty} ${short(m[2])}`, state: STATE(m[4]), why: (m[5] || '').replace(/^\s*|\s*$/g, '') };
  }
  if ((m = /Monitor instance (\S+) (\S+) (\w+) --> (\w+)/i.exec(t))) return { kind: 'gtm', key: `gtm monitor ${m[2]}`, label: `Monitor ${short(m[1])} ${m[2]}`, state: STATE(m[4]), why: (/\(([^)]*)\)\s*$/.exec(t) || [0, ''])[1] };
  if ((m = /TCL error:\s*(\S+)\s*<(\w+)>\s*-\s*(.*)/i.exec(t))) return { kind: 'irule', rule: m[1], event: m[2], msg: m[3].replace(/\s+while executing[\s\S]*$/i, '').replace(/\s+invoked from[\s\S]*$/i, '') };
  if ((m = /SSL Handshake failed for (?:TCP|UDP) (\S+) -> (\S+)/i.exec(t))) return { kind: 'ssl', client: m[1], vip: m[2] };
  if (/^sod$/i.test(e.proc) || /traffic group|failover|HA (?:connection|group)/i.test(t)) {
    if ((m = /^(?:Active|Standby|Offline|Forced offline)\b(?: for traffic group (\S+))?/i.exec(t)) || (m = /(Active|Standby) for traffic group (\S+)/i.exec(t))) return { kind: 'failover', state: (/^(\w+)/.exec(m[0]) || [])[1], tg: (m[1] && /\//.test(m[1]) ? m[1] : m[2] || '').replace(/\.$/, '') };
    return { kind: 'failover' };
  }
  if (/AUDIT\s*-/.test(t) || /load sys config|save sys config|Configuration (?:loaded|saved)|config sync|ConfigSync/i.test(t)) {
    const u = /user\s+(\S+?)(?:\s|$|-)/.exec(t) || /user=(\S+)/.exec(t);
    return { kind: 'config', user: u ? u[1] : '', what: (/(?:cmd|command)=([^]*?)(?:$|\s+status=)/.exec(t) || /transaction #\d+ - (.*)/.exec(t) || [0, ''])[1].replace(/^object \d+ - /, '').slice(0, 200) };
  }
  return { kind: 'other' };
}

function parseLogs(text, opts = {}) {
  const lines = String(text || '').split(/\r?\n/), events = [], bad = [];
  let year = opts.year || new Date().getUTCFullYear(), lastMonth = -1, cont = null;
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i]; if (!ln.trim()) continue;
    const m = LINE.exec(ln);
    if (!m) { if (cont && /^\s/.test(ln)) { cont.text += ' ' + ln.trim(); continue; } if (bad.length < 2000) bad.push({ line: i + 1, text: ln.slice(0, 300) }); else bad.n = (bad.n || 0) + 1; continue; }
    let t;
    if (m[1]) {
      const mo = MONTHS[m[1].toLowerCase()]; if (mo === undefined) { bad.push({ line: i + 1, text: ln.slice(0, 300) }); continue; }
      if (lastMonth === 11 && mo === 0) year++;                  // logs that run over New Year
      lastMonth = mo; t = Date.UTC(year, mo, +m[2], +m[3], +m[4], +m[5]);
    } else t = Date.UTC(+m[6], +m[7] - 1, +m[8], +m[9], +m[10], +m[11]);
    const sevWord = m[13] ? SEV_WORD[m[13].toLowerCase()] : undefined, lvl = m[17] !== undefined ? +m[17] : undefined;
    const text = m[18];
    const sev = sevWord !== undefined ? sevWord : lvl !== undefined ? lvl : /\b(error|fail|failed|exceeded|denied)\b/i.test(text) ? 3 : 6;
    const e = { i: events.length, t, line: i + 1, host: m[12], sev, proc: m[14], pid: m[15] || '', id: m[16] || '', text };
    events.push(e); cont = e;
  }
  for (const e of events) Object.assign(e, classify(e));
  events.sort((a, b) => a.t - b.t || a.i - b.i);
  events.forEach((e, k) => { e.i = k; });            // ids follow time order, so A.events[id] is the event
  return { events, bad, lines: lines.length };
}

/* ---------- 2. Timelines and findings ---------- */
function analyse(L) {
  const ev = L.events, t0 = ev.length ? ev[0].t : 0, t1 = ev.length ? ev[ev.length - 1].t : 0;
  const subjects = new Map();
  for (const e of ev) {
    if (!e.key) continue;
    if (!subjects.has(e.key)) subjects.set(e.key, { key: e.key, kind: e.kind, label: e.label, group: e.group || '', events: [] });
    subjects.get(e.key).events.push(e);
  }
  // Periods: from one state change to the next. Before the first change, "was up for ..." tells the earlier state.
  for (const s of subjects.values()) {
    const seg = [], f = s.events[0];
    if (f.was) { const prev = f.t - f.was.ms; if (prev > t0) seg.push({ from: t0, to: prev, state: 'unknown' }); seg.push({ from: Math.max(t0, prev), to: f.t, state: f.was.state }); }
    else if (f.t > t0) seg.push({ from: t0, to: f.t, state: 'unknown' });
    let cur = null;
    for (const e of s.events) {
      if (cur && cur.state === e.state) { if (e.why && !cur.why) cur.why = e.why; continue; }
      if (cur) { cur.to = e.t; seg.push(cur); }
      cur = { from: e.t, to: t1, state: e.state, why: e.why || '', ev: e };
    }
    if (cur) { cur.to = t1; seg.push(cur); }
    s.seg = seg.filter(x => x.to >= x.from);
    s.down = s.seg.filter(x => x.state === 'down');
    s.downMs = s.down.reduce((a, x) => a + (x.to - x.from), 0);
    s.drops = s.events.filter((e, i, a) => e.state === 'down' && (i === 0 || a[i - 1].state !== 'down')).length;
    s.end = s.seg.length ? s.seg[s.seg.length - 1].state : 'unknown';
  }
  const findings = [], add = (sev, title, detail, at, keys = [], extra = {}) => findings.push({ sev, title, detail, at, keys, ...extra });

  // Pool outages: an explicit "no members available", or every member of a pool down at the same time.
  const pools = new Map();
  for (const s of subjects.values()) if (s.kind === 'member') (pools.get(s.group) || pools.set(s.group, []).get(s.group)).push(s);
  const outages = [];
  for (const s of subjects.values()) if (s.kind === 'pool') for (const d of s.down) outages.push({ pool: s.key.slice(5), from: d.from, to: d.to, open: d.to === t1 && s.end === 'down', keys: [s.key] });
  for (const [pool, ms] of pools) {
    if (outages.some(o => o.pool === pool) || ms.length < 2) continue;      // with one member seen, the rest of the pool is unknown
    const pts = [...new Set(ms.flatMap(s => s.seg.flatMap(x => [x.from, x.to])))].sort((a, b) => a - b);
    let start = null;
    for (const p of pts) {
      const allDown = ms.every(s => { const x = s.seg.find(y => y.from <= p && p < y.to); return x && (x.state === 'down' || x.state === 'disabled'); }) && ms.some(s => s.seg.some(y => y.from <= p && p < y.to && y.state === 'down'));
      if (allDown && start === null) start = p; else if (!allDown && start !== null) { outages.push({ pool, from: start, to: p, open: false, keys: ms.map(s => s.key), derived: true }); start = null; }
    }
    if (start !== null) outages.push({ pool, from: start, to: t1, open: true, keys: ms.map(s => s.key), derived: true });
  }
  const configs = ev.filter(e => e.kind === 'config');
  for (const o of outages) {
    const before = configs.filter(c => c.t <= o.from && o.from - c.t <= 10 * 6e4);
    add('error', `Pool ${short(o.pool)} had no available members${o.open ? ' (still down at the end of the log)' : ` for ${durText(o.to - o.from)}`}`,
      `${fmtTime(o.from)} to ${o.open ? 'end of log' : fmtTime(o.to)}.${o.derived ? ' Every member in this log was down at once.' : ''} Clients of virtual servers that use it got resets or the fallback page.${before.length ? ` ${plural(before.length, 'config change')} in the 10 minutes before: ${before.slice(-3).map(c => `${fmtTime(c.t)}${c.user ? ' by ' + c.user : ''}`).join(', ')}.` : ''}`,
      o.from, o.keys, { to: o.to, related: before.map(c => c.i) });
  }
  // Flapping: three or more drops within 15 minutes.
  for (const s of subjects.values()) {
    const drops = s.events.filter((e, i, a) => e.state === 'down' && (i === 0 || a[i - 1].state !== 'down'));
    let best = 0, at = 0;
    for (let i = 0; i < drops.length; i++) { let j = i; while (j + 1 < drops.length && drops[j + 1].t - drops[i].t <= 15 * 6e4) j++; if (j - i + 1 > best) { best = j - i + 1; at = drops[i].t; } }
    if (best >= 3) {
      const why = [...new Set(s.down.map(d => d.why).filter(Boolean))];
      add('warn', `${s.label} is flapping: down ${best} times in 15 minutes`, `${plural(s.drops, 'drop')} in the whole log, down for ${durText(s.downMs)} in total.${why.length ? ' Reasons: ' + why.slice(0, 3).join('; ') + '.' : ''} A monitor timeout that is too short, a slow health page or an overloaded server usually causes this.`, at, [s.key]);
    }
  }
  // Long or open downtime
  const longest = [...subjects.values()].filter(s => s.downMs && !findings.some(f => f.keys.length === 1 && f.keys[0] === s.key)).sort((a, b) => b.downMs - a.downMs);
  for (const s of longest.slice(0, 6)) {
    const why = [...new Set(s.down.map(d => d.why).filter(Boolean))];
    add(s.end === 'down' || (s.kind === 'gtm' && /^(Pool|Wide IP)/.test(s.label)) ? 'warn' : 'info', `${s.label} was down for ${durText(s.downMs)}${s.end === 'down' ? ' and is still down at the end of the log' : ''}`, `${plural(s.drops, 'drop')}.${why.length ? ' Reasons: ' + why.slice(0, 3).join('; ') + '.' : ''}`, s.down[0].from, [s.key]);
  }
  // Failovers
  const fo = ev.filter(e => e.kind === 'failover' && e.state);
  if (fo.length) add('error', `${plural(fo.length, 'failover state change')}`, fo.slice(0, 8).map(e => `${fmtTime(e.t)} ${e.host}: ${e.state}${e.tg ? ' for ' + short(e.tg) : ''}`).join('; ') + (fo.length > 8 ? '; and more' : '') + '.', fo[0].t, [], { related: fo.map(e => e.i) });
  const ha = ev.filter(e => e.kind === 'failover' && !e.state && e.sev <= 4);
  if (ha.length) add('warn', `${plural(ha.length, 'high availability warning')}`, ha.slice(0, 3).map(e => `${fmtTime(e.t)} ${e.text}`).join(' | '), ha[0].t, [], { related: ha.map(e => e.i) });
  // iRule errors grouped by rule, event and message shape
  const tcl = new Map(); for (const e of ev.filter(e => e.kind === 'irule')) { const k = `${e.rule}|${e.event}|${tmpl(e.msg)}`; (tcl.get(k) || tcl.set(k, []).get(k)).push(e); }
  for (const l of tcl.values()) add('warn', `iRule ${short(l[0].rule)} fails in ${l[0].event} (${plural(l.length, 'time')})`, `${l[0].msg}. Each Tcl error resets that connection. First ${fmtTime(l[0].t)}, last ${fmtTime(l[l.length - 1].t)}.`, l[0].t, [], { related: l.map(e => e.i) });
  // SSL handshake failures per virtual server
  const ssl = new Map(); for (const e of ev.filter(e => e.kind === 'ssl')) (ssl.get(e.vip) || ssl.set(e.vip, []).get(e.vip)).push(e);
  for (const [vip, l] of ssl) {
    const clients = new Map(); for (const e of l) { const c = e.client.replace(/[:.]\d+$/, ''); clients.set(c, (clients.get(c) || 0) + 1); }
    const top = [...clients].sort((a, b) => b[1] - a[1]);
    add(l.length >= 10 ? 'warn' : 'info', `${plural(l.length, 'SSL handshake failure')} on ${vip}`, `From ${plural(clients.size, 'client')}${top.length ? `, most from ${top.slice(0, 3).map(([c, n]) => `${c} (${n})`).join(', ')}` : ''}. Old clients, a cipher or TLS version mismatch, or scanners are the usual cause.`, l[0].t, [], { related: l.map(e => e.i) });
  }
  // Repeated warnings and errors that no rule above explains
  const known = new Set(['member', 'node', 'pool', 'vaddr', 'vs', 'gtm', 'irule', 'ssl', 'failover']);
  const rep = new Map(); for (const e of ev.filter(e => e.sev <= 4 && !known.has(e.kind))) { const k = `${e.proc}|${tmpl(e.text)}`; (rep.get(k) || rep.set(k, []).get(k)).push(e); }
  for (const l of [...rep.values()].filter(l => l.length >= 3).sort((a, b) => b.length - a.length).slice(0, 8)) add(l[0].sev <= 3 ? 'warn' : 'info', `Repeated ${SEV_NAME[l[0].sev]} from ${l[0].proc} (${plural(l.length, 'time')})`, l[0].text.slice(0, 300), l[0].t, [], { related: l.map(e => e.i) });
  if (configs.length) add('info', `${plural(configs.length, 'config change')}`, configs.slice(0, 6).map(c => `${fmtTime(c.t)}${c.user ? ' ' + c.user : ''}${c.what ? ': ' + c.what.slice(0, 80) : ''}`).join('; ') + (configs.length > 6 ? '; and more' : '') + '.', configs[0].t, [], { related: configs.map(e => e.i) });
  if (L.bad.length) add('info', `${plural(L.bad.length + (L.bad.n || 0), 'line')} not in syslog format`, `First: line ${L.bad[0].line}: ${L.bad[0].text.slice(0, 160)}`, null, []);
  const rank = { error: 0, warn: 1, info: 2 };
  findings.sort((a, b) => rank[a.sev] - rank[b.sev] || (a.at || 0) - (b.at || 0));
  const hosts = [...new Set(ev.map(e => e.host))];
  return { ...L, t0, t1, subjects: [...subjects.values()], findings, hosts };
}
const tmpl = s => String(s).replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?:[:.%]\d+)*\b/g, '<ip>').replace(/\b[0-9a-f]{8,}\b/gi, '<hex>').replace(/\d+/g, '#').slice(0, 160);

/* Buckets for the histogram: about 60 to 120 across the range. */
function buckets(events, a, b) {
  const steps = [1, 5, 15, 30, 60, 300, 900, 1800, 3600, 10800, 21600, 43200, 86400].map(s => s * 1000), span = Math.max(1000, b - a);
  const size = steps.find(s => span / s <= 100) || 86400e3 * Math.ceil(span / 100 / 86400e3), start = Math.floor(a / size) * size, n = Math.max(1, Math.ceil((b - start + 1) / size));
  const bins = Array.from({ length: n }, (_, i) => ({ from: start + i * size, to: start + (i + 1) * size, err: 0, warn: 0, info: 0 }));
  for (const e of events) { if (e.t < a || e.t > b) continue; const k = Math.min(n - 1, Math.floor((e.t - start) / size)); bins[k][e.sev <= 3 ? 'err' : e.sev === 4 ? 'warn' : 'info']++; }
  return { size, bins };
}

function exportFindings(A) {
  const s = A.findings.map(f => `- **${f.sev === 'error' ? 'Error' : f.sev === 'warn' ? 'Warning' : 'Note'}**${f.at ? ` (${fmtTime(f.at, true)})` : ''}: ${f.title}\n  ${f.detail}`).join('\n');
  return `# Log timeline findings\n\n${plural(A.events.length, 'event')} from ${A.hosts.join(', ') || 'no hosts'}, ${A.events.length ? `${fmtTime(A.t0, true)} to ${fmtTime(A.t1, true)}` : 'no time range'} (times as written in the log).\n\n${s || 'No findings.'}\n`;
}
const csvCell = v => /[",\n]/.test(String(v)) ? '"' + String(v).replace(/"/g, '""') + '"' : String(v);
const exportCsv = events => 'time,host,severity,process,message_id,message\n' + events.map(e => [fmtTime(e.t, true), e.host, SEV_NAME[e.sev], e.proc, e.id, e.text].map(csvCell).join(',')).join('\n') + '\n';
