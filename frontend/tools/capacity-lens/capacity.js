/* ---------- CapacityLens ----------
 * Reads the same `tmsh show` commands taken at several times, turns them into series, fits a trend that a few odd
 * points cannot pull away, and says when a series reaches its limit, as a range. It names no date when the data does
 * not carry one: too few snapshots, no clear growth, or a date more than three times as far ahead as the data goes back.
 */
const DAY = 864e5, HOST = /^[\w][\w.-]{0,252}$/, bareName = n => String(n || '').replace(/^\/?(?:[^/\s]+\/)*(?=[^/\s])/, '');
const cnt = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const MON = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
const MULT = { '': 1, K: 1e3, M: 1e6, G: 1e9, T: 1e12, P: 1e15, E: 1e18 };
// "45.1K" is only known to the nearest 100: e is how far the real number can be from v.
function readNum(s) { const m = /^(\d+)(?:\.(\d+))?([KMGTPE]?)$/.exec(s || ''); if (!m) return null; const k = MULT[m[3]]; return { v: +`${m[1]}.${m[2] || 0}` * k, e: m[3] ? k / 10 ** (m[2] || '').length / 2 : 0 }; }

/* When a snapshot was taken: our own marker, or the output of `date`. wall is the box's own clock, for "Max(since …)". */
function readTime(line) {
  let m = /^### CAPACITY (\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(Z|[+-]\d\d:?\d\d)?(?:\s+(\S+))?\s*$/.exec(line);
  if (m) { const wall = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]), z = /^([+-])(\d\d):?(\d\d)$/.exec(m[7] || ''); return Number.isNaN(wall) ? null : { wall, t: wall - (z ? (z[1] === '-' ? -1 : 1) * (+z[2] * 60 + +z[3]) * 6e4 : 0), host: HOST.test(m[8] || '') ? m[8] : '', mark: true }; }
  m = /^(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat),? +(?:([A-Z][a-z]{2}) +(\d{1,2})|(\d{1,2}) +([A-Z][a-z]{2})) +(?:(\d{4}) +)?(\d{1,2}):(\d\d):(\d\d)(?: +(AM|PM))?(?: +([A-Z]{2,5}|[+-]\d{2,4}))?(?: +(\d{4}))?\s*$/.exec(line);
  if (!m) return null; const mo = MON[(m[1] || m[4]).toLowerCase()], y = m[5] || m[11]; if (mo === undefined || !y) return null;
  const h = m[9] ? +m[6] % 12 + (m[9] === 'PM' ? 12 : 0) : +m[6], wall = Date.UTC(+y, mo, +(m[2] || m[3]), h, +m[7], +m[8]); return { wall, t: wall, host: '', zone: m[10] || '' };
}
const HEAD = /^[\s|]*(Ltm::(?:Virtual Server|Pool Member|Pool|SNAT Translation|SNAT Pool|Node)|CM::Failover Status|Sys::Performance[^:]*|[A-Z]\w+::[A-Z][\w ]*?)\s*(?::\s*(.*?))?\s*$/i;

function readSnapshots(text) {
  const L = String(text || '').split(/\r?\n/), snaps = []; let S = null, cur = null, pool = '', part = '', group = '', since = NaN, lost = 0, zones = new Set(), limitM = 0;
  const start = T => { S = { ...T, vs: new Map(), members: new Map(), snat: new Map(), perf: new Map(), standby: false, n: 0 }; snaps.push(S); cur = null; pool = part = group = ''; };
  for (const raw of L) {
    if (raw.length > 400) continue;
    const T = /^(### CAP|[SMTWF][a-z]{2},? )/.test(raw) ? readTime(raw) : null; if (T) { if (T.zone) zones.add(T.zone); if (T.mark || !S || S.n) start(T); else Object.assign(S, S.mark ? {} : T); continue; }
    let m = /^### PARTITION ([\w.-]+)\s*$/.exec(raw); if (m) { part = m[1]; cur = null; continue; }
    if ((m = /\b(\d+(?:\.\d+)?) ?([MG])bps\b/i.exec(raw)) && /licen|VE|virtual edition|throughput/i.test(raw) && !cur) { limitM = Math.max(limitM, +m[1] * (m[2].toUpperCase() === 'G' ? 1000 : 1)); continue; }
    const h = raw.includes('::') && HEAD.exec(raw);
    if (h) {
      if (!S) { lost++; continue; } const kind = h[1].toLowerCase(), name = (h[2] || '').replace(/\s*\(.*\)$/, ''), full = n => n.startsWith('/') ? n : n.includes('/') ? '/' + n : part ? `/${part}/${n}` : n; cur = null; group = '';
      const put = (map, k) => { cur = map.get(k) || {}; map.set(k, cur); S.n++; };
      if (kind === 'ltm::virtual server') put(S.vs, full(name)); else if (kind === 'ltm::pool') { pool = full(name); cur = { skip: true }; }
      else if (kind === 'ltm::pool member') { const w = name.split(/\s+/); put(S.members, `${w.length > 1 ? full(w[0]) : pool}|${w[w.length - 1]}`); }
      else if (kind === 'ltm::snat translation') put(S.snat, full(name)); else if (kind.startsWith('sys::performance')) { cur = { perf: true }; S.n++; } else if (kind === 'cm::failover status') cur = { fail: true };
      continue;
    }
    if (!S || !cur || cur.skip) continue; const line = raw.replace(/^[\s|]*/, '').trimEnd();
    if (cur.fail) { if (/^Status\s+(STANDBY|OFFLINE|FORCED OFFLINE)\b/i.test(line)) S.standby = true; continue; }
    if (cur.perf) {
      if ((m = /^(.+?)\s{2,}Current\s+Average\s+Max(?:\(since (\d\d)\/(\d\d)\/(\d\d) (\d\d):(\d\d):(\d\d)\))?\s*$/.exec(line))) { group = m[1].trim(); since = m[2] ? Date.UTC(2000 + +m[4], +m[2] - 1, +m[3], +m[5], +m[6], +m[7]) : NaN; continue; }
      if (group && (m = /^(.+?)\s{2,}([\d.]+[KMGTPE]?)\s+([\d.]+[KMGTPE]?)\s+([\d.]+[KMGTPE]?)\s*$/.exec(line))) { const a = readNum(m[2]), b = readNum(m[4]); if (a) S.perf.set(`${group}|${m[1].trim()}`, { now: a.v, max: b ? b.v : a.v, since }); }
      continue;
    }
    if ((m = /^(Bits In|Bits Out|Current Connections|Maximum Connections|Total Connections)\s+([\d.]+[KMGTPE]?)\b/.exec(line))) { const k = { 'Bits In': 'in', 'Bits Out': 'out', 'Current Connections': 'cur', 'Maximum Connections': 'max', 'Total Connections': 'tot' }[m[1]]; if (cur[k] === undefined) { const x = readNum(m[2]); if (x) cur[k] = x; } }
  }
  const boxes = new Map(); for (const s of snaps.filter(s => s.n)) (boxes.get(s.host) || boxes.set(s.host, []).get(s.host)).push(s);
  for (const [h, l] of boxes) { l.sort((a, b) => a.t - b.t); boxes.set(h, l.filter((s, i) => !i || s.t !== l[i - 1].t)); }
  return { boxes, count: [...boxes.values()].reduce((n, l) => n + l.length, 0), empty: snaps.filter(s => !s.n).length, lost, zones: [...zones], license: limitM };
}

/* ---------- Trend: the median of all slopes (Theil-Sen), with a 90% range from their order ---------- */
const median = a => { const s = [...a].sort((x, y) => x - y), n = s.length; return n ? n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2 : NaN; };
const quant = (a, q) => { const s = [...a].sort((x, y) => x - y), i = (s.length - 1) * q, f = Math.floor(i); return s[f] + (s[Math.min(f + 1, s.length - 1)] - s[f]) * (i - f); };
/* Load has a daily shape, so with several snapshots a day only each day's highest one is used. The capacity runs out at the peak. */
function peaks(pts) {
  const days = new Map(); for (const p of pts) { const d = Math.floor((p.w ?? p.t) / DAY); (days.get(d) || days.set(d, []).get(d)).push(p); }
  const L = [...days.entries()].sort((a, b) => a[0] - b[0]).map(x => x[1]), per = median(L.map(l => l.length)); if (L.length < 5 || per < 2) return { pts: thin(pts), daily: false };
  const full = L.filter((l, i) => (i && i < L.length - 1) || l.length >= per * 0.75); return { pts: full.map(l => l.reduce((a, b) => b.y > a.y ? b : a)), daily: true };
}
function thin(p) { if (p.length <= 400) return p; const k = Math.ceil(p.length / 400), o = []; for (let i = 0; i < p.length; i += k) o.push(p.slice(i, i + k).reduce((a, b) => b.y > a.y ? b : a)); return o; }
function trend(pts) {
  const n = pts.length; if (n < 3) return null; const s = []; for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) if (pts[j].t > pts[i].t) s.push((pts[j].y - pts[i].y) / ((pts[j].t - pts[i].t) / DAY)); if (!s.length) return null;
  s.sort((a, b) => a - b); const N = s.length, C = 1.645 * Math.sqrt(n * (n - 1) * (2 * n + 5) / 18), pick = i => s[Math.max(0, Math.min(N - 1, Math.round(i)))];
  const slope = median(s), t0 = median(pts.map(p => p.t)), y0 = median(pts.map(p => p.y - slope * (p.t - t0) / DAY)), rest = pts.map(p => p.y - y0 - slope * (p.t - t0) / DAY);
  return { slope, lo: pick((N - C) / 2 - 1), hi: pick((N + C) / 2), t0, y0, top: Math.max(0, quant(rest, 0.9)), n, span: (pts[n - 1].t - pts[0].t) / DAY };
}
const AHEAD = 3;
function forecast(all, limit) {
  const { pts, daily } = peaks(all), last = all[all.length - 1], peak = Math.max(...all.map(p => p.y)), F = { pts, daily, last, peak, limit, use: limit ? peak / limit : 0, T: null, kind: '', early: NaN, mid: NaN, late: NaN };
  const T = F.T = trend(pts), span = (last.t - all[0].t) / DAY; F.span = span; F.horizon = last.t + AHEAD * span * DAY;
  if (limit && peak >= limit) { F.kind = 'reached'; F.at = all.find(p => p.y >= limit).t; return F; }
  if (!T || T.n < 5 || span < 3) { F.kind = 'few'; return F; }
  const when = s => s > 0 ? Math.max(last.t, T.t0 + (limit - T.top - T.y0) / s * DAY) : Infinity;
  F.grow = T.lo > 0 ? 'up' : T.hi < 0 ? 'down' : 'flat'; if (!limit) { F.kind = F.grow; return F; }
  F.early = when(T.hi); F.mid = when(T.slope); F.late = when(T.lo);
  F.kind = F.grow === 'up' ? F.mid <= F.horizon ? 'date' : 'beyond' : F.grow === 'down' ? 'down' : F.early <= F.horizon ? 'unclear' : 'flat'; return F;
}

/* ---------- Series and limits ---------- */
function snatAddresses(M, v, ip) {       // the addresses this virtual server connects from, to this server
  if (v.snat.type === 'automap') { const f = [...M.selfs.values()].filter(s => s.floating && s.net && s.net.bits === ip.bits), near = f.filter(s => LTM.ipIn(ip, s.net)); return { list: (near.length ? near : f).map(s => s.ip), auto: true }; }
  if (v.snat.pool) { const p = M.snatpools.get('snat:' + v.snat.pool); return { list: p ? p.members.map(x => bareName(x).replace(/%\d+$/, '')).filter(a => { const q = LTM.parseIp(a); return q && q.bits === ip.bits; }) : [], pool: v.snat.pool }; }
  return null;
}
function analyze(R, M, o = {}) {
  const ports = o.ports || 64512, items = [], growth = [], notes = [], many = R.boxes.size > 1;
  const cfg = M ? { vs: new Map(), mem: new Map() } : null, idx = (map, full, v) => { map.set(full, v); const b = full.split('|').map(bareName).join('|'); map.set(b, map.has(b) && map.get(b) !== v ? null : v); };
  if (M) { for (const v of M.vss.values()) if (!v.ghost) idx(cfg.vs, v.name, v); for (const p of M.pools.values()) if (!p.ghost) for (const m of p.members) idx(cfg.mem, `${p.name}|${m.key}`, { p, m }); }
  const find = (map, k) => map.get(k) || map.get(k.split('|').map(bareName).join('|')) || null;
  for (const [host, all] of R.boxes) {
    const at = many ? ` on ${host || 'the box without a name'}` : '', S = all.filter(s => !s.standby), off = all.length - S.length; if (off) notes.push(`${cnt(off, 'snapshot')}${at} ${off === 1 ? 'was' : 'were'} taken while the box was standby and ${off === 1 ? 'is' : 'are'} left out.`); if (!S.length) continue;
    const add = (id, kind, title, unit, pts, limit, what, more = {}) => { if (pts.length) items.push({ id: `${host}/${id}`, host, kind, title: title + at, unit, limit, what, pts, F: forecast(pts, limit), ...more }); };
    // Whole box
    const perf = (g, l) => S.flatMap(s => { const p = [...s.perf].find(([k]) => g.test(k.split('|')[0]) && l.test(k.split('|')[1])); if (!p) return []; const x = p[1], win = s.wall - x.since; return [{ t: s.t, w: s.wall, y: win >= 0 && win <= 1.05 * DAY ? Math.max(x.max, x.now) : x.now }]; });
    const tIn = perf(/^Throughput\(bits\)/, /^In$/), tOut = perf(/^Throughput\(bits\)/, /^Out$/), out = new Map(tOut.map(p => [p.t, p.y])), busy = tIn.map(p => ({ ...p, y: Math.max(p.y, out.get(p.t) || 0) }));
    add('throughput', 'box', 'Throughput', 'bit/s', busy, o.mbps ? o.mbps * 1e6 : 0, 'the licensed throughput', { hint: 'The busier direction, in or out, as "show sys performance" gives it. Check with F5 how your licence is measured.', wants: o.mbps ? '' : 'Enter the licensed throughput to get a date.' });
    add('conns', 'box', 'Active connections', 'connections', perf(/^Active Connections/, /^Connections$/), o.conns || 0, 'the most connections this platform takes', { wants: o.conns ? '' : 'Enter the platform maximum from its data sheet to get a date.' });
    add('mem', 'box', 'TMM memory', '%', perf(/^Memory Used/, /^TMM Memory/), 85, 'the level where BIG-IP starts to drop idle connections', { hint: '85% is where the default eviction policy starts. Yours may be set differently.' });
    add('cpu', 'box', 'CPU', '%', perf(/^System CPU/, /^Utilization/), 100, 'full use', {});
    // Virtual servers, members and nodes
    const series = pick => { const m = new Map(); for (const s of S) for (const [k, v] of pick(s)) if (v.cur) (m.get(k) || m.set(k, []).get(k)).push({ t: s.t, w: s.wall, y: v.cur.v }); return m; };
    const vsC = series(s => s.vs), memC = series(s => s.members), nodeSum = new Map(), dest = new Map();
    for (const [k, pts] of vsC) { const v = cfg && find(cfg.vs, k); if (v && v.connLimit) add(`vs:${k}`, 'limit', `Virtual server ${bareName(k)}`, 'connections', pts, v.connLimit, 'its connection limit', { hint: 'At the limit BIG-IP takes no new connections for this virtual server.' }); }
    if (cfg) for (const [k, pts] of memC) {
      const x = find(cfg.mem, k); if (!x) continue; const n = M.nodes.get(x.m.nodeId);
      if (x.m.connLimit) add(`mem:${k}`, 'limit', `Pool member ${bareName(k.split('|')[1])} in ${bareName(k.split('|')[0])}`, 'connections', pts, x.m.connLimit, 'its connection limit', { hint: 'At the limit new connections go to the other members.' });
      const sum = (map, id, extra) => { const e = map.get(id) || { ...extra, by: new Map(), pools: new Set() }; map.set(id, e); e.pools.add(x.p); for (const p of pts) { const q = e.by.get(p.t) || { t: p.t, w: p.w, y: 0 }; q.y += p.y; e.by.set(p.t, q); } };
      if (n && n.connLimit) sum(nodeSum, n.id, { n }); const ip = LTM.parseIp(x.m.ip || ''); if (ip && x.m.port) sum(dest, `${x.m.ip}:${x.m.port}`, { ip, port: x.m.port });
    }
    for (const [id, e] of nodeSum) add(id, 'limit', `Node ${bareName(e.n.name)}`, 'connections', [...e.by.values()].sort((a, b) => a.t - b.t), e.n.connLimit, 'its connection limit', {});
    // SNAT: the ports of one address are counted per destination, so each server is its own limit.
    if (cfg) {
      const used = new Map(); for (const v of M.vss.values()) if (!v.ghost && !v.disabled) for (const p of [v.pool, ...v.policies.flatMap(n => { const P = M.policies.get('policy:' + n); return P ? P.rules.flatMap(r => r.acts.map(a => a.pool)) : []; }), ...v.rules.flatMap(n => { const r = M.rules.get('rule:' + n); return r && r.an ? [...(r.an.pools || [])].map(x => typeof x === 'string' ? x : x.name) : []; })].filter(Boolean)) (used.get(p) || used.set(p, new Set()).get(p)).add(v);
      for (const [d, e] of dest) {
        const vs = [...new Set([...e.pools].flatMap(p => [...(used.get(p.name) || [])]))]; if (!vs.length) continue; const A = vs.map(v => snatAddresses(M, v, e.ip)); if (A.some(a => !a) || A.some(a => !a.list.length)) continue; const list = [...new Set(A.flatMap(a => a.list))];
        add(`snat:${d}`, 'snat', `SNAT ports towards ${d}`, 'connections', [...e.by.values()].sort((a, b) => a.t - b.t), list.length * ports, `the ports of ${list.length === 1 ? 'the SNAT address' : `the ${list.length} SNAT addresses`}`, { addrs: list, auto: A.some(a => a.auto), hint: `${list.slice(0, 6).join(', ')}${list.length > 6 ? ` and ${list.length - 6} more` : ''}${A.some(a => a.auto) ? ' (automap: the floating self IPs)' : ''}, ${ports.toLocaleString('en-US')} ports each, counted per server address and port. This assumes the connections spread evenly over the addresses.` });
      }
      const twice = new Map(); for (const p of M.snatpools.values()) for (const x of new Set(p.members)) twice.set(x, (twice.get(x) || 0) + 1); const d = [...twice].filter(x => x[1] > 1).map(x => bareName(x[0])); if (d.length) notes.push(`${d.slice(0, 4).join(', ')} ${d.length === 1 ? 'is' : 'are'} in more than one SNAT pool. "show ltm snat-translation" then counts connections more than once (F5 K000137205), so its numbers are too high.`);
    }
    // One address on its own, whatever it connects to: only a problem when nearly everything goes to one server.
    const known = new Set(items.filter(i => i.host === host && i.addrs).flatMap(i => i.addrs));
    for (const [k, pts] of series(s => s.snat)) if (!known.has(bareName(k))) add(`tr:${k}`, 'addr', `SNAT address ${bareName(k)}`, 'connections', pts, ports, 'the ports towards a single server', { hint: 'All servers together. The ports count per server address and port, so an address used for several servers can go above this.' });
    // Rates from counters
    let resets = 0, rough = 0;
    for (const k of vsC.keys()) {
      const rate = (f, u) => { const o = []; let p = null; for (const s of S) { const x = s.vs.get(k), c = x && x[f]; if (!c) continue; if (p && s.t > p.t) { const d = c.v - p.c.v; if (d < 0) resets++; else if (c.e + p.c.e > 0.1 * d && c.e) rough++; else o.push({ t: s.t, w: s.wall, y: d / ((s.t - p.t) / 1000) }); } p = { t: s.t, c }; } return { unit: u, pts: o }; };
      const io = [rate('in', 'bit/s'), rate('out', 'bit/s')].filter(x => x.pts.length).sort((a, b) => Math.max(...b.pts.map(p => p.y)) - Math.max(...a.pts.map(p => p.y)))[0];
      growth.push({ id: `${host}/${k}`, host, name: k, conns: forecast(vsC.get(k), 0), cp: vsC.get(k), rate: io ? forecast(io.pts, 0) : null, neu: (r => r.pts.length ? forecast(r.pts, 0) : null)(rate('tot', '/s')) });
    }
    if (resets) notes.push(`Counters${at} went back ${cnt(resets, 'time')} (a restart or "reset-stats"). Those intervals are left out.`); if (rough) notes.push(`${cnt(rough, 'interval')}${at} could not be used for rates, because tmsh shortened the numbers ("1.2G"). Add "raw" to the command.`);
  }
  const RK = { reached: 0, date: 1, unclear: 3, beyond: 4, few: 5, flat: 6, down: 7, up: 8 }, rank = i => !i.limit ? 9 : i.F.kind !== 'reached' && i.F.use >= 0.8 && RK[i.F.kind] > 2 ? 2 : RK[i.F.kind];
  items.sort((a, b) => rank(a) - rank(b) || (a.F.kind === 'date' ? a.F.mid - b.F.mid : 0) || b.F.use - a.F.use || a.title.localeCompare(b.title));
  const perWeek = F => F && F.T && F.grow === 'up' ? F.T.slope * 7 / Math.max(1e-9, F.T.y0) : F && F.grow === 'down' ? F.T.slope * 7 / Math.max(1e-9, F.T.y0) : 0; for (const g of growth) g.week = perWeek(g.conns); growth.sort((a, b) => b.week - a.week || b.conns.peak - a.conns.peak);
  if (R.zones.length > 1) notes.push(`The snapshots name different time zones (${R.zones.join(', ')}). Their times are read as they stand.`);
  if (R.empty) notes.push(`${cnt(R.empty, 'time stamp')} had no output this page can read after ${R.empty === 1 ? 'it' : 'them'}.`);
  return { items, growth, notes, rank };
}

/* ---------- Words ---------- */
const MN = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split(' ');
const day = t => { const d = new Date(t); return `${d.getUTCDate()} ${MN[d.getUTCMonth()]} ${d.getUTCFullYear()}`; };
function amount(y, unit) { if (unit === '%') return `${Math.round(y)}%`; const s = y >= 1e9 ? [y / 1e9, 'G'] : y >= 1e6 ? [y / 1e6, 'M'] : unit === 'bit/s' && y >= 1e3 ? [y / 1e3, 'k'] : null; const n = s ? `${+s[0].toFixed(s[0] < 10 ? 2 : s[0] < 100 ? 1 : 0)}${unit === 'bit/s' ? ' ' : ''}${s[1]}` : Math.round(y).toLocaleString('en-US'); return unit === 'bit/s' ? `${n}${s ? '' : ' '}bit/s` : n; }
function verdict(i) {
  const F = i.F, u = Math.round(F.use * 100), room = `The highest value seen is ${amount(F.peak, i.unit)}${i.limit ? `, ${u}% of ${i.what} (${amount(i.limit, i.unit)})` : ''}.`, far = Math.round(F.span * AHEAD), step = F.T && `${F.T.slope < 0 ? 'falls' : 'grows'} by about ${amount(Math.abs(F.T.slope * 7), i.unit === '%' ? '' : i.unit)}${i.unit === '%' ? ' points' : i.unit === 'connections' ? ' connections' : ''} a week`;
  if (!i.limit) return { tone: 'info', head: F.kind === 'few' ? 'No trend yet' : F.kind === 'up' ? 'Growing' : F.kind === 'down' ? 'Shrinking' : 'No clear growth', text: `${room} ${F.kind === 'up' || F.kind === 'down' ? `It ${step}. ` : ''}${i.wants || ''}`.trim() };
  const tight = F.use >= 0.8 ? 'warn' : 'ok';
  switch (F.kind) {
    case 'reached': return i.kind === 'addr' ? { tone: 'warn', head: 'More than one server can take', text: `${room} That is fine when the connections go to several servers. Load the config to see it per server.` } : { tone: 'bad', head: `Limit reached on ${day(F.at)}`, text: room };
    case 'few': return { tone: tight === 'warn' ? 'warn' : 'info', head: 'Too few snapshots for a date', text: `${room} A trend needs at least 5 snapshots over 3 days; two weeks are better.` };
    case 'date': { const d = (F.mid - F.last.t) / DAY, e = F.early, l = F.late; return { tone: d <= 30 ? 'bad' : 'warn', head: `Reaches the limit around ${day(F.mid)}`, text: `It ${step}. The data fits any date from ${day(e)} to ${l <= F.horizon + 1 ? day(l) : `after ${day(F.horizon)}`}. ${room}` }; }
    case 'beyond': return { tone: tight, head: `Not within ${cnt(far, 'day')}`, text: `It ${step}, but with ${cnt(Math.round(F.span), 'day')} of data this page looks no further than ${day(F.horizon)}.${F.early <= F.horizon ? ` At the fastest growth the data allows, it is ${day(F.early)}.` : ''} ${room}` };
    case 'unclear': return { tone: 'warn', head: 'No clear growth, but not ruled out', text: `The values go up and down too much to call it growth. At the fastest growth the data allows, the limit comes on ${day(F.early)}. ${room}` };
    case 'down': return { tone: tight, head: 'Shrinking', text: `It ${step}. ${room}` };
    default: return { tone: tight, head: tight === 'warn' ? 'Steady, but close to the limit' : 'Steady', text: `No clear growth. ${room}` };
  }
}
const COLLECT = `#!/bin/bash
# Written by CapacityLens. It only reads: "tmsh show" and nothing else.
# Each run adds one snapshot to /shared/capacity/<hostname>.txt
d=/shared/capacity; mkdir -p "$d"; h=$(hostname); f="$d/$h.txt"
# Stop before the file gets large (200 MB).
[ -f "$f" ] && [ "$(stat -c %s "$f")" -gt 200000000 ] && exit 0
keep='Ltm::|Bits In|Bits Out|Current Connections|Total Connections'
{
  echo "### CAPACITY $(date +%Y-%m-%dT%H:%M:%S%z) $h"
  tmsh -q show cm failover-status
  tmsh -q show sys performance all-stats raw
  for p in $(tmsh -q list auth partition one-line | awk '{print $3}'); do
    echo "### PARTITION $p"
    tmsh -q -c "cd /$p; show ltm virtual raw" | grep -E "$keep"
    tmsh -q -c "cd /$p; show ltm pool members raw" | grep -E "$keep"
    tmsh -q -c "cd /$p; show ltm snat-translation raw" | grep -E "$keep"
  done
} >> "$f" 2>/dev/null
`;
const CRON = '0 * * * * /bin/bash /shared/capacity/collect.sh';
const mdc = s => String(s).replace(/[\\|`*_<>[\]]/g, '\\$&').replace(/\s+/g, ' ');
function markdown(A, R) {
  const t = [...R.boxes.values()].flat().map(s => s.t);
  return `# Capacity\n\n${cnt(R.count, 'snapshot')}, ${day(Math.min(...t))} to ${day(Math.max(...t))}.\n${A.notes.map(n => `\n- ${mdc(n)}`).join('')}\n\n| What | Verdict | Detail |\n|---|---|---|\n${A.items.map(i => { const v = verdict(i); return `| ${mdc(i.title)} | ${mdc(v.head)} | ${mdc(v.text)}${i.hint ? ' ' + mdc(i.hint) : ''} |`; }).join('\n')}\n\nDates come from a straight line through the peaks (Theil-Sen, 90% range). They do not know about planned changes, campaigns or holidays.\n`;
}
const cell = v => { const s = String(v), g = /^[=+\-@\t\r]/.test(s) && !/^-?\d/.test(s) ? "'" + s : s; return /[",\n\r]/.test(g) ? `"${g.replace(/"/g, '""')}"` : g; };
const csv = A => ['box,what,unit,limit,time,value', ...A.items.flatMap(i => i.pts.map(p => [i.host, i.title, i.unit, i.limit || '', new Date(p.t).toISOString(), +p.y.toFixed(2)].map(cell).join(',')))].join('\n') + '\n';
