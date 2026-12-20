/* ---------- 2. Incident replay ----------
 * Puts a packet capture, logs and dated configs on one clock and turns one connection (or the logs
 * alone) into frames that can be played. At each frame: the packets so far, the log lines so far,
 * the config in force at that moment, and what BIG-IP decided, with the config line behind it.
 * Every decision says how it is known: recorded by BIG-IP in the capture, written in a log, seen in
 * the packets, or worked out from the config. What cannot be known is said, not guessed.
 */
const rbare = n => String(n || '').replace(/^\/[^/]+\//, '');
const rplural = (n, w, ws) => `${n} ${n === 1 ? w : ws || w + 's'}`;
const HOWS = { said: 'BIG-IP recorded it', logged: 'In the log', seen: 'Seen in the packets', worked: 'Worked out from the config', unsure: 'Not certain' };
const utc = t => new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 19);

/* ---- Logs on the real clock ---- */
// Classic syslog has no zone and whole seconds; ISO lines have both. opts.ahead: how many seconds the
// clock in the zoneless lines is ahead of UTC.
const ISO = /^(?:<\d+>)?(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]\d{2}:?\d{2})?/;
function readLogs(files, opts = {}) {
  const out = []; let bad = 0;
  for (const f of files) {
    const L = LOG.parseLogs(f.text, { year: opts.year }), lines = f.text.split(/\r?\n/); bad += L.bad.length + (L.bad.n || 0);
    for (const e of L.events) {
      const m = ISO.exec(lines[e.line - 1]), zone = m && m[4], frac = m && m[3] ? +m[3] : 0;
      let t = e.t / 1000 + frac; if (zone && zone !== 'Z') { const z = /([+-])(\d{2}):?(\d{2})/.exec(zone); t -= (z[1] === '-' ? -1 : 1) * (+z[2] * 3600 + +z[3] * 60); } else if (!zone) t -= opts.ahead || 0;
      out.push({ ...e, t, written: t + (zone ? 0 : opts.ahead || 0), fixed: !!zone, whole: !(m && m[3]), file: f.name, ...more(e) });
    }
  }
  out.sort((a, b) => a.t - b.t || a.line - b.line); out.forEach((e, i) => { e.i = i; }); return { events: out, bad };
}
// What the log timeline does not classify but a replay needs: iRule messages, AFM and WAF records, routing, tmsh commands.
function more(e) {
  const t = e.text; let m;
  if ((m = /^Rule (\S+) <(\w+)>:\s*(.*)$/.exec(t))) return { kind: 'rulelog', rule: m[1], event: m[2], msg: m[3] };
  if ((m = /ADJCHANGE:?\s*neighbor (\S+)\s+(Up|Down)\b\s*(.*)$/i.exec(t))) return { kind: 'bgp', peer: m[1], state: m[2].toLowerCase(), msg: m[3] };
  if (/cmd_data=/.test(t)) { const c = /cmd_data=(.*)$/.exec(t)[1].trim(), u = /\buser=(\S+)/.exec(t), ok = /status=\[Command OK\]/.test(t), fo = /\bfolder=(\S+)/.exec(t); return { kind: 'config', user: u ? u[1] : '', what: c, cmd: ok && /^(create|modify|delete)\s/.test(c) ? c : '', folder: fo ? fo[1] : '' }; }
  const kv = {}; for (const x of t.matchAll(/(?:^|[\s,;])([a-z_]{3,40})="([^"]*)"/g)) kv[x[1]] = x[2];
  if (kv.violations !== undefined || kv.support_id) return { kind: 'waf', kv, blocked: /blocked/i.test(kv.request_status || ''), client: kv.ip_client || kv.client_ip || '', cport: kv.src_port || '', uri: kv.uri || '' };
  if (kv.acl_rule_name !== undefined || kv.acl_policy_name) return { kind: 'afm', kv, blocked: /drop|reject/i.test(kv.action || ''), client: kv.source_ip || kv.src_ip || '', cport: kv.source_port || kv.src_port || '' };
  return {};
}
// A log line that names a connection's client port is an anchor: both clocks saw the same thing.
function suggestClock(P, files, opts = {}) {
  const L = readLogs(files, { ...opts, ahead: 0 }).events.filter(e => !e.fixed), diffs = [];
  for (const e of L) {
    const who = e.kind === 'ssl' ? e.client : e.cport && e.client ? `${e.client}:${e.cport}` : (/(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5})\b/.exec(e.kind === 'rulelog' ? e.msg : '') || [])[1]; if (!who) continue;
    const c = P.list.filter(x => `${x.cip}:${x.cport}` === who); if (c.length !== 1) continue;
    const at = e.kind === 'ssl' ? (c[0].pk.find(p => p.flags & 5) || c[0].pk[c[0].pk.length - 1]).t : (c[0].http[0] || c[0].pk[0]).t ?? c[0].start; diffs.push({ d: e.t + (e.whole ? 0.5 : 0) - (P.C.s0 + at), line: e.line });
  }
  if (!diffs.length) return null; const s = diffs.map(x => x.d).sort((a, b) => a - b), mid = s[s.length >> 1], near = s.filter(x => Math.abs(x - mid) < 2.5); if (near.length < s.length * 0.6) return null;
  const zone = Math.round(mid / 900) * 900; return { ahead: Math.abs(mid - zone) <= 2 ? zone : Math.round(mid * 10) / 10, n: near.length };
}

/* ---- The config in force at a moment ---- */
// snaps: [{ name, text, t }] with t in seconds, or null when the date is not known (then it counts from the start).
function configVersions(snaps, events) {
  const V = snaps.filter(s => /^(ltm|net|security|sys|gtm) /m.test(s.text)).map(s => ({ t: s.t ?? -Infinity, text: s.text.replace(/\r\n?/g, '\n'), label: s.name, source: 'snapshot', notes: [] })).sort((a, b) => a.t - b.t);
  if (!V.length) return [];
  const out = [], ch = events.filter(e => e.kind === 'config' && e.cmd);
  V.forEach((v, i) => {
    out.push(v); let last = v; const end = i + 1 < V.length ? V[i + 1].t : Infinity;
    // Only commands after the snapshot change it. Without a date nobody can say, so it stays as it is.
    if (v.t === -Infinity) { v.undated = true; return; }
    for (const e of ch.filter(x => x.t > v.t && x.t < end)) {
      const r = PLAN.applyCommands(last.text, (e.folder ? `cd ${e.folder}\n` : '') + e.cmd); if (r.notes.length) { last.notes.push(`"${e.cmd.slice(0, 120)}" could not be followed: ${r.notes[0].msg}.`); continue; }
      const n = { t: e.t, text: r.text, label: `${v.label}, with ${e.user ? e.user + "'s" : 'the'} change from the audit log`, source: 'audit', cmd: e.cmd, by: e, notes: [] }; out.push(n); last = n;
    }
  });
  return out;
}
function versionAt(V, t) { let k = -1; V.forEach((v, i) => { if (v.t <= t) k = i; }); return k < 0 ? V.length ? { i: 0, early: true } : null : { i: k, early: false, close: !!(V[k].by && V[k].by.whole && t - V[k].t < 1) }; }
const model = v => v.m || (v.m = (() => { const M = LTM.buildModel(v.text), by = new Map(); for (const o of M.objects) by.set(`${o.kind} ${o.name ? canon(o.name) : ''}`.trim(), o); return { M, by, lines: v.text.split('\n'), F: /^security firewall |fw-enforced-policy/m.test(v.text) ? AFM.buildFw(v.text) : null, groups: RULE.groupsOf(M) }; })());
function span(v, key) { const { by, lines } = model(v), o = by.get(key); if (!o) return null; const n = (v.text.slice(o.start, o.end).match(/\n/g) || []).length; return { o, from: o.line, to: o.line + n, lines }; }
// { key, hl }: the object, and the lines in it that decided.
function ref(v, key, ...res) { const s = span(v, key); if (!s) return null; const hl = []; for (let n = s.from; n <= s.to; n++) if (res.some(r => typeof r === 'number' ? r === n : r.test(s.lines[n - 1]))) hl.push(n); return { key, hl: hl.length ? hl : [s.from] }; }
// A list item inside an object with its own block: the header line, and lines in it that match.
function refItem(v, key, item, inside) {
  const s = span(v, key); if (!s) return null; const hl = []; let depth = 0, on = false;
  for (let n = s.from + 1; n <= s.to; n++) { const l = s.lines[n - 1], w = l.trim().split(/\s+/)[0]; if (!on && (w === item || canon(w) === canon(item)) && /\{/.test(l)) { on = true; hl.push(n); depth = 0; } if (on) { if (inside && hl[0] !== n && inside.test(l)) hl.push(n); for (const c of l.replace(/"(?:[^"\\]|\\.)*"/g, '')) { if (c === '{') depth++; if (c === '}') depth--; } if (depth <= 0) break; } }
  return { key, hl: hl.length ? hl : [s.from] };
}
const reLit = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const profKey = (v, name) => { const p = model(v).M.profiles.get('prof:' + name); return p && p.obj ? `${p.obj.kind} ${p.name}` : ''; };

/* ---- What an iRule does with this request ---- */
// true, false, or null when the capture did not keep enough to say.
function holds(t, q) {
  const had = / ?\?…$/.test(q.path), path = q.path.replace(/\?…$/, ''), one = x => { const f = h => t.vals.some(v => { const a = t.ci ? h.toLowerCase() : h, b = t.ci ? v.toLowerCase() : v; return t.op === 'equals' ? a === b : t.op === 'starts-with' ? a.startsWith(b) : t.op === 'ends-with' ? a.endsWith(b) : a.includes(b); }); return f(x); };
  let r;
  if (t.fn === 'addr') { const ip = LTM.parseIp(q.src); r = !!ip && t.vals.some(v => LTM.ipIn(ip, LTM.parseCidr(v))); }
  else if (t.fn === 'header') return null; else if (t.fn === 'query') { if (had) return null; r = one(''); }
  else if (t.fn === 'uri' && had) { if (t.op === 'starts-with' && t.vals.every(v => v.length <= path.length) || t.op === 'contains' && one(path)) r = one(path); else return null; }
  else r = one(t.fn === 'host' ? q.host : t.fn === 'hostname' ? q.host.split(':')[0] : t.fn === 'method' ? q.method : path);
  return t.neg ? !r : r;
}
function runRule(v, name, q) {
  const { M, groups } = model(v), r = M.rules.get('rule:' + name); if (!r || r.ghost) return null; if (r.builtin) return { name, acts: [{ k: 'redirect', to: [{ lit: 'https' }] }], lines: [], builtin: true };
  const R = RULE.readRule(r.raw, { groups, respond: true, anyLog: true }), key = `ltm rule ${name}`; if (!R.rules) return { name, key, stops: R.stops };
  for (const x of R.rules) { const h = x.when.map(t => holds(t, q)); if (h.includes(false)) continue; if (h.includes(null)) return { name, key, unsure: true }; return { name, key, acts: x.acts, say: RULE.sayActs(x), lines: [...new Set(x.acts.map(a => a.line).filter(Boolean))].map(n => r.line + n) }; }
  return { name, key, acts: [], lines: [] };
}

/* ---- One connection, decided step by step ---- */
const TLS_REF = { 70: /^\s*(options|no-tls|ciphers|cipher-group)\b/, 40: /^\s*(ciphers|cipher-group|peer-cert-mode|options)\b/, 71: /^\s*(ciphers|cipher-group)\b/, 48: /^\s*(cert|chain|cert-key-chain|defaults-from)\b/, 46: /^\s*(cert|chain|cert-key-chain)\b/, 42: /^\s*(cert|chain)\b/, 45: /^\s*(cert|chain)\b/, 112: /^\s*(server-name|sni-default|sni-require)\b/, 116: /^\s*(peer-cert-mode|ca-file)\b/ };
function decide(X, c, at) {
  // Adds to X.dec: { t, text, how, refs, bad }. at(t) -> config version or null.
  const s = c.peer, dec = X.dec, add = (t, text, how, refs = [], bad = false) => { const v = at(t); dec.push({ t, text, how: v && (v.early || v.close) && how === 'worked' ? 'unsure' : how, v: v ? v.i : -1, refs: refs.filter(Boolean), bad }); };
  const q = () => ({ src: c.cip, dst: c.sip, port: String(c.sport), proto: 'tcp' }), t0 = c.start, V0 = at(t0), v0 = V0 && X.V[V0.i]; let vs = null;
  if (v0) {
    const m = model(v0);
    if (m.F && m.F.contexts.length) { const r = AFM.flowTest(m.F, { src: c.cip, dst: c.sip, proto: 'tcp', dport: String(c.sport), sport: String(c.cport), target: '' }); if (r.by && r.by !== 'default action') { const rule = /rule (?:.* → )?(\S+)$/.exec(r.by), pol = rule && [...m.F.policies.values()].find(p => p.flat.some(x => x.name === rule[1])), hit = pol && pol.flat.find(x => x.name === rule[1]), key = pol && pol.obj ? `${pol.obj.kind} ${pol.name}` : ''; add(t0, `Firewall: ${/^blocked/.test(r.verdict) ? 'blocked' : 'allowed'} by ${r.by}.`, 'worked', [key && !(hit && hit.via) ? refItem(v0, key, rule[1], /^\s*action\b/) : key && ref(v0, key)], /^blocked/.test(r.verdict)); } }
    const T = LTM.trace(m.M, q()); vs = T.vs || null; const told = c.vip ? m.M.vss.get('vs:' + canon(c.vip)) : null;
    if (told && !told.ghost) { vs = told; add(t0, `Virtual server ${rbare(told.name)} takes the connection.`, 'said', [ref(v0, `ltm virtual ${told.name}`, /^\s*destination\b/)]); }
    else if (vs) add(t0, `Virtual server ${rbare(vs.name)} takes the connection.${c.vip ? ` The capture names ${rbare(c.vip)}, which this config does not have.` : ''}`, c.vip ? 'unsure' : 'worked', [ref(v0, `ltm virtual ${vs.name}`, /^\s*(destination|disabled)\b/)]);
    else add(t0, `No virtual server in this config listens on ${c.sip}:${c.sport}.`, 'worked', [], true);
  } else if (c.vip) add(t0, `Virtual server ${rbare(c.vip)} takes the connection.`, 'said');
  const first = c.pk.find(p => p.up && p.data), prof = (v, kind) => vs && model(v).M.vss.get(vs.id)?.types?.get(kind) || [];
  if (c.tls && c.tls.hello && first) { const V = at(first.t), v = V && X.V[V.i], ps = v ? prof(v, 'client-ssl') : []; add(first.t, ps.length ? `BIG-IP ends TLS here, with ${ps.map(rbare).join(', ')}.` : 'The TLS goes through to the server: there is no client SSL profile.', v && vs ? 'worked' : 'unsure', v ? ps.map(p => profKey(v, p) && ref(v, profKey(v, p), /^\s*(ciphers|cipher-group|options|cert|server-name)\s/)) : []); }
  for (const h of c.http.slice(0, 20)) {
    const V = at(h.t), v = V && X.V[V.i], cur = v && vs && model(v).M.vss.get(vs.id); if (!cur || cur.ghost) continue; const rq = { host: h.host, path: h.path, method: h.method, src: c.cip }; let pool = cur.pool, by = '', stop = false;
    if (cur.policies.length) { const T = LTM.trace(model(v).M, { ...q(), host: h.host, path: h.path.replace(/\?…$/, '') }); for (const st of T.steps) { const m = /^Policy (\S+) \([^)]*\): rule (\S+) matches/.exec(st.t); if (m && st.ids[0]) { const name = st.ids[0].slice(7), P = model(v).M.policies.get(st.ids[0]), a = P && P.rules.find(r => r.name === m[2])?.acts.find(x => x.pool); add(h.t, `Policy ${rbare(name)}: rule ${m[2]} matches.`, 'worked', [refItem(v, `ltm policy ${name}`, m[2], /^\s*(pool|location|reset|values)\b/)]); if (a) { pool = a.pool; by = `policy ${rbare(name)}`; } } } }
    for (const name of cur.rules) {
      const r = runRule(v, name, rq); if (!r) { add(h.t, `iRule ${rbare(name)} is attached but not in this config.`, 'unsure'); continue; }
      if (r.builtin) { add(h.t, `iRule ${rbare(name)} answers with a redirect to HTTPS.`, 'worked', [ref(v, `ltm virtual ${cur.name}`, new RegExp(reLit(rbare(name))))]); stop = true; break; }
      if (r.stops) { add(h.t, `iRule ${rbare(name)} runs. What it does depends on more than the config shows (line ${r.stops[0].line}).`, 'unsure', [ref(v, r.key, model(v).M.rules.get('rule:' + name).line + r.stops[0].line)]); by = 'x'; continue; }
      if (r.unsure) { add(h.t, `iRule ${rbare(name)} runs. Which branch it takes depends on a header or query the replay does not keep.`, 'unsure', [ref(v, r.key)]); by = 'x'; continue; }
      if (!r.acts.length) { add(h.t, `iRule ${rbare(name)} runs and leaves this request alone.`, 'worked', [ref(v, r.key)]); continue; }
      const end = r.acts.some(a => /^(reset|redirect|respond)$/.test(a.k)); add(h.t, `iRule ${rbare(name)}: ${r.acts.some(a => a.k === 'respond') ? 'it answers the request itself' : r.say}.`, 'worked', [ref(v, r.key, ...r.lines)], r.acts.some(a => a.k === 'reset')); const p = r.acts.find(a => a.k === 'pool'); if (p) { pool = p.pool; by = `iRule ${rbare(name)}`; } if (end) { stop = true; break; }
    }
    if (by === 'x') X.poolOpen = true;
    if (!stop && pool && !(by === 'x')) { const P = model(v).M.pools.get('pool:' + pool), up = P && !P.ghost ? P.members.filter(m => !m.disabled && !m.forced) : [], none = P && !P.ghost && !up.length; add(h.t, `Pool ${rbare(pool)} is chosen${by ? ` by ${by}` : ', the default pool'}${none ? ', and every member in it is disabled' : ''}.`, 'worked', [none ? ref(v, `ltm pool ${pool}`, /^\s*(session user-disabled|state user-down)\b/) : ref(v, `ltm pool ${pool}`, /^\s*load-balancing-mode\b/)], !!none); }
  }
  if (s) {
    const V = at(s.start), v = V && X.V[V.i], P = v && [...model(v).M.pools.values()].filter(p => p.members && p.members.some(m => m.ip === s.sip && (m.port === s.sport || m.port === 0)));
    const exp = P && P.length ? P.find(p => X.dec.some(d => d.refs.some(r => r.key === `ltm pool ${p.name}`))) || P[0] : null, mem = exp && exp.members.find(m => m.ip === s.sip); add(s.start, `BIG-IP opens a connection to ${mem ? `${rbare(mem.key)} in pool ${rbare(exp.name)}` : `${s.sip}:${s.sport}`}.`, 'seen', mem ? [refItem(v, `ltm pool ${exp.name}`, mem.key, /^\s*(address|session|state)\b/)] : []);
    if (s.state === 'no-answer' && s.pk.length > 1) add(s.pk[s.pk.length - 1].t, `The server did not answer ${rplural(s.syns, 'SYN')}.`, 'seen', mem ? [ref(v, `ltm pool ${exp.name}`, /^\s*monitor\b/)] : [], true); if (s.state === 'refused') add(s.rst.t, 'The server refused the connection.', 'seen', mem ? [refItem(v, `ltm pool ${exp.name}`, mem.key)] : [], true);
  }
  if (c.tls && c.tls.alert !== undefined && c.tls.failed) { const a = [...c.pk, ...(s ? s.pk : [])].find(p => p.data && p.data[0] === 21) || c.pk[c.pk.length - 1], V = at(a.t), v = V && X.V[V.i], A = PCAP.ALERT[c.tls.alert], ps = v ? prof(v, 'client-ssl') : []; add(a.t, `The TLS handshake fails. The ${c.tls.alertBy} says "${A ? A[0] : c.tls.alert}".${A ? ' ' + A[1] : ''}`, 'seen', TLS_REF[c.tls.alert] ? ps.map(p => profKey(v, p) && ref(v, profKey(v, p), TLS_REF[c.tls.alert])) : [], true); }
  if (c.rst) {
    const t = c.rst.t, V = at(t), v = V && X.V[V.i], cur = v && vs && model(v).M.vss.get(vs.id), cause = c.rstCause, w = cause && PCAP.CAUSES.find(([re]) => re.test(cause)); let refs = [];
    if (cause && v) {
      if (/pool member|no server/i.test(cause)) { const pk = [...dec].reverse().flatMap(d => d.refs).find(r => /^ltm pool /.test(r.key))?.key || (cur && cur.pool && !X.poolOpen ? `ltm pool ${cur.pool}` : ''); const off = /^\s*(session user-disabled|state (user-)?down)\b/, sp = pk && span(v, pk); if (sp) refs = [ref(v, pk, sp.lines.slice(sp.from - 1, sp.to).some(l => off.test(l)) ? off : /^\s*monitor\b/)]; }
      else if (/irule/i.test(cause) && cur) { const known = dec.filter(d => d.bad).flatMap(d => d.refs).filter(r => /^ltm rule /.test(r.key)); refs = known.length ? known : cur.rules.map(n => ref(v, `ltm rule ${n}`, /^\s*[^#]*\b(reject|drop|discard)\b/)); }
      else if (/port denied/i.test(cause)) refs = [...model(v).M.selfs.values()].filter(x => x.ip === c.sip).map(x => ref(v, `net self ${x.name}`, /^\s*allow-service\b/)); else if (/vip disabled/i.test(cause) && cur) refs = [ref(v, `ltm virtual ${cur.name}`, /^\s*disabled\b/)];
      else if (/expired|sweeper|idle/i.test(cause) && cur) refs = [...(cur.types.get('tcp') || []), ...(cur.types.get('fastl4') || [])].map(p => profKey(v, p) && ref(v, profKey(v, p), /^\s*idle-timeout\b/));
    }
    const us = !c.rst.up; add(t, cause ? `BIG-IP resets the connection: ${cause}.${w ? ' ' + w[1] : ''}${/pool member|no server/i.test(cause) && X.poolOpen && !refs.length ? ' An iRule may have picked the pool, so which one it was is not certain.' : ''}` : `The ${us ? 'BIG-IP side' : 'client'} resets the connection${us ? ', and the capture does not say why' : ''}.`, cause ? 'said' : 'seen', refs, true);
  }
  if (!c.rst && c.state === 'no-answer') add(c.pk[c.pk.length - 1].t, 'Nothing answers the client.', 'seen', [], true);
  return vs;
}
// Log lines about this connection or the things it went through.
function related(X, c, vs, t0, t1) {
  const L = X.logs.filter(e => e.t >= t0 && e.t <= t1), names = new Set(), at = t => versionAt(X.V, t); if (vs) { names.add(vs.name); for (const r of vs.rules) names.add(r); for (const p of vs.policies) names.add(p); }
  for (const d of X.dec) for (const r of d.refs) { const n = r.key.split(' ').pop(); if (n[0] === '/') names.add(n); } if (vs && vs.pool) names.add(vs.pool);
  const short = [...names].map(rbare), s = c && c.peer, end = c ? (c.peer ? Math.max(c.end, c.peer.end) : c.end) : 0, port = c && `${c.cip}:${c.cport}`, word = (t, w) => new RegExp(`(?<![\\w.-])${reLit(w)}(?![\\w-])`).test(t);
  const out = []; for (const e of L) {
    const slack = e.whole ? 1.01 : 0.05, inTime = c && e.t >= c.start - slack && e.t <= end + slack + 2, mine = c && (e.text.includes(port) || e.client === c.cip && (!e.cport || +e.cport === c.cport) && inTime || inTime && word(e.text, c.cip));
    let keep = mine || e.kind === 'config' || e.kind === 'failover' && e.state || e.kind === 'bgp' || (s && word(e.text, s.sip)) || [...names].some(n => word(e.text, n)) || short.some(n => n.length > 3 && word(e.text, n)); if (!c) keep = e.kind !== 'other' || e.sev <= 4; if (!keep) continue;
    if (e.kind === 'ssl' && c && !mine) continue; if (e.kind === 'rulelog' && c && !mine && /\d{1,3}(\.\d{1,3}){3}/.test(e.msg)) continue;
    out.push({ e, mine: !!mine });
    const V = at(e.t), v = V && X.V[V.i], add = (text, refs, bad, how = 'logged') => X.dec.push({ t: e.t, text, how, v: V ? V.i : -1, refs: (refs || []).filter(Boolean), bad: !!bad, log: e.i });
    if (e.kind === 'rulelog' && (mine || !c)) { const key = `ltm rule ${canon(e.rule)}`, sp = v && span(v, key); let hl = []; if (sp) for (let n = sp.from; n <= sp.to; n++) { const m = /\blog\s+(?:-\w+\s+)*\S+\s+"?([^"[$\\]{3,})/.exec(sp.lines[n - 1]); if (m && e.msg.startsWith(m[1].trim().slice(0, 60))) hl.push(n); } add(`iRule ${rbare(e.rule)} ran (${e.event}) and wrote: ${e.msg}`, v ? [ref(v, key, ...(hl.length ? hl : [/^$^/]))] : [], false); }
    else if (e.kind === 'irule') add(`iRule ${rbare(e.rule)} failed in ${e.event}: ${e.msg}`, v ? [ref(v, `ltm rule ${canon(e.rule)}`, ...((/line (\d+)/.exec(e.text) || [])[1] && span(v, `ltm rule ${canon(e.rule)}`) ? [span(v, `ltm rule ${canon(e.rule)}`).from + +/line (\d+)/.exec(e.text)[1]] : [/^$^/]))] : [], true);
    else if (e.kind === 'waf' && (mine || !c)) add(`The WAF ${e.blocked ? 'blocked' : 'looked at'} the request${e.uri ? ` for ${e.uri.replace(/\?.*/, '?…')}` : ''}: ${e.kv.violations || 'no violation named'}.${e.kv.support_id ? ` Support ID ${e.kv.support_id}.` : ''}`, v && vs ? [ref(v, `ltm virtual ${vs.name}`, /policies|asm|websecurity/i)] : [], e.blocked);
    else if (e.kind === 'afm' && (mine || !c)) { const key = v && [...model(v).by.keys()].find(k => /^security firewall (policy|rule-list)/.test(k) && rbare(k.split(' ').pop()) === rbare(e.kv.acl_policy_name)); add(`Firewall rule ${e.kv.acl_rule_name} (${rbare(e.kv.acl_policy_name)}) says ${e.kv.action}.`, key ? [refItem(v, key, e.kv.acl_rule_name, /^\s*action\b/)] : [], e.blocked); }
    else if (e.kind === 'member' && e.state !== 'unknown') { const pool = canon(e.group), item = e.key.split(' ')[2]; add(`Pool member ${e.label} goes ${e.state}${e.why ? `: ${e.why.replace(/\.$/, '')}` : ''}.`, v ? [refItem(v, `ltm pool ${pool}`, item, /^\s*(session|state)\b/), e.admin ? null : ref(v, `ltm pool ${pool}`, /^\s*monitor\b/)] : [], e.state === 'down'); }
    else if (e.kind === 'pool') add(`Pool ${e.label} ${e.state === 'down' ? 'has no members left' : 'has members again'}.`, v ? [ref(v, `ltm pool ${canon(e.key.slice(5))}`, /^\s*monitor\b/)] : [], e.state === 'down');
    else if (e.kind === 'bgp') add(`BGP neighbor ${e.peer} goes ${e.state}${e.msg ? `: ${e.msg}` : ''}.`, [], e.state === 'down'); else if (e.kind === 'failover' && e.state) add(`${e.host} becomes ${e.state}${e.tg ? ` for ${rbare(e.tg)}` : ''}.`, [], /standby|offline/i.test(e.state));
    else if (e.kind === 'config' && !e.cmd) add(`${e.user || 'Somebody'} changed the configuration${e.what ? `: ${e.what.slice(0, 160)}` : ''}. The replay cannot follow this change, so the config shown may be out of date from here.`, [], false);
  }
  return out;
}

/* ---- Frames ---- */
// The change that brought a line in: the newest version up to this one whose predecessor does not have it.
// Settings are compared with the blocks around them and in one layout, so a line that was only laid out
// differently, or stands in another member, is never taken for a change.
function paths(lines) { const at = []; return lines.map(l => { const x = l.trim(); if (/^\}/.test(x)) { at.pop(); return ''; } const p = [...at, x].join(' > '); if (/\{$/.test(x)) at.push(x); return p; }); }
const canonical = (v, key) => { const c = v.canon || (v.canon = PLAN.readConfig(v.text).map), o = c.get(key.replace(/^(\S+ .*?) (\/\S+)$/, '$1 $2')) || [...c.values()].find(x => `${x.kind} ${x.name}`.trim() === key); return o ? new Set(paths(o.lines)) : null; };
function blame(X, d) {
  for (const r of d.refs) { const z = span(X.V[d.v], r.key); if (!z) continue; const own = paths(z.lines.slice(z.from - 1, z.to)); for (const n of r.hl) { const p = own[n - z.from]; if (!p || n === z.from) continue; for (let i = d.v; i > 0; i--) { const b = canonical(X.V[i], r.key), a = canonical(X.V[i - 1], r.key); if (!b || !a || !b.has(p)) break; if (!a.has(p)) return { v: X.V[i], line: z.lines[n - 1].trim() }; } } }
  return null;
}
const before = s => s < 120 ? `${s.toFixed(s < 10 ? 1 : 0)} seconds` : s < 7200 ? `${Math.round(s / 60)} minutes` : s < 172800 ? `${Math.round(s / 3600)} hours` : `${Math.round(s / 86400)} days`;
function packetTitle(c, p, two) {
  const who = p.up ? two === 'server' ? 'BIG-IP' : 'Client' : two === 'server' ? 'Server' : two === 'client' ? 'BIG-IP' : 'Server', h = p.up && c.http.find(x => x.t === p.t), a = !p.up && c.http.find(x => x.status && Math.abs(x.t + x.took - p.t) < 1e-9), rec = p.data && c.tls && p.data[0];
  if (p.flags & 4) return `${who} resets the connection (RST)`; if ((p.flags & 18) === 2) return /again/.test(p.note) ? `${who} tries again (SYN)` : `${who} opens the connection (SYN)`; if ((p.flags & 18) === 18) return `${who} accepts (SYN ACK)`; if (p.flags & 1) return `${who} closes (FIN)`;
  if (h) return `${h.method} ${h.host}${h.path}`; if (a) return `${who} answers ${a.status}`;
  if (rec === 22) return p.data[5] === 1 ? `Client Hello${c.tls.sni ? ` for ${c.tls.sni}` : ''}, up to ${PCAP.tlsVer(c.tls.offered)}` : p.data[5] === 2 ? `Server Hello: ${PCAP.tlsVer(c.tls.version)}, ${PCAP.cipherName(c.tls.cipher)}` : `${who}: TLS handshake`; if (rec === 21) return `${who}: TLS alert${p.data.length === 7 && PCAP.ALERT[p.data[6]] ? ` "${PCAP.ALERT[p.data[6]][0]}"` : ''}`;
  return p.plen ? `${who} sends ${rplural(p.plen, 'byte')}` : `${who} acknowledges`;
}
function diffVersions(a, b) {                    // keys as "kind /Common/name"
  const A = PLAN.readConfig(a.text), B = PLAN.readConfig(b.text), out = []; const id = o => `${o.kind} ${o.name}`.trim(); for (const [k, y] of B.map) { const x = A.map.get(k); if (!x || x.body !== y.body) out.push(id(y)); } for (const [k, x] of A.map) if (!B.map.has(k)) out.push(id(x)); return out;
}
// D: { pcap, logs: files, snaps, ahead }  o: { conn, around }
function buildReel(D, o = {}) {
  const P = D.pcap || null, s0 = P ? P.C.s0 : 0, year = P ? new Date(s0 * 1000).getUTCFullYear() : undefined, G = readLogs(D.logs || [], { ahead: D.ahead || 0, year });
  const logs = G.events.map(e => ({ ...e, t: e.t - s0 })), X = { logs, V: configVersions((D.snaps || []).map(s => ({ ...s, t: s.t === null || s.t === undefined ? null : s.t - s0 })), logs), dec: [] }, at = t => versionAt(X.V, t), notes = [];
  let c = P ? P.list.find(x => x.id === o.conn) || null : null; if (c && c.side === 'server') c = c.peer; const pair = c && c.peer, around = o.around ?? 30; let vs = null, t0, t1;
  if (c) { t0 = Math.min(c.start, pair ? pair.start : Infinity) - around; t1 = Math.max(c.end, pair ? pair.end : -Infinity) + around; vs = decide(X, c, at); } else { if (!logs.length) return null; t0 = logs[0].t; t1 = logs[logs.length - 1].t; }
  let rel = related(X, c, vs, t0, t1);
  for (const d of X.dec) if (d.bad && d.v > 0 && d.refs.length) { const b = blame(X, d); if (b) { d.since = `The line "${b.line.length > 80 ? b.line.slice(0, 77) + '…' : b.line}" came with ${b.v.source === 'audit' ? `${b.v.by.user ? b.v.by.user + "'s" : 'a'} change` : b.v.label}, ${before(d.t - b.v.t)} earlier.`; } }
  const told = new Set(); for (const d of X.dec) if (d.since) { const k = d.since.replace(/, [^,]*$/, ''); if (!told.has(k)) { told.add(k); d.text += ` ${d.since}`; } }
  // A log line with whole seconds that is about this connection goes to the moment it describes, when that is in its second.
  if (c) for (const x of rel) { const e = x.e; if (!x.mine || !e.whole) continue; const a = e.kind === 'ssl' ? c.pk.find(p => p.t >= e.t && p.t < e.t + 1 && (p.flags & 5 || p.data && p.data[0] === 21)) : (c.http.find(h => h.t >= e.t && h.t < e.t + 1) || c.pk.find(p => p.t >= e.t && p.t < e.t + 1)); if (a) { x.e = { ...e, t: a.t + 1e-7 }; for (const d of X.dec) if (d.log === e.i) d.t = a.t + 1e-7; } }
 if (rel.length > 1500) { notes.push(`Only the first 1500 of ${rel.length} log lines are in the replay.`); rel = rel.slice(0, 1500); }
  const cols = c ? pair ? ['Client', 'BIG-IP', 'Server'] : ['Client', X.V.length || c.vip ? 'BIG-IP' : 'Server'] : [], subs = c ? pair ? [`${c.cip}:${c.cport}`, `${c.sip}:${c.sport}`, `${pair.sip}:${pair.sport}`] : [`${c.cip}:${c.cport}`, `${c.sip}:${c.sport}`] : [];
  const F = [], packets = [], lines = [];
  if (c) {
    let all = [...c.pk.map(p => [p, c, 0]), ...(pair ? pair.pk.map(p => [p, pair, 1]) : [])].filter(([p]) => !p.dup).sort((a, b) => a[0].t - b[0].t || a[0].i - b[0].i), many = all.length > 150, skipped = 0;
    const plain = ([p, k]) => !(p.flags & 7) && !p.note && !packetTitle(k, p).match(/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT) |answers|Hello|TLS/); let run = null;
    for (const x of all) {
      const [p, k, off] = x; if (F.length > 3000) { skipped++; continue; } if (many && plain(x)) { if (run) { run.n++; run.bytes += p.plen; run.pk.label = `${run.n} packets, ${run.bytes} bytes`; run.f.title = `${run.n} packets of data and acknowledgements`; run.pk.to2 = p.t; continue; } } else run = null;
      const pk = { t: p.t, a: p.up ? off : off + 1, b: p.up ? off + 1 : off, label: `${PCAP.flagText(p.flags)}${p.plen ? `, ${p.plen} bytes` : ''}`, note: p.note || '', bad: !!(p.flags & 4) || /again|missing|full/.test(p.note || '') }, f = { t: p.t, lane: 'packet', title: packetTitle(k, p, pair ? off ? 'server' : 'client' : cols[1] === 'BIG-IP' ? 'client' : ''), detail: [p.note, p.f5 && p.f5.rst ? `Cause: ${p.f5.rst}` : ''].filter(Boolean).join('. '), p: packets.length, bad: pk.bad }; packets.push(pk); F.push(f); if (many && plain(x)) run = { n: 1, bytes: p.plen, pk, f };
    }
    if (skipped) notes.push(`${rplural(skipped, 'packet')} at the end ${skipped === 1 ? 'is' : 'are'} left out.`);
  }
  for (const { e, mine } of rel) { if (e.kind === 'config' && e.cmd && X.V.some(v => v.by === e)) { lines.push({ t: e.t, text: e.text, host: e.host, proc: e.proc, sev: e.sev, whole: e.whole, i: e.i }); continue; } F.push({ t: e.t, lane: 'log', title: `${e.host} ${e.proc}`, detail: e.text, l: lines.length, bad: e.sev <= 3, mine, whole: e.whole, log: e.i }); lines.push({ t: e.t, text: e.text, host: e.host, proc: e.proc, sev: e.sev, whole: e.whole, i: e.i }); }
  const keys = new Set(X.dec.flatMap(d => d.refs.map(r => r.key)));
  X.V.forEach((v, i) => { if (!i || v.t < t0 || v.t > t1) return; const ch = diffVersions(X.V[i - 1], v); v.changed = ch; const shown = ch.filter(k => keys.has(k) || v.source === 'audit').slice(0, 40); for (const k of shown) keys.add(k); const l = v.by ? lines.findIndex(x => x.i === v.by.i) : -1;
    F.push({ t: v.t, lane: 'config', title: v.source === 'audit' ? `${v.by.user || 'Somebody'} changes the configuration` : `The config is now ${v.label}`, detail: v.source === 'audit' ? v.cmd : `${rplural(ch.length, 'object')} changed: ${ch.slice(0, 6).map(k => k.replace(/ \/[^/]+\//, ' ')).join(', ')}${ch.length > 6 ? ', …' : ''}`, ...(l >= 0 ? { l } : {}), v: i, whole: v.by ? v.by.whole : true }); });
  // Within one whole second the log cannot say what came first: a config change or line sorts before packets of its second only by its own time.
  const R = { config: 0, log: 1, packet: 2 }; F.sort((a, b) => a.t - b.t || R[a.lane] - R[b.lane]); lines.forEach((l, i) => { l.k = i; });
  const order = lines.map((l, i) => i).sort((a, b) => lines[a].t - lines[b].t), pos = new Map(order.map((x, i) => [x, i])), logsOut = order.map(i => { const { k, i: _, ...l } = lines[i]; return l; }); for (const f of F) if (f.l !== undefined) f.l = pos.get(f.l);
  const frames = F.map(f => { const V = at(f.t); return { ...f, c: f.v ?? (V ? V.i : -1) }; });
  // Each decision belongs to the first frame at or after its time, or to its own log line.
  const dec = X.dec.filter(d => d.log === undefined || frames.some(f => f.log === d.log)).map(d => { let k = d.log !== undefined ? frames.findIndex(f => f.log === d.log) : frames.findIndex(f => f.lane === 'packet' && f.t >= d.t - 1e-9); if (k < 0) k = frames.length - 1; return { f: k, text: d.text, how: d.how, bad: d.bad, v: d.v, refs: d.refs }; }).sort((a, b) => a.f - b.f);
  const usedV = new Set([...frames.map(f => f.c), ...dec.map(d => d.v)].filter(x => x >= 0)), list = [...usedV].sort((a, b) => a - b), vi = new Map(list.map((x, i) => [x, i]));
  const cfgs = list.map(i => { const v = X.V[i], ob = []; for (const key of keys) { const s = span(v, key); if (!s) continue; const hl = new Set(dec.filter(d => d.v === i).flatMap(d => d.refs).filter(r => r.key === key).flatMap(r => r.hl)); let ls = []; for (let n = s.from; n <= s.to; n++) ls.push([n, s.lines[n - 1]]); if (ls.length > 300) ls = ls.filter(([n]) => n === s.from || [...hl].some(h => Math.abs(h - n) < 25) || n < s.from + 40); ob.push({ key, lines: ls }); }
    const prev = i > 0 ? X.V[i - 1] : null, changed = []; if (prev && v.changed) for (const x of ob) { if (!v.changed.includes(x.key)) continue; const a = canonical(prev, x.key), sp = span(v, x.key), own = paths(sp.lines.slice(sp.from - 1, sp.to)); if (!a) { changed.push(sp.from); continue; } own.forEach((p, k) => { if (p && k && !a.has(p)) changed.push(sp.from + k); }); }
    return { label: v.label, source: v.source, t: v.t === -Infinity ? null : v.t, undated: !!v.undated, notes: v.notes, objects: ob.sort((a, b) => a.lines[0][0] - b.lines[0][0]), changed }; });
  for (const f of frames) { f.c = f.c >= 0 ? vi.get(f.c) : -1; delete f.v; delete f.log; } for (const d of dec) { d.c = d.v >= 0 ? vi.get(d.v) : -1; delete d.v; }
  const firstV = X.V[0]; if (firstV && firstV.undated) notes.push(`${firstV.label} has no date, so it is used for the whole replay. Set its date to have changes from the audit log followed.`); else if (firstV && firstV.t > (c ? c.start : t0)) notes.push(`The oldest config (${firstV.label}) was saved after this began, so what it decided is marked as not certain.`); if (G.bad) notes.push(`${rplural(G.bad, 'log line')} could not be read.`); for (const g of cfgs) for (const n of g.notes) notes.push(n); if (!frames.length) return null;
  const last = [...dec].reverse().find(d => d.bad) || null, since = (X.dec.find(d => d.since) || {}).since;
  return { v: 1, title: c ? `${PCAP.STATE[c.state]}: ${c.cip}:${c.cport} to ${vs ? rbare(vs.name) : `${c.sip}:${c.sport}`}` : `Log replay, ${rplural(frames.length, 'event')}`, summary: last ? last.text + (since && !last.text.includes(since) ? ` ${since}` : '') : c ? `${PCAP.what(c) || 'The connection'}. ${PCAP.STATE[c.state]}.` : '', epoch: s0, cols, subs, frames, packets, logs: logsOut, cfgs, dec, notes: [...new Set(notes)] };
}
// What is worth replaying, worst first.
function moments(P) {
  const out = [], seen = new Set(); for (const f of P.findings) for (const id of f.ids.slice(0, 5)) { let c = P.list.find(x => x.id === id); if (c && c.side === 'server') c = c.peer; if (!c || seen.has(c.id) || f.sev === 'info') continue; seen.add(c.id); out.push({ id: c.id, sev: f.sev, text: f.title, t: c.start }); }
  return out.slice(0, 60);
}
