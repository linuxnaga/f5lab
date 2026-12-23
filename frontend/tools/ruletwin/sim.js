/* ---------- 2. What the config says ----------
 * Takes a whole bigip.conf, one "ltm rule" or bare iRule text, and keeps the iRules, pools, data groups
 * and virtual servers. Braces are matched the way tmsh writes them.
 */
function readInput(text) {
  const src = String(text || '').replace(/\r\n?/g, '\n'), C = { rules: new Map(), pools: new Map(), groups: new Map(), virtuals: new Map(), nodes: new Map(), problems: [] };
  const re = /^ltm (rule|pool|node|virtual|data-group (?:internal|external)) (\S+) \{/gm; let m, any = false; const line = i => newlines(src, 0, i) + 1;
  while ((m = re.exec(src))) {
    any = true; const from = m.index + m[0].length; let to; try { to = skipBrace(src, from, line(m.index)); } catch { C.problems.push(`${m[1]} ${m[2]} has no closing brace.`); continue; }
    const body = src.slice(from, to), name = bare(m[2]); re.lastIndex = to;
    if (m[1] === 'rule') { C.rules.set(name, { name, text: body.replace(/^[ \t]*\n/, ''), line: line(from) + (/^[ \t]*\n/.test(body) ? 1 : 0) }); continue; }
    const E = entries(body), get = k => E.find(e => e.k === k);
    if (m[1] === 'pool') C.pools.set(name, { name, members: entries(get('members')?.b || '').map(e => { const x = bare(e.k), w = words(e.b || ''), s = Object.fromEntries(['address', 'session', 'state'].map(k => [k, w.includes(k) ? w[w.indexOf(k) + 1] : ''])), at = splitPort(x); return { name: x, node: at.host, ip: s.address || at.host, port: at.port, up: s.state !== 'down' && s.session !== 'user-disabled' && s.state !== 'user-down' }; }) });
    else if (m[1] === 'node') C.nodes.set(name, get('address')?.v || name);
    else if (m[1] === 'virtual') { const d = splitPort(bare(get('destination')?.v || '')); C.virtuals.set(name, { name, ip: d.host, port: d.port, pool: bare(get('pool')?.v || ''), rules: words(get('rules')?.b || '').map(bare), tls: /ssl/i.test(entries(get('profiles')?.b || '').map(e => `${e.k} ${e.b || ''}`).filter(x => /clientside/.test(x)).join(' ')) }); }
    else C.groups.set(name, { name, type: get('type')?.v || 'string', external: m[1].endsWith('external'), recs: entries(get('records')?.b || '').map(e => [e.k, entries(e.b || '').find(x => x.k === 'data')?.v ?? '']) });
  }
  if (!any && src.trim()) C.rules.set('pasted_rule', { name: 'pasted_rule', text: src, line: 1 });
  for (const r of C.rules.values()) { r.events = []; r.procs = []; try { for (const c of parse(r.text, 1)) readTop(r, c); } catch (e) { r.broken = { line: e.line || 1, why: e.message }; } }
  return C;
}
const words = s => { try { return (parse(s, 1, true)[0]?.words || []).map(w => w.v); } catch { return []; } };
function entries(body) { let W; try { W = parse(body, 1); } catch { return []; } return W.map(c => { const w = c.words, last = w[w.length - 1]; return { k: w[0].v, v: w.slice(1).filter(x => x.t !== 'brace').map(x => x.v).join(' '), b: last.t === 'brace' && w.length > 1 ? last.v : '' }; }); }
const SERVICES = { http: 80, https: 443, 'http-alt': 8080, webcache: 8080, 'pcsync-https': 8443, domain: 53, ssh: 22, any: 0 };
function splitPort(s) { const m = /^(.*?)(?:%\d+)?(?:[:.]([\w-]+))?$/.exec(s), v6 = /^([0-9a-f:]*:[0-9a-f:]*)\.([\w-]+)$/i.exec(s); let host = v6 ? v6[1] : m[1], p = v6 ? v6[2] : m[2]; if (!v6 && p !== undefined && !/:[\w-]+$/.test(s) && /^\d+(\.\d+){3}$/.test(s)) { host = s; p = undefined; } return { host, port: p === undefined ? 0 : SERVICES[p] ?? (+p || 0) }; }
function readTop(r, c) {
  const w = c.words, k = w[0].v;
  if (k === 'when') {
    const b = w[w.length - 1]; let pr = 500; for (let i = 2; i < w.length - 1; i++) if (w[i].v === 'priority') pr = +w[++i].v; else if (w[i].v === 'timing') i++; else throw new TclError(`"${w[i].v}" does not belong between the event and its {`, w[i].line);
    if (w.length < 3 || b.t !== 'brace') throw new TclError(`"when ${w[1]?.v || ''}" needs an event and a { body } that starts on the same line`, c.line); r.events.push({ event: w[1].v, priority: pr, line: b.line, body: b.v, rule: r.name });
  } else if (k === 'proc') { if (w.length !== 4) throw new TclError('wrong # args: should be "proc name args body"', c.line); r.procs.push({ name: w[1].v, args: w[2].v, body: w[3].v, line: w[3].line, rule: r.name }); }
  else if (k === 'priority') r.priority = +w[1]?.v; else if (k === 'timing') { /* measures only */ }
  else throw new TclError(`undefined procedure: ${k}. Outside "when", an iRule holds only procs and "when" blocks`, c.line);
}
// Every line that holds a command, for coverage. Bodies of if, switch, loops and catch are looked into.
function commandLines(rule) {
  const out = new Set(), walk = (src, line, depth) => { let l; try { l = parse(src, line); } catch { return; } for (const c of l) {
    out.add(c.line); const w = c.words, k = w[0].v; if (depth > 40) continue;
    if (k === 'switch') { let i = 1; while (w[i] && w[i].t === 'bare' && w[i].v[0] === '-') { i++; if (w[i - 1].v === '--') break; } i++; const L = w.length - i === 1 ? (() => { try { return parse(w[i].v, w[i].line, true)[0]?.words || []; } catch { return []; } })() : w.slice(i); L.forEach((x, n) => { if (n % 2 && x.v !== '-') walk(x.v, x.line, depth + 1); }); }
    else if (k === 'if') { for (let i = 1, wantBody = false; i < w.length; i++) { if (/^(elseif)$/.test(w[i].v)) { wantBody = false; continue; } if (/^(then|else)$/.test(w[i].v)) { wantBody = true; continue; } if (wantBody) walk(w[i].v, w[i].line, depth + 1); wantBody = !wantBody; } }
    else if (k === 'while' || k === 'foreach') walk(w[w.length - 1].v, w[w.length - 1].line, depth + 1); else if (k === 'for' && w[4]) walk(w[4].v, w[4].line, depth + 1); else if (k === 'catch' && w[1]) walk(w[1].v, w[1].line, depth + 1);
  } };
  for (const e of rule.events) if (FIRED.has(e.event)) walk(e.body, e.line, 0); for (const p of rule.procs) walk(p.body, p.line, 0); return out;
}

/* ---------- Addresses ---------- */
function ipNum(s) {
  s = String(s).replace(/%\d+$/, ''); let m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s); if (m) return m.slice(1).some(x => +x > 255) ? null : { n: m.slice(1).reduce((a, x) => a * 256n + BigInt(x), 0n), w: 32 };
  if (!/^[0-9a-f:]+$/i.test(s) || !s.includes(':')) return null; const h = s.split('::'); if (h.length > 2) return null; const a = h[0] ? h[0].split(':') : [], b = h[1] ? h[1].split(':') : [], g = h.length === 2 ? [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b] : a;
  return g.length !== 8 || g.some(x => !/^[0-9a-f]{1,4}$/i.test(x)) ? null : { n: g.reduce((x, y) => x * 65536n + BigInt(parseInt(y, 16)), 0n), w: 128 };
}
function cidr(s, mask) { const [a, p] = String(s).split('/'), ip = ipNum(a); if (!ip) return null; let len = ip.w; const mk = mask ?? (p && !/^\d+$/.test(p) ? p : undefined); if (mk !== undefined) { const q = ipNum(mk); if (!q || q.w !== ip.w) return null; len = q.n.toString(2).replace(/0+$/, '').length * (q.n ? 1 : 0); } else if (p !== undefined) len = +p; return len < 0 || len > ip.w ? null : { ...ip, len, net: ip.n >> BigInt(ip.w - len) }; }
const inNet = (ip, net) => { const a = ipNum(ip); return !!(a && net && a.w === net.w && a.n >> BigInt(a.w - net.len) === net.net); };
const v4 = n => [24n, 16n, 8n, 0n].map(k => String(n >> k & 255n)).join('.');

/* ---------- 3. A connection through the iRules ---------- */
const FIRED = new Set(['RULE_INIT', 'CLIENT_ACCEPTED', 'CLIENTSSL_HANDSHAKE', 'HTTP_REQUEST', 'HTTP_REQUEST_DATA', 'LB_SELECTED', 'LB_FAILED', 'SERVER_CONNECTED', 'HTTP_REQUEST_SEND', 'HTTP_REQUEST_RELEASE', 'HTTP_RESPONSE', 'HTTP_RESPONSE_DATA', 'HTTP_RESPONSE_RELEASE', 'CLIENT_CLOSED']);
const REQ_EVENTS = new Set(['HTTP_REQUEST', 'HTTP_REQUEST_DATA', 'HTTP_REQUEST_SEND', 'HTTP_REQUEST_RELEASE', 'LB_SELECTED', 'LB_FAILED', 'SERVER_CONNECTED']), RES_EVENTS = new Set(['HTTP_RESPONSE', 'HTTP_RESPONSE_DATA', 'HTTP_RESPONSE_RELEASE']);
const REASON = { 200: 'OK', 301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 307: 'Temporary Redirect', 308: 'Permanent Redirect', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 429: 'Too Many Requests', 500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable' };
const TCL85 = new Set(['dict', 'lassign', 'lrepeat', 'lreverse', 'apply', 'chan', 'try', 'throw', 'lmap']);
const TCL_BARRED = new Set(['exec', 'open', 'socket', 'file', 'source', 'fconfigure', 'cd', 'pwd', 'glob', 'load', 'package', 'vwait', 'exit', 'interp', 'namespace', 'rename', 'puts', 'gets', 'read', 'close', 'flush', 'uplevel', 'fileevent', 'trace']);

class Sim {
  constructor(C, o) {   // o: { rules: [names], pool, vs, standins, down }
    this.C = C; this.o = o; this.now = 1767225600000; this.tables = new Map(); this.rr = new Map(); this.covered = new Map(); this.logs = []; this.initNotes = new Set(); this.res = null; this.conn = null;
    this.stand = parseStandIns(o.standins); this.down = new Set(String(o.down || '').split(/[\s,]+/).filter(Boolean).map(bare)); this.rules = o.rules.map(n => C.rules.get(n)).filter(Boolean); this.I = new Interp(this);
    this.handlers = this.rules.flatMap((r, i) => r.broken ? [] : r.events.map((e, k) => ({ ...e, priority: e.priority === 500 && r.priority ? r.priority : e.priority, at: i * 1000 + k }))).sort((a, b) => a.priority - b.priority || a.at - b.at);
    for (const r of C.rules.values()) for (const p of r.procs || []) this.I.procs.set(`${r.name}::${p.name}`, p);
  }
  seen(rule, line) { if (!this.covered.has(rule)) this.covered.set(rule, new Set()); this.covered.get(rule).add(line); }
  newStep(rule, line, text) { const s = { ev: this.event, rule, line, text: text.trim(), sets: [], asks: [], out: '' }; if (this.res && this.res.steps.length < 3000) this.res.steps.push(s); return s; }
  standIn(name, a) { if (!this.stand.length) return null; const t = [name, ...a].join(' '), s = this.stand.find(x => x.exact ? name === x.k : glob(x.k, t)); if (s) s.used = true; return s ? s.v : null; }
  note(t) { if (this.res && !this.res.notes.includes(t)) this.res.notes.push(t); }
  fire(event) {
    this.event = event; if (this.res) this.res.events.push(event); if (this.conn) this.conn.release = false;
    for (const h of this.handlers) {
      if (h.event !== event || this.conn && (this.conn.off.has('*') || this.conn.off.has(event) || this.conn.offRule.has(`${h.rule} ${event}`))) continue; this.I.rule = h.rule; this.I.depth = 0;
      try { this.I.run(h.body, h.line); }
      catch (e) {
        if (e instanceof Flow) continue; if (e instanceof RangeError) e = new Unsupported('nesting this deep', h.line);
        if (e instanceof TclError) { const m = `TCL error: /Common/${h.rule} <${event}> - ${e.message}`; this.logs.push({ f: 'local0.err', t: m }); this.res.logs.push({ f: 'local0.err', t: m }); this.res.error = { rule: h.rule, event, line: e.line, why: e.message }; if (this.answered) this.note('The iRule had already answered this request when the error came. What the client sees then can differ between versions, so fix the error first.'); this.res.kind = ''; this.kill('reset', 'A Tcl error stops the iRule, and the BIG-IP resets the connection.'); return false; }
        if (e instanceof Unsupported) { this.res.stopped = { rule: h.rule, event, line: e.line, what: e.message }; this.conn && (this.conn.dead = true); return false; }
        throw e;
      }
      if (event !== 'RULE_INIT' && this.conn.dead) return false;
    }
    return !(this.conn && this.conn.dead);
  }
  kill(kind, why) { if (this.conn) this.conn.dead = true; if (!this.res.kind) { this.res.kind = kind; this.res.why = why; } }
  blank() { return { kind: '', why: '', events: [], steps: [], logs: [], notes: [], pool: '', member: '', snat: '', status: 0, location: '', error: null, stopped: null, sent: null, got: null }; }
  init() { this.res = this.blank(); this.conn = { dead: false, off: new Set(), offRule: new Set() }; this.I.count = 0; this.I.vars = new Map(); this.fire('RULE_INIT'); const r = this.res; this.res = null; this.conn = null; return r; }
  open(q) { this.conn = { dead: false, off: new Set(), offRule: new Set(), client: q.client || '203.0.113.10', cport: 50000 + (this.nconn = (this.nconn || 0) + 1), ip: this.o.vip || '10.0.0.10', port: this.o.port || (q.tls ? 443 : 80), tls: q.tls, pool: this.o.pool || '', node: null, snat: '', server: '' }; this.I.vars = new Map(); }
  request(q) {
    const R = this.res = this.blank(); this.I.count = 0; this.now += Math.max(0, +q.wait || 0) * 1000;
    if (!this.conn || this.conn.dead || q.fresh) { if (this.conn && !this.conn.dead) { this.fire('CLIENT_CLOSED'); } this.open(q); this.req = null; this.fire('CLIENT_ACCEPTED') && q.tls && this.fire('CLIENTSSL_HANDSHAKE'); R.fresh = true; }
    const c = this.conn; if (c.dead) return this.finish(q);
    this.req = { method: q.method || 'GET', uri: q.uri || '/', version: '1.1', headers: [['Host', q.host || 'www.example.com'], ...(q.headers || [])], body: q.body || '' }; if (this.req.body && !this.hdr(this.req, 'content-length').length) this.req.headers.push(['Content-Length', String(new TextEncoder().encode(this.req.body).length)]);
    c.requests = (c.requests || 0) + 1; this.reply = null; this.answered = false; c.collect = 0; c.reselect = null; c.node = null; c.member = null; c.pool = c.pool || this.o.pool || '';
    if (!this.fire('HTTP_REQUEST')) return this.finish(q);
    if (c.collect && !this.answered) { this.payload = this.req; if (!this.fire('HTTP_REQUEST_DATA')) return this.finish(q); }
    if (this.answered) return this.finish(q);
    for (let tries = 0; ; tries++) {
      if (this.choose()) break; c.reselect = null; if (!this.fire('LB_FAILED')) return this.finish(q); if (this.answered) return this.finish(q);
      if (!c.reselect || tries > 3) { this.kill('reset', !c.pool && !c.node ? 'No pool was chosen, and the virtual server has none of its own.' : `Pool ${c.pool} has no member that is up.`); return this.finish(q); }
    }
    if (!this.fire('LB_SELECTED') || this.answered) return this.finish(q); if (c.server !== R.member) { c.server = R.member; if (!this.fire('SERVER_CONNECTED')) return this.finish(q); }
    if (!this.fire('HTTP_REQUEST_SEND')) return this.finish(q); this.fire('HTTP_REQUEST_RELEASE'); if (c.dead) return this.finish(q);
    R.kind = 'server'; R.sent = structuredClone(this.req); const a = q.answer || {}; c.collect = 0;
    this.reply = { status: +a.status || 200, headers: [...(a.headers || [['Content-Type', 'text/html'], ['Server', 'Apache']])], body: a.body ?? '' }; R.status = this.reply.status;
    if (this.fire('HTTP_RESPONSE') && !this.answered && c.collect) { this.payload = this.reply; this.fire('HTTP_RESPONSE_DATA'); } if (!c.dead) this.fire('HTTP_RESPONSE_RELEASE');
    if (c.dead) { if (R.error || !this.answered) R.kind = R.error || !R.stopped ? 'reset' : R.kind; } return this.finish(q);
  }
  finish() { const R = this.res, c = this.conn; if (!R.pool) R.pool = c.pool || ''; R.snat = c.snat; if (this.reply && !c.dead && R.kind === 'server') { R.got = structuredClone(this.reply); R.status = this.reply.status; } if (R.stopped) R.kind = 'stopped'; if (/^(reset|drop|stopped)$/.test(R.kind)) R.got = null; R.uri = R.sent ? R.sent.uri : ''; return R; }
  choose() {
    const c = this.conn, R = this.res; if (c.node) { R.member = `${c.node.ip}:${c.node.port || c.port}`; R.pool = ''; c.pool = c.node.keep || ''; return true; } if (!c.pool) { if (!this.C.virtuals.size && !this.o.vs) { R.member = ''; R.anyPool = true; return true; } return false; }
    const p = this.C.pools.get(c.pool); R.pool = c.pool; if (!p) { R.member = ''; return !this.down.has(c.pool); } if (c.member) { R.member = c.member; return true; }
    const up = this.up(p); if (!up.length) return false; const k = this.rr.get(p.name) || 0; this.rr.set(p.name, k + 1); const m = up[k % up.length]; R.member = `${m.ip}:${m.port}`; return true;
  }
  up(p) { return this.down.has(p.name) ? [] : p.members.filter(m => m.up && !this.down.has(m.name) && !this.down.has(m.node) && !this.down.has(`${m.ip}:${m.port}`) && !this.down.has(m.ip)); }
  hdr(M, n) { return M.headers.filter(h => h[0].toLowerCase() === n.toLowerCase()).map(h => h[1]); }
  answer(status, headers, body, l) {
    if (this.answered) throw new TclError('Operation not supported. Multiple redirect/respond invocations not allowed', l); this.answered = true; const R = this.res, loc = headers.find(h => h[0].toLowerCase() === 'location');
    R.kind = loc && status >= 300 && status < 400 ? 'redirect' : 'respond'; R.status = status; R.location = loc ? loc[1] : ''; R.got = { status, headers, body };
  }
  message(l, cmd) { if (RES_EVENTS.has(this.event)) return this.reply; if (REQ_EVENTS.has(this.event) && this.req) return this.req; throw this.wrongEvent(cmd, l); }
  wrongEvent(cmd, l) { const e = new TclError(`command is not valid in current event context (${this.event})[${cmd}]`, l); e.fatal = true; this.note(`A BIG-IP refuses to load an iRule that uses ${cmd} in ${this.event}. Keep the value in a variable in an earlier event.`); return e; }
  call(I, name, a, l) {
    if (Object.hasOwn(CMDS, name)) return CMDS[name](this, a, l, I);
    if (/^[\w]+::(enable|disable)$/.test(name) || /^(SSL|HTTP2|WEBSOCKET|STREAM|COMPRESS|CACHE|ASM|BOTDEFENSE|ACCESS|DOSL7|ONECONNECT|HTTP|REWRITE|PROFILE|CLASSIFICATION)::(enable|disable|suppress_cert|expression)$/.test(name)) { this.note(`${name} was reached on line ${l}. It is noted, not simulated.`); return ''; }
    if (TCL85.has(name)) throw new TclError(`invalid command name "${name}" (it came with Tcl 8.5, and TMOS runs 8.4)`, l);
    if (TCL_BARRED.has(name)) throw Object.assign(new TclError(`command is not allowed in iRules: "${name}"`, l), { fatal: true });
    if (/^[A-Z][A-Z0-9_]*::\w+$/.test(name) || KNOWN.has(name)) throw new Unsupported([name, ...a].join(' ').slice(0, 120), l);
    throw new TclError(`invalid command name "${name.slice(0, 80)}"`, l);
  }
  group(n, l) { const g = this.C.groups.get(bare(n)); if (!g) throw this.C.groups.size || this.C.virtuals.size ? new TclError(`class or data group "${n}" does not exist`, l) : new Unsupported(`data group ${n}, which is not in this input`, l); if (g.external) throw new Unsupported(`data group ${n}, whose entries are in a file outside the config`, l); return g; }
  find(g, op, x, rev) {   // the records that match. For class match "X op group" the operator works on X.
    if (g.type === 'ip') return g.recs.map(r => [r, cidr(r[0])]).filter(([, n]) => inNet(x, n)).sort((p, q) => q[1].len - p[1].len).map(p => p[0]);
    const f = { equals: (s, k) => s === k, eq: (s, k) => s === k, starts_with: (s, k) => rev ? k.startsWith(s) : s.startsWith(k), ends_with: (s, k) => rev ? k.endsWith(s) : s.endsWith(k), contains: (s, k) => rev ? k.includes(s) : s.includes(k) }[op]; if (!f) return null;
    return g.recs.filter(r => f(x, r[0]));
  }
  tbl(sub) { if (!this.tables.has(sub)) this.tables.set(sub, new Map()); return this.tables.get(sub); }
  row(T, k) { const r = T.get(k); if (r && (r.touch + r.timeout * 1000 <= this.now || r.made + r.life * 1000 <= this.now)) { T.delete(k); return undefined; } return r; }
}
const KNOWN = new Set(['whereis', 'session', 'after', 'binary', 'md5', 'sha1', 'sha256', 'sha384', 'sha512', 'crc32', 'AES', 'sideband', 'connect', 'send', 'recv', 'ifile', 'clone', 'lasthop', 'nexthop', 'forward', 'rateclass', 'traffic_group', 'peer', 'clientside', 'serverside', 'urlcatquery', 'scan', 'sharedvar', 'cpu', 'listen', 'relate_client', 'relate_server', 'timing', 'ISTATS', 'scan']);
/* "name = value" answers every call of that command; "whereis * country = US" matches the whole call. */
function parseStandIns(t) { return String(t || '').split('\n').map(s => s.trim()).filter(s => s && s[0] !== '#').map(s => { const m = /^(.+?)\s*=\s*(.*)$/.exec(s); return m ? { k: m[1], v: m[2], exact: !/\s/.test(m[1]) } : null; }).filter(Boolean); }

/* ---------- 4. The iRule commands ---------- */
const pathOf = u => u.split('?')[0], queryOf = u => u.includes('?') ? u.slice(u.indexOf('?') + 1) : '';
const onlyReq = (S, l, c) => { if (!REQ_EVENTS.has(S.event) || !S.req) throw S.wrongEvent(c, l); return S.req; };
const enc = s => new TextEncoder().encode(s), utf = b => new TextDecoder().decode(b), bin = b => Array.from(b, x => String.fromCharCode(x)).join('');
const putHdr = (M, n, v) => { const i = M.headers.findIndex(h => h[0].toLowerCase() === n.toLowerCase()); if (i < 0) M.headers.push([n, v]); else M.headers[i] = [M.headers[i][0], v]; };
const dropHdr = (M, n) => { M.headers = M.headers.filter(h => h[0].toLowerCase() !== n.toLowerCase()); };
const resets = k => S => { S.kill(k, k === 'drop' ? 'The iRule dropped the connection. The client gets no answer and waits until it gives up.' : 'The iRule rejected the connection. The client gets a reset.'); return ''; };
const addr = (side, k) => S => side === 'c' ? (k === 'ip' ? S.conn.client : S.conn.cport) : side === 'l' ? (k === 'ip' ? S.conn.ip : S.conn.port) : (m => k === 'ip' ? m.slice(0, m.lastIndexOf(':')) : m.slice(m.lastIndexOf(':') + 1))(S.res.member || ':0');
const CMDS = {
  'HTTP::uri': (S, a, l) => { const r = onlyReq(S, l, 'HTTP::uri'); if (a[0] === '-normalized') throw new Unsupported('HTTP::uri -normalized', l); if (a.length) { r.uri = a[0]; return ''; } return r.uri; },
  'HTTP::path': (S, a, l) => { const r = onlyReq(S, l, 'HTTP::path'); if (a[0] === '-normalized') throw new Unsupported('HTTP::path -normalized', l); if (a.length) { r.uri = a[0] + (r.uri.includes('?') ? '?' + queryOf(r.uri) : ''); return ''; } return pathOf(r.uri); },
  'HTTP::query': (S, a, l) => { const r = onlyReq(S, l, 'HTTP::query'); if (a.length) { r.uri = pathOf(r.uri) + (a[0] ? '?' + a[0] : ''); return ''; } return queryOf(r.uri); },
  'HTTP::host': (S, a, l) => { const r = onlyReq(S, l, 'HTTP::host'); if (a.length) { putHdr(r, 'Host', a[0]); return ''; } return S.hdr(r, 'host')[0] ?? ''; },
  'HTTP::method': (S, a, l) => { const r = onlyReq(S, l, 'HTTP::method'); if (a.length) { r.method = a[0]; return ''; } return r.method; },
  'HTTP::version': (S, a, l) => { const r = S.message(l, 'HTTP::version'); if (a.length) { r.version = a[0]; return ''; } return r.version || '1.1'; },
  'HTTP::status': (S, a, l) => { if (!RES_EVENTS.has(S.event)) throw S.wrongEvent('HTTP::status', l); if (a.length) { S.reply.status = +a[0]; return ''; } return S.reply.status; },
  'HTTP::is_redirect': (S, a, l) => { if (!RES_EVENTS.has(S.event)) throw S.wrongEvent('HTTP::is_redirect', l); return +(S.reply.status >= 300 && S.reply.status < 400 && S.hdr(S.reply, 'location').length > 0); },
  'HTTP::is_keepalive': () => 1, 'HTTP::request_num': S => S.conn.requests, 'HTTP::has_responded': S => +!!S.answered, 'HTTP::close': S => { S.note('HTTP::close was reached: the client connection closes after this answer.'); return ''; },
  'HTTP::request': (S, a, l) => { const r = onlyReq(S, l, 'HTTP::request'); return `${r.method} ${r.uri} HTTP/1.1\r\n${r.headers.map(h => h.join(': ')).join('\r\n')}\r\n\r\n`; },
  'HTTP::username': (S, a, l) => basic(onlyReq(S, l, 'HTTP::username'), S)[0], 'HTTP::password': (S, a, l) => basic(onlyReq(S, l, 'HTTP::password'), S)[1],
  'HTTP::header': (S, a, l) => {
    const M = S.message(l, 'HTTP::header'), [c, n, ...r] = a;
    switch (c) {
      case undefined: return usage(l, 'HTTP::header value name'); case 'names': return joinList(M.headers.map(h => h[0])); case 'count': return n === undefined ? M.headers.length : S.hdr(M, n).length; case 'exists': return +(S.hdr(M, n || '').length > 0);
      case 'value': return S.hdr(M, n || '').pop() ?? ''; case 'values': return joinList(S.hdr(M, n || '')); case 'at': return M.headers[+n]?.[0] ?? ''; case 'is_keepalive': return 1; case 'is_redirect': return CMDS['HTTP::is_redirect'](S, [], l);
      case 'insert': { let x = a.slice(1); if (x[0] === 'lws') x = x.slice(1); if (x.length === 1) x = splitList(x[0]); if (x.length % 2) throw new TclError('wrong # args: HTTP::header insert needs a name and a value', l); for (let i = 0; i < x.length; i += 2) M.headers.push([x[i], x[i + 1]]); return ''; }
      case 'replace': putHdr(M, n, r[0] ?? ''); return ''; case 'remove': for (const x of a.slice(1)) dropHdr(M, x); return ''; case 'sanitize': throw new Unsupported('HTTP::header sanitize', l);
    }
    if (a.length > 1) throw new TclError(`bad option "${c}": HTTP::header does not know it`, l); return S.hdr(M, c).pop() ?? '';
  },
  'HTTP::cookie': (S, a, l) => {
    const M = S.message(l, 'HTTP::cookie'), res = M === S.reply, read = () => res ? S.hdr(M, 'set-cookie').map(c => { const [k, ...v] = c.split(';')[0].split('='); return [k.trim(), v.join('=')]; }) : S.hdr(M, 'cookie').join('; ').split(';').filter(x => x.trim()).map(c => { const i = c.indexOf('='); return i < 0 ? [c.trim(), ''] : [c.slice(0, i).trim(), c.slice(i + 1).trim()]; });
    const write = L => { dropHdr(M, 'Cookie'); if (L.length) M.headers.push(['Cookie', L.map(x => x.join('=')).join('; ')]); }, edit = (n, f) => { let hit = false; M.headers = M.headers.map(h => h[0].toLowerCase() === 'set-cookie' && h[1].split('=')[0].trim() === n ? (hit = true, [h[0], f(h[1])]) : h).filter(h => h[1] !== null); return hit; }, L = read(), [c, n, ...r] = a;
    const attr = (k, v) => { if (!res) throw new Unsupported(`HTTP::cookie ${c} in a request`, l); if (v === undefined) return ''; edit(n, s => `${s.replace(new RegExp(`;\\s*${k}(=[^;]*)?`, 'i'), '')}${v === 'disable' ? '' : v === 'enable' ? `; ${k}` : `; ${k}=${v}`}`); return ''; };
    switch (c) {
      case 'names': return joinList(L.map(x => x[0])); case 'count': return n === undefined ? L.length : L.filter(x => x[0] === n).length; case 'exists': return +L.some(x => x[0] === n);
      case 'value': if (r.length) { if (res) edit(n, s => s.replace(/^[^;]*/, `${n}=${r[0]}`)); else write(L.map(x => x[0] === n ? [n, r[0]] : x)); return ''; } return L.find(x => x[0] === n)?.[1] ?? '';
      case 'remove': if (res) edit(n, () => null); else write(L.filter(x => x[0] !== n)); return '';
      case 'insert': { const o = {}; for (let i = 1; i < a.length; i += 2) o[a[i]] = a[i + 1]; if (!o.name) throw new TclError('HTTP::cookie insert needs "name X value Y"', l); if (res) M.headers.push(['Set-Cookie', `${o.name}=${o.value ?? ''}${o.path ? `; path=${o.path}` : ''}${o.domain ? `; domain=${o.domain}` : ''}`]); else write([...L, [o.name, o.value ?? '']]); return ''; }
      case 'secure': return attr('Secure', r[0]); case 'httponly': return attr('HttpOnly', r[0]); case 'path': return attr('path', r[0]); case 'domain': return attr('domain', r[0]);
      case 'version': case 'expires': case 'maxage': case 'encrypt': case 'decrypt': case 'sanitize': case 'attribute': case 'ports': case 'comment': case 'commenturl': throw new Unsupported(`HTTP::cookie ${c}`, l);
    }
    return L.find(x => x[0] === c)?.[1] ?? '';
  },
  'HTTP::redirect': (S, a, l) => { if (!RES_EVENTS.has(S.event) && !REQ_EVENTS.has(S.event)) throw S.wrongEvent('HTTP::redirect', l); if (!a.length) usage(l, 'HTTP::redirect url'); S.answer(302, [['Location', a[0]], ['Server', 'BigIP'], ['Connection', 'Keep-Alive'], ['Content-Length', '0']], '', l); return ''; },
  'HTTP::respond': (S, a, l) => {
    if (!RES_EVENTS.has(S.event) && !REQ_EVENTS.has(S.event)) throw S.wrongEvent('HTTP::respond', l); const st = +a[0]; if (!Number.isInteger(st) || st < 100 || st > 999) throw new TclError(`bad status code "${a[0] ?? ''}" for HTTP::respond`, l); const H = []; let body = '', server = true, i = 1; if (a[i] === '-version') i += 2; if (/^(auto|1\.[01])$/.test(a[i] || '')) i++;
    for (; i < a.length;) { if (a[i] === 'content' && i + 1 < a.length) { body = a[i + 1]; i += 2; } else if (a[i] === 'noserver') { server = false; i++; } else { if (a[i + 1] === undefined) throw new TclError(`HTTP::respond: header "${a[i]}" has no value`, l); H.push([a[i], a[i + 1]]); i += 2; } }
    if (server) H.push(['Server', 'BigIP']); H.push(['Content-Length', String(enc(body).length)]); S.answer(st, H, body, l); return '';
  },
  'HTTP::collect': (S, a, l) => { S.message(l, 'HTTP::collect'); S.conn.collect = a.length ? int(a[0], l) : Infinity; if (S.message(l, '').body.length === 0) S.note('HTTP::collect was called for a message with no body, so on a BIG-IP the DATA event may never come.'); return ''; }, 'HTTP::release': S => { S.conn.release = true; return ''; },
  'HTTP::payload': (S, a, l) => { const M = S.message(l, 'HTTP::payload'); if (!S.event.endsWith('_DATA')) return a[0] === 'length' ? 0 : ''; const b = bin(enc(M.body)); if (!a.length) return b; if (a[0] === 'length') return b.length; if (a[0] === 'replace') { const o = int(a[1], l), n = int(a[2], l), t = b.slice(0, o) + (a[3] ?? '') + b.slice(o + n); try { M.body = utf(Uint8Array.from(t, c => c.charCodeAt(0) > 255 ? 63 : c.charCodeAt(0))); } catch { M.body = t; } if (S.hdr(M, 'content-length').length) putHdr(M, 'Content-Length', String(t.length)); return ''; } if (/^\d+$/.test(a[0])) return a.length > 1 ? b.slice(+a[0], +a[0] + int(a[1], l)) : b.slice(0, +a[0]); throw new Unsupported(`HTTP::payload ${a[0]}`, l); },
  'IP::client_addr': addr('c', 'ip'), 'IP::remote_addr': S => /^(SERVER|HTTP_RESPONSE)/.test(S.event) ? addr('s', 'ip')(S) : S.conn.client, 'IP::local_addr': S => S.conn.ip, 'IP::server_addr': addr('s', 'ip'), 'TCP::client_port': addr('c', 'p'), 'TCP::remote_port': S => /^(SERVER|HTTP_RESPONSE)/.test(S.event) ? addr('s', 'p')(S) : S.conn.cport, 'TCP::local_port': addr('l', 'p'), 'TCP::server_port': addr('s', 'p'), 'TCP::close': resets('reset'), 'IP::protocol': () => 6, 'LINK::vlan_id': (S, a, l) => { throw new Unsupported('LINK::vlan_id', l); },
  'IP::addr': (S, a, l) => {
    const m = a.indexOf('mask'); if (m === 1 && a.length === 3) { const n = cidr(a[0], a[2]); if (!n) throw new TclError(`bad IP address or mask "${a.join(' ')}"`, l); return n.w === 32 ? v4(n.net << BigInt(32 - n.len)) : (() => { throw new Unsupported('IP::addr mask for IPv6', l); })(); }
    if (!/^(equals|eq|==)$/.test(a[1] || '')) throw new Unsupported(`IP::addr ${a.join(' ')}`, l); const net = cidr(a[2], a[3] === 'mask' ? a[4] : undefined); if (!net || !cidr(a[0])) throw new TclError(`bad IP address "${net ? a[0] : a[2]}"`, l); return +inNet(a[0].split('/')[0], net);
  },
  pool: (S, a, l) => {
    const n = bare(a[0]); if (a[0] === undefined) return usage(l, 'pool name ?member addr ?port??'); if (S.C.pools.size && !S.C.pools.has(n)) throw new TclError(`no such pool: ${a[0]}`, l); const c = S.conn; c.pool = n; c.node = null; c.member = null; S.res.pool = n;
    if (a[1] === 'member') c.member = `${a[2].includes(':') && a[3] === undefined && ipNum(a[2]) === null ? a[2] : `${a[2]}:${a[3] ?? S.C.pools.get(n)?.members.find(m => m.ip === a[2])?.port ?? c.port}`}`; if (S.event === 'LB_FAILED') c.reselect = true; if (S.answered) S.note(`pool ${n} was set on line ${l} after the iRule had already answered, so it has no effect on this request.`); return '';
  },
  node: (S, a, l) => { if (!a[0]) usage(l, 'node addr ?port?'); const p = splitPort(a[0]); S.conn.node = ipNum(a[0]) ? { ip: a[0], port: a[1] ? int(a[1], l) : 0 } : { ip: S.C.nodes.get(p.host) || p.host, port: a[1] ? int(a[1], l) : p.port }; return ''; },
  snat: (S, a) => { S.conn.snat = a.join(' '); return ''; }, snatpool: (S, a) => { S.conn.snat = `pool ${bare(a[0])}`; return ''; },
  virtual: (S, a, l) => { if (!a.length || a[0] === 'name') return `/Common/${S.o.vs || 'vs_test'}`; S.conn.node = { ip: `virtual ${bare(a[0])}`, port: 0 }; S.note(`The request was handed to virtual server ${bare(a[0])} (line ${l}). Its iRules are not run here.`); return ''; },
  reject: resets('reset'), drop: resets('drop'), discard: resets('drop'), 'LB::reselect': (S, a, l) => { S.conn.reselect = true; if (a[0] === 'pool') CMDS.pool(S, a.slice(1), l); return ''; }, 'LB::detach': () => '', 'LB::down': () => '', 'LB::mode': () => '',
  'LB::server': (S, a, l) => { const c = S.conn, m = S.res.member, i = m.lastIndexOf(':'); switch (a[0]) { case 'pool': return c.pool ? `/Common/${c.pool}` : ''; case 'addr': return m.slice(0, i); case 'port': return m.slice(i + 1); case 'name': { const x = S.C.pools.get(c.pool)?.members.find(y => `${y.ip}:${y.port}` === m); return x ? `/Common/${x.node}` : m.slice(0, i); } case undefined: return joinList([c.pool ? `/Common/${c.pool}` : '', ...(m ? [m.slice(0, i), m.slice(i + 1)] : [])]); } throw new Unsupported(`LB::server ${a[0]}`, l); },
  active_members: (S, a, l) => { const L = a[0] === '-list', p = S.C.pools.get(bare(a[L ? 1 : 0])); if (!p) { if (S.C.pools.size) throw new TclError(`no such pool: ${a[L ? 1 : 0]}`, l); throw new Unsupported(`active_members ${a.join(' ')}`, l); } const u = S.up(p); return L ? joinList(u.map(m => joinList([m.ip, m.port]))) : u.length; },
  members: (S, a, l) => { const L = a[0] === '-list', p = S.C.pools.get(bare(a[L ? 1 : 0])); if (!p) throw new Unsupported(`members ${a.join(' ')}`, l); return L ? joinList(p.members.map(m => joinList([m.ip, m.port]))) : p.members.length; },
  persist: (S, a, l) => { if (/^(lookup|add|delete)$/.test(a[0])) throw new Unsupported(`persist ${a[0]}`, l); S.note(`persist ${a.join(' ')} was reached on line ${l}. Persistence is noted, not simulated.`); return ''; },
  event: (S, a, l) => { const c = S.conn, on = a[a.length - 1] === 'enable' || a[1] === 'enable'; if (a[a.length - 1] === 'all' || a[0] === 'disable' && a[1] === 'all') { on ? c.off.clear() : c.off.add('*'); return ''; } if (a.length === 1 && /^(enable|disable)$/.test(a[0])) { const k = `${S.I.rule} ${S.event}`; on ? c.offRule.delete(k) : c.offRule.add(k); return ''; } if (a.length === 2 && /^(enable|disable)$/.test(a[1])) { const k = `${S.I.rule} ${a[0]}`; on ? c.offRule.delete(k) : c.offRule.add(k); return ''; } if (a.length === 1 && a[0] === 'info') throw new Unsupported('event info', l); return ''; },
  log: (S, a) => { if (/^-/.test(a[0] || '')) a = a.slice(1); const f = a.length > 1 ? a.shift() : 'local0.notice', x = { f: f.replace(/\.$/, '.notice'), t: a.join(' ') }; S.logs.push(x); if (S.res.logs.length < 500) S.res.logs.push(x); return ''; },
  class: (S, a, l) => {
    const [c, ...r] = a; if (c === 'match' || c === 'search') {
      const o = []; while (r[0]?.[0] === '-') { const x = r.shift(); if (x === '--') break; o.push(x); } if (r.length !== 3) return usage(l, `class ${c} ?options? ${c === 'match' ? 'item operator class' : 'class operator item'}`); const [x, op, gn] = c === 'match' ? r : [r[2], r[1], r[0]], g = S.group(gn, l), hit = S.find(g, op, x, c === 'search'); if (!hit) throw new TclError(`bad operator "${op}" for class ${c}`, l);
      const f = p => o.includes('-value') ? p[1] : o.includes('-element') ? joinList(p) : p[0]; if (o.includes('-all')) return joinList(hit.map(f)); if (o.some(z => /^-(name|value|element)$/.test(z))) return hit.length ? f(hit[0]) : ''; if (o.includes('-index')) return hit.length ? g.recs.indexOf(hit[0]) : -1; return +(hit.length > 0);
    }
    if (c === 'exists') return +S.C.groups.has(bare(r[0])); if (c === 'lookup') { const h = S.find(S.group(r[1], l), 'equals', r[0]); return h.length ? h[0][1] : ''; } if (c === 'size') return S.group(r[0], l).recs.length; if (c === 'type') return S.group(r[0], l).type;
    if (c === 'names' || c === 'get') { const L = S.group(r.filter(x => x[0] !== '-')[0], l).recs; return joinList(L.map(x => c === 'names' ? x[0] : joinList(x))); } throw new Unsupported(`class ${c}`, l);
  },
  matchclass: (S, a, l) => { if (a.length !== 3) usage(l, 'matchclass item operator class'); const h = S.find(S.group(a[2].replace(/^\$?::/, ''), l), a[1], a[0]); if (!h) throw new TclError(`bad operator "${a[1]}"`, l); return h.length ? S.group(a[2].replace(/^\$?::/, ''), l).recs.indexOf(h[0]) + 1 : 0; },
  table: (S, a, l) => {
    const c = a.shift(), o = {}; while (a[0]?.[0] === '-' && !(num(a[0]) !== null && a.length < 2)) { const x = a.shift(); if (x === '--') break; if (x === '-subtable' || x === '-georedundancy') o[x] = a.shift(); else o[x] = true; } const sub = o['-subtable'] ?? '', T = S.tbl(sub), life = v => v === undefined ? undefined : /^indef/.test(v) ? Infinity : int(v, l);
    const r = a[0] !== undefined ? S.row(T, a[0]) : undefined, touch = x => { if (x && !o['-notouch']) x.touch = S.now; return x; };
    switch (c) {
      case 'set': case 'add': case 'replace': if (a.length < 2) usage(l, `table ${c} key value ?timeout ?lifetime??`); if (r && (c === 'add' || o['-excl']) || !r && (c === 'replace' || o['-mustexist'])) return r ? r.v : ''; T.set(a[0], { v: a[1], made: S.now, touch: S.now, timeout: life(a[2]) ?? 180, life: life(a[3]) ?? Infinity }); return a[1];
      case 'lookup': return touch(r)?.v ?? ''; case 'incr': case 'append': { if (!r && o['-mustexist']) return ''; const x = r || { v: c === 'incr' ? '0' : '', made: S.now, touch: S.now, timeout: 180, life: Infinity }; touch(x); x.v = c === 'incr' ? String(int(x.v, l) + (a[1] === undefined ? 1 : int(a[1], l))) : x.v + (a[1] ?? ''); T.set(a[0], x); return x.v; }
      case 'delete': if (o['-all']) T.clear(); else T.delete(a[0]); return ''; case 'keys': { const k = [...T.keys()].filter(x => S.row(T, x)); return o['-count'] ? k.length : joinList(k); }
      case 'timeout': case 'lifetime': { if (!r) return -2; const k = c === 'timeout' ? 'timeout' : 'life', from = c === 'timeout' ? r.touch : r.made; if (a[1] !== undefined) { r[k] = life(a[1]); if (c === 'timeout') r.touch = S.now; } return r[k] === Infinity ? -1 : o['-remaining'] ? Math.ceil((from + r[k] * 1000 - S.now) / 1000) : r[k]; }
    } throw new TclError(`bad option "${c}" for table`, l);
  },
  getfield: (S, a, l) => a.length === 3 ? (a[1] === '' ? [a[0]] : a[0].split(a[1]))[int(a[2], l) - 1] ?? '' : usage(l, 'getfield string split field'),
  findstr: (S, a, l) => { const i = a[0].indexOf(a[1]); if (i < 0) return ''; const s = a[0].slice(i + (a[2] === undefined ? 0 : int(a[2], l))); if (a[3] === undefined) return s; const k = s.indexOf(a[3]); return k >= 0 ? s.slice(0, k) : /^\d+$/.test(a[3]) ? s.slice(0, +a[3]) : s; }, substr: (S, a, l) => { const s = a[0].slice(int(a[1] ?? '0', l)); if (a[2] === undefined) return s; const k = /^\d+$/.test(a[2]) ? -1 : s.indexOf(a[2]); return k >= 0 ? s.slice(0, k) : /^\d+$/.test(a[2]) ? s.slice(0, +a[2]) : s; }, domain: (S, a, l) => a[0].split('.').slice(-int(a[1], l)).join('.'),
  'URI::decode': (S, a) => { let s = a[0]; try { s = utf(Uint8Array.from(s.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))), c => c.charCodeAt(0) & 255)); } catch { /* left as it is */ } return s; }, 'URI::encode': (S, a) => bin(enc(a[0])).replace(/[^\w.~-]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`),
  'URI::query': (S, a) => a[1] === undefined ? queryOf(a[0]) : (queryOf(a[0]).split('&').map(x => x.split('=')).find(x => x[0] === a[1]) || []).slice(1).join('='), 'URI::basename': (S, a) => pathOf(a[0]).split('/').pop(), 'URI::host': (S, a) => /^\w+:\/\/([^/:?]+)/.exec(a[0])?.[1] ?? '', 'URI::protocol': (S, a) => /^(\w+):\/\//.exec(a[0])?.[1] ?? '', 'URI::port': (S, a) => /^(\w+):\/\/[^/:?]+(?::(\d+))?/.exec(a[0]) ? (m => m[2] || (m[1] === 'https' ? 443 : 80))(/^(\w+):\/\/[^/:?]+(?::(\d+))?/.exec(a[0])) : '',
  'URI::path': (S, a, l) => { const d = pathOf(a[0].replace(/^\w+:\/\/[^/]*/, '')).split('/').slice(1, -1); if (a[1] === 'depth') return d.length; const s = a[1] === undefined ? d : d.slice(int(a[1], l) - 1, a[2] === undefined ? undefined : int(a[2], l)); return s.length ? `/${s.join('/')}/` : '/'; },
  b64encode: (S, a) => btoa(bin(Array.from(a[0]).some(c => c.charCodeAt(0) > 255) ? enc(a[0]) : Uint8Array.from(a[0], c => c.charCodeAt(0)))), b64decode: (S, a, l) => { try { return atob(a[0]); } catch { throw new TclError('b64decode: the text is not base64', l); } }, htonl: (S, a) => a[0], ntohl: (S, a) => a[0],
  clock: (S, a, l) => { if (a[0] === 'seconds') return Math.floor(S.now / 1000); if (a[0] === 'clicks') return a[1] === '-milliseconds' ? S.now : S.now * 1000; if (a[0] === 'format') return clockFormat(int(a[1], l), a.slice(2), S); throw new Unsupported(`clock ${a[0]}`, l); },
};
function basic(r, S) { const m = /^basic\s+(\S+)/i.exec(S.hdr(r, 'authorization')[0] || ''); if (!m) return ['', '']; try { const t = atob(m[1]), i = t.indexOf(':'); return [t.slice(0, i), t.slice(i + 1)]; } catch { return ['', '']; } }
function clockFormat(sec, o, S) {
  const f = o.includes('-format') ? o[o.indexOf('-format') + 1] : '%a %b %d %H:%M:%S %Z %Y'; if (!o.includes('-gmt')) S.note('Times are shown in UTC. A BIG-IP uses its own time zone for clock format without -gmt 1.');
  const d = new Date(sec * 1000), p = (n, w = 2) => String(n).padStart(w, '0'), D = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'], M = ['January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'], day = Math.floor((d - Date.UTC(d.getUTCFullYear(), 0, 1)) / 864e5) + 1;
  const V = { Y: d.getUTCFullYear(), y: p(d.getUTCFullYear() % 100), m: p(d.getUTCMonth() + 1), d: p(d.getUTCDate()), e: String(d.getUTCDate()).padStart(2), H: p(d.getUTCHours()), I: p(d.getUTCHours() % 12 || 12), M: p(d.getUTCMinutes()), S: p(d.getUTCSeconds()), p: d.getUTCHours() < 12 ? 'AM' : 'PM', a: D[d.getUTCDay()].slice(0, 3), A: D[d.getUTCDay()], b: M[d.getUTCMonth()].slice(0, 3), B: M[d.getUTCMonth()], Z: 'GMT', j: p(day, 3), s: sec, u: d.getUTCDay() || 7, w: d.getUTCDay(), '%': '%', n: '\n', t: '\t' }; V.T = `${V.H}:${V.M}:${V.S}`; V.D = `${V.m}/${V.d}/${V.y}`; V.R = `${V.H}:${V.M}`;
  return f.replace(/%([a-zA-Z%])/g, (t, c) => c in V ? V[c] : t);
}

/* ---------- 5. Runs and tests ---------- */
// A request as the form holds it: { method, url, headers, body, client, wait, fresh, status, rheaders, rbody }
const headerLines = t => String(t || '').split('\n').map(s => /^\s*([^:\s]+)\s*:\s*(.*?)\s*$/.exec(s)).filter(Boolean).map(m => [m[1], m[2]]);
function toRequest(q) {
  const m = /^(?:(https?):\/\/([^/?#]*))?([^#]*)/i.exec(String(q.url || '/').trim()), H = headerLines(q.headers), host = H.find(h => h[0].toLowerCase() === 'host'); let uri = m[3] || '/'; if (uri[0] !== '/') uri = `/${uri}`;
  return { method: (q.method || 'GET').toUpperCase(), uri, host: host ? host[1] : m[2] || 'www.example.com', tls: (m[1] || '').toLowerCase() === 'https', headers: H.filter(h => h !== host), body: q.body || '', client: (q.client || '').trim() || '203.0.113.10', wait: q.wait, fresh: !!q.fresh, answer: { status: q.status, headers: q.rheaders ? headerLines(q.rheaders) : null, body: q.rbody || '' } };
}
function runScenario(C, setup, requests) {
  const S = new Sim(C, setup), init = S.init(), out = []; for (const q of requests) { out.push(S.request(toRequest(q))); if (init.error || init.stopped) break; }
  return { init, results: out, covered: S.covered, unused: S.stand.filter(x => !x.used).map(x => x.k) };
}
const FACTS = { kind: 'What happens', status: 'Status', location: 'Redirects to', pool: 'Pool', uri: 'URI sent to the server', logs: 'Log lines', error: 'Tcl error' };
const KIND = { server: 'Goes to the server', redirect: 'Redirect', respond: 'Answered by the iRule', reset: 'Connection reset', drop: 'Dropped without an answer', stopped: 'Not simulated' };
const factsOf = r => ({ kind: r.kind, status: r.kind === 'reset' || r.kind === 'drop' ? 0 : r.status, location: r.location, pool: r.kind === 'server' ? r.pool : '', uri: r.uri, logs: r.logs.map(x => x.t).join('\n'), error: r.error ? r.error.why : '' });
function runTest(C, t) {
  const run = runScenario(C, t.setup, t.requests), fails = []; if (run.init.error) fails.push({ i: 0, k: 'error', want: '', got: `RULE_INIT: ${run.init.error.why}` });
  t.expect.forEach((want, i) => { const r = run.results[i]; if (!r) return; const got = factsOf(r); if (r.stopped && want.kind !== 'stopped') { fails.push({ i, k: 'kind', want: KIND[want.kind], got: `Not simulated: ${r.stopped.what} (line ${r.stopped.line})` }); return; } for (const k of Object.keys(FACTS)) if (k in want && String(want[k]) !== String(got[k])) fails.push({ i, k, want: k === 'kind' ? KIND[want[k]] : String(want[k]), got: k === 'kind' ? KIND[got[k]] : String(got[k]) }); });
  return { ok: !fails.length, fails, run };
}
/* Requests that reach branches: one for each path, host or method the rules compare with. */
function suggestRequests(C, names) {
  const seen = new Set(), out = [], add = (url, method = 'GET') => { const k = `${method} ${url}`; if (!seen.has(k) && out.length < 30) { seen.add(k); out.push({ method, url }); } }; add('https://www.example.com/');
  for (const n of names) { const r = C.rules.get(n); if (!r) continue; const t = r.text.replace(/^\s*#.*$/gm, '');
    for (const m of t.matchAll(/(HTTP::(?:uri|path|host|method))\]*\s+(starts_with|ends_with|contains|equals|eq|==)\s+"?([^\s"}\]]{1,120})/g)) lit(m[1], m[2], m[3]);
    for (const m of t.matchAll(/switch\s+(?:-\w+\s+)*(?:--\s+)?"?(?:\[string tolower )?\[?(HTTP::(?:uri|path|host|method))\]*"?\s*\{/g)) { let b; try { b = t.slice(m.index + m[0].length, skipBrace(t, m.index + m[0].length, 1)); } catch { continue; } let L = []; try { L = parse(b, 1, true)[0]?.words || []; } catch { /* the rule itself is reported */ } L.forEach((w, i) => { if (!(i % 2) && w.v !== 'default') { const g = w.v; lit(m[1], g.endsWith('*') && !g.startsWith('*') ? 'starts_with' : g.startsWith('*') && !g.endsWith('*') ? 'ends_with' : g.includes('*') ? 'contains' : 'equals', g.replace(/\*/g, '')); } }); }
  }
  function lit(what, op, v) { if (/[$[]/.test(v) || !v) return; if (what === 'HTTP::method') { add('https://www.example.com/', v.toUpperCase()); return; } if (what === 'HTTP::host') { add(`https://${op === 'starts_with' ? `${v.replace(/\.$/, '')}.example.com` : op === 'ends_with' ? `www${v[0] === '.' ? '' : '.'}${v}` : v}/`); return; } const p = v[0] === '/' ? v : `/${op === 'ends_with' ? 'file' : ''}${v}`; add(`https://www.example.com${op === 'starts_with' && !/[/.?]$/.test(p) ? `${p}/test` : p}`); }
  return out;
}
/* A saved file is rebuilt field by field. */
const REQ_FIELDS = ['method', 'url', 'headers', 'body', 'client', 'wait', 'status', 'rheaders', 'rbody'];
function cleanSuite(v) {
  if (!v || typeof v !== 'object' || v.app !== 'ruletwin') throw new Error('This file was not saved by RuleTwin.'); const str = (x, n = 1e5) => typeof x === 'string' || typeof x === 'number' ? String(x).slice(0, n) : '', arr = (x, n) => Array.isArray(x) ? x.slice(0, n).filter(y => y && typeof y === 'object') : [];
  const setup = s => ({ rules: (Array.isArray(s?.rules) ? s.rules : []).slice(0, 50).map(x => str(x, 200)), vs: str(s?.vs, 200), pool: str(s?.pool, 200), down: str(s?.down, 4000), standins: str(s?.standins, 20000), vip: str(s?.vip, 60), port: +s?.port || 0 }), req = q => ({ ...Object.fromEntries(REQ_FIELDS.map(k => [k, str(q[k])])), fresh: q.fresh === true });
  return { source: str(v.source, 2e7), tests: arr(v.tests, 300).map(t => ({ name: str(t.name, 200) || 'Test', setup: setup(t.setup), requests: arr(t.requests, 50).map(req), expect: arr(t.expect, 50).map(e => Object.fromEntries(Object.keys(FACTS).filter(k => k in e).map(k => [k, k === 'kind' ? (Object.keys(KIND).find(x => x === e.kind) || 'server') : str(e[k])]))) })) };
}
